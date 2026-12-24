use strictures 2;
use Test2::V0;

use FindBin;
use IO::Socket::INET;
use IO::Select;
use POSIX qw(WNOHANG);
use Overnet::Program::LiveHandoff;

{

    package Local::SocketWorker;

    use Moo;
    use Carp    qw(croak);
    use English qw(-no_match_vars);
    use IO::Select;
    use IPC::Open3;
    use POSIX       qw(WNOHANG);
    use Symbol      qw(gensym);
    use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime sleep);

    has version  => (is => 'ro', required => 1);
    has on_stage => (is => 'ro');
    has pid      => (is => 'rw');
    has reader   => (is => 'rw');
    has writer   => (is => 'rw');
    has errors   => (is => 'rw');

    no Moo;

    sub start {
        my ($self) = @_;
        my ($r, $w);
        my $err = gensym;
        my $pid =
            open3($w, $r, $err, $EXECUTABLE_NAME, "$FindBin::Bin/program-fixtures/handoff-worker.pl", $self->version);
        $self->errors($err);
        $self->pid($pid);
        $self->reader($r);
        $self->writer($w);
        return;
    }

    sub stop {
        my ($self) = @_;
        if ($self->pid) {
            close $self->writer;
            close $self->reader;
            close $self->errors;
            my $pid = $self->pid;
            if (!_wait_for_exit($pid, 0.1)) {
                kill 'TERM', $pid;
                if (!_wait_for_exit($pid, 0.2)) {
                    kill 'KILL', $pid;
                    croak "fixture worker was not reaped\n" if !_wait_for_exit($pid, 2);
                }
            }
            $self->pid(undef);
        }
        return;
    }

    sub _wait_for_exit {
        my ($pid, $seconds) = @_;
        my $deadline = clock_gettime(CLOCK_MONOTONIC) + $seconds;
        while (clock_gettime(CLOCK_MONOTONIC) < $deadline) {
            my $reaped = waitpid $pid, WNOHANG;
            return 1 if $reaped != 0;
            sleep 0.01;
        }
        return 0;
    }

    sub DESTROY {
        my ($self) = @_;
        $self->stop;
        return;
    }

    sub rpc {
        my ($self, $msg, $deadline) = @_;
        local $SIG{PIPE} = 'IGNORE';
        my $wait = $deadline - clock_gettime(CLOCK_MONOTONIC);
        croak "IPC write deadline\n" if $wait <= 0 || !IO::Select->new($self->writer)->can_write($wait);

        # One short atomic pipe write per request; only one request is in flight.
        my $sent = syswrite $self->writer, "$msg\n";
        croak "IPC write failed\n" if !defined $sent || $sent != length($msg) + 1;
        $wait = $deadline - clock_gettime(CLOCK_MONOTONIC);
        croak "IPC read deadline\n" if $wait <= 0 || !IO::Select->new($self->reader)->can_read($wait);
        my $len = sysread $self->reader, my $reply, 256;
        croak "IPC worker failed\n" if !$len || $reply !~ /\A([^\n]*)\n\z/xsm;
        return $1;
    }

    sub ready {
        my ($self, $deadline) = @_;
        return !$self->on_stage || $self->rpc('ready', $deadline) eq 'ready';
    }

    sub state_format {
        return 'total-v1';
    }

    sub accepts_state_format {
        my ($self, $format) = @_;
        return $format eq 'total-v1';
    }

    sub snapshot {
        my ($self, $deadline) = @_;
        return $self->rpc('get', $deadline);
    }

    sub restore {
        my ($self, $format, $bytes, $deadline) = @_;
        $self->on_stage->() if $self->on_stage;
        return $self->rpc("set $bytes", $deadline) eq 'stored';
    }

    sub dispatch {
        my ($self, $request) = @_;
        return $self->rpc("request $request", clock_gettime(CLOCK_MONOTONIC) + 3);
    }
}

sub connection {
    my ($listener) = @_;
    my $client = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $listener->sockport, Timeout => 3)
        or die "fixture connect failed\n";
    my $server = $listener->accept or die "fixture accept failed\n";
    return ($client, $server);
}

sub send_line {
    my ($socket, $line) = @_;
    my $count = syswrite $socket, "$line\n";
    die "fixture write failed\n" if !defined $count || $count != length($line) + 1;
    return;
}

sub read_line {
    my ($socket) = @_;
    my $line = q{};

    # Read one framed line without consuming a later client's request.
    for (1 .. 256) {
        die "fixture read deadline\n" if !IO::Select->new($socket)->can_read(3);
        my $count = sysread $socket, my $byte, 1;
        die "fixture read failed\n" if !$count;
        return $line                if $byte eq "\n";
        $line .= $byte;
    }
    die "fixture line exceeds limit\n";
}

sub serve_one {
    my ($controller, $server) = @_;
    send_line($server, $controller->dispatch(read_line($server)));
    return;
}

my $listener = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 4)
    or die "fixture listen failed\n";
my ($client, $server) = connection($listener);
my $old = Local::SocketWorker->new(version => 'one');
$old->start;
my $controller = Overnet::Program::LiveHandoff->new(worker => $old);
send_line($client, 1);
serve_one($controller, $server);
is(read_line($client), 'one:1:1', 'existing socket served by first subprocess');

my ($fresh, $fresh_server);
my $crash = Local::SocketWorker->new(version => 'crash', on_stage => sub { send_line($client, 2) });
$crash->start;
is($controller->replace_worker($crash), {status => 'restore_failed'}, 'real candidate exits during restore');
$crash->stop;
serve_one($controller, $server);
is(read_line($client), 'one:2:2', 'same socket resumes with old process, no replay');

my $new = Local::SocketWorker->new(
    version  => 'two',
    on_stage => sub {
        my $prefix = syswrite $client, '3';
        die "fixture partial frame write failed\n" if !defined $prefix || $prefix != 1;
        ($fresh, $fresh_server) = connection($listener);
        send_line($fresh, 4);
    },
);
$new->start;
isnt($old->pid, $new->pid, 'replacement runs in a different process');
is($controller->replace_worker($new), {status => 'committed', retired => $old}, 'restore and readiness commit');
$old->stop;
send_line($client, q{});    # Finish the request that began during staging.
serve_one($controller, $server);
serve_one($controller, $fresh_server);
is(read_line($client), 'two:3:3', 'same socket finishes a split frame with restored state');
is(read_line($fresh),  'two:4:4', 'new socket connects and sends while handoff is staged');
ok(!IO::Select->new($client, $fresh)->can_read(0), 'no extra replies');
$new->stop;

sub admit_one {
    my ($pending, $server) = @_;
    return 'full' if @{$pending} >= 1;
    push @{$pending}, read_line($server);
    return 'admitted';
}

for my $case (['commit', 'two', 'committed'], ['abort', 'crash', 'restore_failed']) {
    my ($label, $version, $status) = @{$case};
    subtest "bounded embedding queues preserve order on $label" => sub {
        my ($client, $server) = connection($listener);
        my $active = Local::SocketWorker->new(version => 'one');
        $active->start;
        my $handoff = Overnet::Program::LiveHandoff->new(worker => $active);

        send_line($client, 1);
        my @output = ($handoff->dispatch(read_line($server)));
        send_line($client, 2);
        my @pending;
        is(admit_one(\@pending, $server), 'admitted', 'second request parsed before handoff');
        my $candidate = Local::SocketWorker->new(
            version  => $version,
            on_stage => sub {
                send_line($client, 3);
                is(admit_one(\@pending, $server), 'full',      'do not consume third request when queue is full');
                is(\@pending,                     ['2'],       'exactly one request admitted during transfer');
                is(\@output,                      ['one:1:1'], 'settled old reply kept, not reconstructed');
            },
        );
        $candidate->start;
        is($handoff->replace_worker($candidate)->{status}, $status, "handoff reaches $status");
        my $serving = $status eq 'committed' ? 'two' : 'one';

        send_line($server, shift @output);
        push @output, $handoff->dispatch(shift @pending);
        is(admit_one(\@pending, $server), 'admitted', 'third request still waiting on same connection');
        push @output, $handoff->dispatch(shift @pending);
        send_line($server, shift @output) while @output;
        is(
            [map { read_line($client) } 1 .. 3],
            ['one:1:1', "$serving:2:2", "$serving:3:3"],
            'replies arrive in request order, with one effect each'
        );
        ok(!IO::Select->new($client)->can_read(0), 'no duplicate reply');
        $active->stop;
        $candidate->stop;
    };
}

subtest 'a living worker withholding restore acknowledgment times out and is reaped' => sub {
    my ($client, $server) = connection($listener);
    my $active = Local::SocketWorker->new(version => 'one');
    $active->start;
    my $handoff = Overnet::Program::LiveHandoff->new(worker => $active);
    send_line($client, 1);
    serve_one($handoff, $server);
    is(read_line($client), 'one:1:1', 'first request finishes on old worker');

    my $candidate = Local::SocketWorker->new(version => 'stall', on_stage => sub { send_line($client, 2) });
    $candidate->start;
    my $pid = $candidate->pid;
    is(
        $handoff->replace_worker($candidate, timeout_ms => 1000),
        {status => 'timed_out'},
        'candidate does not acknowledge before bounded IPC deadline'
    );
    is(read_line($candidate->errors), 'restore waiting', 'candidate reached restore without acknowledging');
    ok(kill(0, $pid), 'candidate remained alive after timeout');
    serve_one($handoff, $server);
    is(read_line($client), 'one:2:2', 'same socket resumes on old worker while candidate is stalled');
    $candidate->stop;
    is(waitpid($pid, WNOHANG), -1, 'candidate already reaped by bounded cleanup');
    ok(!kill(0, $pid), 'candidate does not linger');
    $active->stop;
};

done_testing;
