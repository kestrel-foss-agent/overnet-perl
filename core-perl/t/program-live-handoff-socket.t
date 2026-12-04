use strictures 2;
use Test2::V0;

use Errno qw(EAGAIN EINTR EINVAL EWOULDBLOCK);
use FindBin;
use IO::Socket::INET;
use IO::Select;
use POSIX qw(WNOHANG);
use Time::HiRes ();
use Overnet::Program::LiveHandoff;
use Overnet::Program::LiveHandoff::StreamHost;

{
  package Local::SocketWorker;

  use Moo;
  use Carp qw(croak);
  use English qw(-no_match_vars);
  use IO::Select;
  use IPC::Open3;
  use POSIX qw(WNOHANG);
  use Symbol qw(gensym);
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
    my $pid = open3($w, $r, $err, $EXECUTABLE_NAME, "$FindBin::Bin/program-fixtures/handoff-worker.pl", $self->version);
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
    return $line if $byte eq "\n";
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
send_line($client, q{}); # Finish the request that began during staging.
serve_one($controller, $server);
serve_one($controller, $fresh_server);
is(read_line($client), 'two:3:3', 'same socket finishes a split frame with restored state');
is(read_line($fresh), 'two:4:4', 'new socket connects and sends while handoff is staged');
ok(!IO::Select->new($client, $fresh)->can_read(0), 'no extra replies');
$new->stop;

subtest 'production stream host keeps a partially read request across worker replacement' => sub {
  my ($client, $server) = connection($listener);
  my $active = Local::SocketWorker->new(version => 'one');
  $active->start;
  # Existing fixture RPC uses the frame as its first argument. Install the
  # thin host-facing adapter here rather than duplicating process management.
  no warnings 'redefine';
  my $worker_dispatch = Local::SocketWorker->can('dispatch');
  local *Local::SocketWorker::dispatch = sub {
    my ($worker, $id, $frame) = @_;
    die "unexpected session id\n" if $id ne 'irc-like-session';
    return $worker_dispatch->($worker, $frame);
  };
  my $host = Overnet::Program::LiveHandoff::StreamHost->new({
    worker => $active, max_sessions => 1, max_frame_bytes => 32, max_snapshot_bytes => 128,
  });
  $host->attach('irc-like-session', $server);
  send_line($client, 11);
  is($host->serve_one('irc-like-session'), 'served', 'host writes the old worker reply');
  is(read_line($client), 'one:11:1', 'original socket observes first worker');

  my $crash = Local::SocketWorker->new(
    version => 'crash', on_stage => sub { send_line($client, 12) },
  );
  $crash->start;
  is($host->replace_worker($crash)->{status}, 'restore_failed', 'failed candidate does not take over');
  is($host->serve_one('irc-like-session'), 'served', 'host still serves buffered client traffic');
  is(read_line($client), 'one:12:2', 'same socket, old worker, and preserved state after failed restore');
  $crash->stop;

  is(syswrite($client, '1'), 1, 'client starts next frame on the same socket');
  is($host->serve_one('irc-like-session', timeout_ms => 30), 'idle',
    'host reads but does not dispatch the incomplete frame');
  my $replacement = Local::SocketWorker->new(version => 'two');
  $replacement->start;
  isnt($replacement->pid, $active->pid, 'candidate has a different process');
  is($host->replace_worker($replacement), {status => 'committed', retired => $active},
    'healthy candidate receives and commits the old state');
  my $first_pid = $active->pid;
  $active->stop;
  is(waitpid($first_pid, WNOHANG), -1, 'old worker was reaped');
  send_line($client, '3');
  is($host->serve_one('irc-like-session'), 'served', 'host completes frame after replacement');
  is(read_line($client), 'two:13:3', 'same socket completes the split frame once with preserved count');
  ok(!IO::Select->new($client)->can_read(0), 'no duplicate reply');

  close $client;
  is($host->serve_one('irc-like-session'), 'closed', 'clean client EOF releases the session');
  $replacement->stop;
};

subtest 'stream host bounds sessions and preserves pending replies' => sub {
  my $worker = Local::SocketWorker->new(version => 'unused');
  like(dies { Overnet::Program::LiveHandoff::StreamHost->new('invalid') }, qr/constructor arguments/,
    'rejects malformed constructor arguments');
  like(dies { Overnet::Program::LiveHandoff::StreamHost->new(worker => $worker, max_sessions => 0) },
    qr/invalid session count/, 'rejects nonpositive limits');
  my $host = Overnet::Program::LiveHandoff::StreamHost->new(worker => $worker, max_sessions => 2, max_frame_bytes => 4);
  my ($client, $server) = connection($listener);
  like(dies { $host->attach('bad id', $server) }, qr/invalid stream identifier/, 'rejects malformed session ID');
  like(dies { $host->attach('caller', $listener) }, qr/connected raw stream socket required/,
    'does not take ownership of listening sockets');
  my $datagram = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $listener->sockport, Proto => 'udp')
    or die "fixture UDP socket failed\n";
  like(dies { $host->attach('caller', $datagram) }, qr/connected raw stream socket required/,
    'does not treat a connected datagram socket as a stream');
  $host->attach('caller', $server);
  like(dies { $host->attach('caller', $server) }, qr/stream identifier in use/, 'rejects duplicated session ID');
  like(dies { $host->attach('other', $server) }, qr/stream socket already attached/, 'rejects duplicate socket');
  my ($aside, $aside_server) = connection($listener);
  $host->attach('other', $aside_server);
  my ($overflow, $overflow_server) = connection($listener);
  like(dies { $host->attach('overflow', $overflow_server) }, qr/stream session limit reached/, 'enforces bounded admission');
  close $overflow;
  close $overflow_server;
  like(dies { $host->serve_one('missing') }, qr/unknown stream session/, 'missing sessions are rejected');
  like(dies { $host->serve_one('caller', timeout_ms => 0) }, qr/invalid stream I\/O timeout/, 'rejects invalid timeout');

  no warnings 'redefine';
  my @requests;
  local *Local::SocketWorker::dispatch = sub {
    my ($self, $id, $frame) = @_;
    push @requests, $frame;
    Time::HiRes::sleep(0.15) if $frame eq 'first';
    return "R$frame";
  };
  # Buffer at most one frame and retain the reply if dispatch settled after
  # the transport write deadline. It gets flushed on the next turn.
  $host->close_session('caller');
  close $client;
  ($client, $server) = connection($listener);
  my $wide = Overnet::Program::LiveHandoff::StreamHost->new(worker => $worker, max_frame_bytes => 8);
  $wide->attach('caller', $server);
  is(syswrite($client, "first\nnext\n"), 11, 'two frames already arriving on the same TCP stream');
  is($wide->serve_one('caller', timeout_ms => 100), 'pending', 'settled reply survives expired output deadline');
  is($wide->serve_one('caller'), 'served', 'next turn flushes the original reply only');
  is(read_line($client), 'Rfirst', 'old reply bytes are sent unchanged');
  is($wide->serve_one('caller'), 'served', 'next request is still available');
  is(read_line($client), 'Rnext', 'second reply follows first');
  is(\@requests, ['first', 'next'], 'each complete frame dispatched once');

  send_line($aside, '12345');
  like(dies { $host->serve_one('other') }, qr/stream request exceeds frame limit/, 'oversized frame closes only its session');
  like(dies { $host->serve_one('other') }, qr/unknown stream session/, 'failed session not reusable');
  $wide->close_session('caller');
  close $client;
  close $aside;
};

subtest 'interrupted polling preserves the admitted frame' => sub {
  my $worker = Local::SocketWorker->new(version => 'unused');
  my $host = Overnet::Program::LiveHandoff::StreamHost->new(worker => $worker);
  my ($client, $server) = connection($listener);
  $host->attach('caller', $server);
  send_line($client, 'kept');
  my $poll = IO::Select->can('can_read');
  my $attempts = 0;
  no warnings 'redefine';
  local *IO::Select::can_read = sub {
    return $poll->(@_) if $attempts++;
    $! = EINTR;
    return;
  };
  local *Local::SocketWorker::dispatch = sub { return $_[2] };
  is($host->serve_one('caller'), 'served', 'poll retries after EINTR');
  is(read_line($client), 'kept', 'frame not lost while retrying');
  for my $error (EINTR, EAGAIN, EWOULDBLOCK, EINVAL) {
    local $! = $error;
    is(!!Overnet::Program::LiveHandoff::StreamHost::_retryable(), $error != EINVAL, "I/O retry classification: $error");
  }
  $host->close_session('caller');
  $host->close_session('caller');
  close $client;
};

subtest 'truncated inputs and worker failures are not replayed' => sub {
  my $worker = Local::SocketWorker->new(version => 'unused');
  my $host = Overnet::Program::LiveHandoff::StreamHost->new(worker => $worker);
  my ($client, $server) = connection($listener);
  $host->attach('caller', $server);
  is(syswrite($client, 'partial'), 7, 'client started a frame');
  close $client;
  like(dies { $host->serve_one('caller') }, qr/truncated stream frame/, 'partial frame at EOF fails closed');

  no warnings 'redefine';
  local *Local::SocketWorker::dispatch = sub {
    my ($self, $id, $frame) = @_;
    return "has\nnewline" if $frame eq 'invalid';
    die "private worker context\n";
  };
  ($client, $server) = connection($listener);
  $host->attach('caller', $server);
  send_line($client, 'invalid');
  like(dies { $host->serve_one('caller') }, qr/invalid stream reply/, 'invalid reply is not sent');
  close $client;

  ($client, $server) = connection($listener);
  $host->attach('caller', $server);
  send_line($client, 'throws');
  is(dies { $host->serve_one('caller') } =~ /stream worker dispatch failed/ ? 1 : 0,
    1, 'worker exception is replaced with generic transport context');
  my $candidate = Local::SocketWorker->new(version => 'unused-candidate');
  is($host->replace_worker($candidate), {status => 'dispatch_uncertain'}, 'uncertain dispatch forbids handoff');
  close $client;
};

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
        is(admit_one(\@pending, $server), 'full', 'do not consume third request when queue is full');
        is(\@pending, ['2'], 'exactly one request admitted during transfer');
        is(\@output, ['one:1:1'], 'settled old reply kept, not reconstructed');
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
    is([map { read_line($client) } 1 .. 3], ['one:1:1', "$serving:2:2", "$serving:3:3"],
      'replies arrive in request order, with one effect each');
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
  is($handoff->replace_worker($candidate, timeout_ms => 1000), {status => 'timed_out'},
    'candidate does not acknowledge before bounded IPC deadline');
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
