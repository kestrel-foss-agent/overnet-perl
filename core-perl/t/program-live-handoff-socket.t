use strictures 2;
use Test2::V0;

use FindBin;
use IO::Socket::INET;
use IO::Select;
use Overnet::Program::LiveHandoff;

{
  package Local::SocketWorker;

  use Moo;
  use Carp qw(croak);
  use English qw(-no_match_vars);
  use IO::Select;
  use IPC::Open2;
  use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime);

  has version  => (is => 'ro', required => 1);
  has on_stage => (is => 'ro');
  has pid      => (is => 'rw');
  has reader   => (is => 'rw');
  has writer   => (is => 'rw');

  no Moo;

  sub start {
    my ($self) = @_;
    my ($r, $w);
    my $pid = open2($r, $w, $EXECUTABLE_NAME, "$FindBin::Bin/program-fixtures/handoff-worker.pl", $self->version);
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
      waitpid $self->pid, 0;
      $self->pid(undef);
    }
    return;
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

done_testing;
