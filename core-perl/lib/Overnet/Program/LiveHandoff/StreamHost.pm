package Overnet::Program::LiveHandoff::StreamHost;

use strictures 2;
use Moo;

use Carp    qw(croak);
use English qw(-no_match_vars);
use Errno   qw(EAGAIN EINTR EWOULDBLOCK);
use IO::Select;
use Scalar::Util qw(blessed);
use Socket       qw(SOCK_STREAM SOL_SOCKET SO_TYPE);
use Time::HiRes  qw(CLOCK_MONOTONIC clock_gettime);

use Overnet::Program::LiveHandoff;

our $VERSION = '0.001';

has coordinator     => (is => 'bare');
has max_frame_bytes => (is => 'bare');
has max_sessions    => (is => 'bare');
has sessions        => (is => 'bare', default => sub { {} });

no Moo;

sub BUILDARGS {
  my ($class, @args) = @_;
  my %args = _constructor_args(@args);
  my $size = $args{max_frame_bytes} // 4096;
  my $max  = $args{max_sessions}    // 64;
  _check_limit($size, 1_048_576, 'frame size');
  _check_limit($max,  4096,      'session count');
  my %controller = (worker => $args{worker});
  if (exists $args{max_snapshot_bytes}) {
    $controller{max_snapshot_bytes} = $args{max_snapshot_bytes};
  }
  return {
    coordinator     => Overnet::Program::LiveHandoff->new(%controller),
    max_frame_bytes => 0 + $size,
    max_sessions    => 0 + $max,
  };
}

sub _constructor_args {
  my (@args) = @_;
  return %{$args[0]} if @args == 1 && ref $args[0] eq 'HASH';
  return @args       if @args % 2 == 0;
  croak "constructor arguments must be a hash or hash reference\n";
}

sub _check_limit {
  my ($value, $max, $name) = @_;
  croak "invalid $name\n"
    if ref $value || $value !~ /\A[1-9][0-9]{0,8}\z/mxs || $value > $max;
  return;
}

sub attach {
  my ($self, $id, $socket) = @_;
  croak "invalid stream identifier\n"    if !defined $id || ref $id || $id !~ /\A[A-Za-z0-9_.:-]{1,80}\z/mxs;
  croak "stream identifier in use\n"     if exists $self->{sessions}{$id};
  croak "stream session limit reached\n" if keys %{$self->{sessions}} >= $self->{max_sessions};
  croak "connected raw stream socket required\n"
    if !blessed($socket)
    || !$socket->isa('IO::Socket')
    || $socket->isa('IO::Socket::SSL')
    || !defined fileno($socket)
    || !defined($socket->peername);
  my $type = getsockopt($socket, SOL_SOCKET, SO_TYPE);
  croak "connected raw stream socket required\n"
    if !defined $type || unpack('i', $type) != SOCK_STREAM;
  for my $session (values %{$self->{sessions}}) {
    croak "stream socket already attached\n" if fileno($session->{socket}) == fileno($socket);
  }
  croak "could not configure nonblocking stream\n" if !defined $socket->blocking(0);
  $self->{sessions}{$id} = {socket => $socket, input => q{}, output => q{}};
  return;
}

sub close_session {
  my ($self, $id) = @_;
  my $session = delete $self->{sessions}{$id};
  if ($session) {
    return close $session->{socket};
  }
  return;
}

sub replace_worker {
  my ($self, @args) = @_;
  return $self->{coordinator}->replace_worker(@args);
}

sub serve_one {
  my ($self, $id, %args) = @_;
  my $s       = $self->{sessions}{$id} or croak "unknown stream session\n";
  my $timeout = $args{timeout_ms} // 5000;
  _check_limit($timeout, 60_000, 'stream I/O timeout');

  # Keep a settled reply until it is written; never dispatch a second request
  # while bytes from the first reply are still pending for this connection.
  my $deadline = clock_gettime(CLOCK_MONOTONIC) + $timeout / 1000;
  if (length $s->{output}) {
    return $self->_flush_output($id, $s, $deadline);
  }

  my $state = $self->_read_frame($id, $s, $deadline);
  return $state if $state ne 'frame';
  my $length = index($s->{input}, "\n");
  my $frame  = substr($s->{input}, 0, $length + 1, q{});
  chop $frame;
  my $reply;
  my $settled = eval {
    $reply = $self->{coordinator}->dispatch($id, $frame);
    1;
  };
  if (!$settled) {
    $self->close_session($id);
    croak "stream worker dispatch failed\n";
  }
  if (!defined $reply
    || ref $reply
    || !utf8::downgrade($reply, 1)
    || $reply =~ /\n/mxs
    || length($reply) > $self->{max_frame_bytes}) {
    return $self->_fail_session($id, 'invalid stream reply');
  }
  $s->{output} = "$reply\n";
  return $self->_flush_output($id, $s, $deadline);
}

sub _read_frame {
  my ($self, $id, $s, $deadline) = @_;
  my $max = $self->{max_frame_bytes};
  while (1) {
    return 'frame' if index($s->{input}, "\n") >= 0;
    my $space = $max + 1 - length($s->{input});
    return $self->_fail_session($id, 'stream request exceeds frame limit') if $space <= 0;
    return 'idle'                                                          if !_await($s->{socket}, $deadline, 0);

    my $count = sysread($s->{socket}, my $chunk, $space);
    if (!defined $count) {
      next if _retryable();
      return $self->_fail_session($id, 'stream read failed');
    }
    if ($count == 0) {
      return $self->_fail_session($id, 'truncated stream frame') if length $s->{input};
      $self->close_session($id);
      return 'closed';
    }
    $s->{input} .= $chunk;
  }
  return;
}

sub _flush_output {
  my ($self, $id, $s, $deadline) = @_;
  local $SIG{PIPE} = 'IGNORE';
  while (length $s->{output}) {
    return 'pending' if !_await($s->{socket}, $deadline, 1);
    my $written = syswrite $s->{socket}, $s->{output};
    if (!defined $written) {
      next if _retryable();
      return $self->_fail_session($id, 'stream write failed');
    }
    return $self->_fail_session($id, 'stream write failed') if $written == 0;
    substr($s->{output}, 0, $written, q{});
  }
  return 'served';
}

sub _await {
  my ($socket, $deadline, $writing) = @_;
  my $select = IO::Select->new($socket);
  while (1) {
    my $remaining = $deadline - clock_gettime(CLOCK_MONOTONIC);
    return 0 if $remaining <= 0;
    local $OS_ERROR = 0;
    my @ready = $writing ? $select->can_write($remaining) : $select->can_read($remaining);
    return 1 if @ready;
    next     if $OS_ERROR == EINTR;
    return 0;
  }
  return;
}

sub _retryable {
  return $OS_ERROR == EINTR || $OS_ERROR == EAGAIN || $OS_ERROR == EWOULDBLOCK;
}

sub _fail_session {
  my ($self, $id, $error) = @_;
  $self->close_session($id);
  croak "$error\n";
}

1;

__END__

=head1 NAME

Overnet::Program::LiveHandoff::StreamHost - retain raw streams across a worker replacement

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

    my $host = Overnet::Program::LiveHandoff::StreamHost->new(worker => $active);
    $host->attach('client-1', $accepted_socket);
    $host->serve_one('client-1');
    my $result = $host->replace_worker($ready_candidate);
    $host->serve_one('client-1');

=head1 DESCRIPTION

A serialized embedding can keep accepted streams and their framing buffers
outside replaceable workers. This adapter forwards one newline-delimited
octet request via C<dispatch($session_id, $frame)> and frames the returned
octet reply with a newline. The delimiter is not passed to the worker.
There is no implicit decoding, command parsing, or worker replay.

=head1 SUBROUTINES/METHODS

=head2 new

Takes the active C<worker> and optional C<max_sessions> (64 by default),
C<max_frame_bytes> (4096), and coordinator C<max_snapshot_bytes>.

=head2 attach

C<attach($id, $accepted_socket)> transfers ownership of a connected,
non-TLS socket to the host. It changes the socket to nonblocking and
requires exclusive access to its raw reads and writes. An embedding must
accept the socket and schedule sessions itself.

=head2 close_session

C<close_session($id)>
forgets the framing buffers and closes the socket.

=head2 serve_one

C<serve_one($id, timeout_ms =E<gt> 5000)> gives transport I/O one
monotonic deadline. It returns C<idle> if no full request has arrived,
C<pending> if a settled reply is not yet fully written, C<served> when
a reply is written, and C<closed> on clean EOF between frames. A second
call first flushes an earlier settled reply without redispatching it.
Invalid frames/replies and worker or disconnect errors close the session
and raise a generic exception. Worker dispatch must enforce its own
bounded completion; the transport timeout cannot interrupt a callback.

=head2 replace_worker

Delegates to L<Overnet::Program::LiveHandoff>. Socket
and framing state do not move; only dispatch ownership changes. The caller
must start passive candidates, enforce worker IPC deadlines, and clean up
a refused candidate or a committed operation's retired worker.

=head1 DIAGNOSTICS

Invalid arguments or stream/worker failures raise an exception; errors
from worker dispatch are not exposed to the peer.

=head1 CONFIGURATION AND ENVIRONMENT

Configuration is supplied to the constructor.

=head1 DEPENDENCIES

L<Moo>, L<strictures>, and L<Overnet::Program::LiveHandoff>.

=head1 INCOMPATIBILITIES

TLS socket objects and unframed application streams are not accepted.

=head1 BUGS AND LIMITATIONS

Do not use concurrently or from inside a worker callback. Each session
holds bounded frame bytes and at most one pending reply. The caller
provides acceptance, scheduling, authentication, TLS termination, worker
IPC, deployment integration, and the generation update trigger.
This is not continuity across restart of the transport host.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
