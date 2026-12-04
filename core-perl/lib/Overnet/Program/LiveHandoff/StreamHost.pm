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

has duplex_sequence    => (is => 'bare', default => sub {0});
has duplex_recipient   => (is => 'bare', default => sub {0});
has duplex_failed      => (is => 'bare', default => sub {0});
has duplex_max_bytes   => (is => 'bare');
has bound_channel      => (is => 'bare');
has highest_generation => (is => 'bare');
has coordinator        => (is => 'bare');
has max_frame_bytes    => (is => 'bare');
has max_sessions       => (is => 'bare');
has sessions           => (is => 'bare', default => sub { {} });

no Moo;

sub BUILDARGS {
  my ($class, @args) = @_;
  my %args = _constructor_args(@args);
  my $size = $args{max_frame_bytes} // 4096;
  my $max  = $args{max_sessions}    // 64;
  _check_limit($size, 1_048_576, 'frame size');
  _check_limit($max,  4096,      'session count');
  my $queue_size = $args{duplex_max_bytes} // 16_384;
  _check_limit($queue_size, 1_048_576, 'duplex queue size');
  croak "stream aggregate buffer limit exceeded\n"
    if $max * ($queue_size + $size + 1 + ($queue_size < 16_384 ? $queue_size : 16_384)) > 67_108_864;
  my %controller = (worker => $args{worker});

  if (exists $args{max_snapshot_bytes}) {
    $controller{max_snapshot_bytes} = $args{max_snapshot_bytes};
  }
  my $binding = _is_worker_channel($args{worker}) ? $args{worker} : undef;
  return {
    bound_channel      => $binding,
    highest_generation => $binding ? $binding->generation : undef,
    duplex_max_bytes   => 0 + $queue_size,
    coordinator        => Overnet::Program::LiveHandoff->new(%controller),
    max_frame_bytes    => 0 + $size,
    max_sessions       => 0 + $max,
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
  return $self->_attach_stream($id, $socket, 0);
}

sub _attach_stream {
  my ($self, $id, $socket, $tls) = @_;
  croak "invalid stream identifier\n"    if !defined $id || ref $id || $id !~ /\A[A-Za-z0-9_.:-]{1,80}\z/mxs;
  croak "stream identifier in use\n"     if exists $self->{sessions}{$id};
  croak "stream session limit reached\n" if keys %{$self->{sessions}} >= $self->{max_sessions};
  croak "connected raw stream socket required\n"
    if !blessed($socket)
    || !$socket->isa('IO::Socket')

    || $tls != !!$socket->isa('IO::Socket::SSL')
    || !defined fileno($socket)
    || !defined($socket->peername);
  croak "completed TLS handshake required\n" if $tls && !_tls_connected($socket);
  my $type = getsockopt($socket, SOL_SOCKET, SO_TYPE);
  croak "connected raw stream socket required\n"
    if !defined $type || unpack('i', $type) != SOCK_STREAM;
  for my $session (values %{$self->{sessions}}) {
    croak "stream socket already attached\n" if fileno($session->{socket}) == fileno($socket);
  }
  croak "could not configure nonblocking stream\n" if !defined $socket->blocking(0);
  $self->{sessions}{$id} = {socket => $socket, input => q{}, output => q{}, tls => $tls};
  return;
}

sub _tls_connected {
  my ($socket) = @_;
  my $opened   = $socket->opened;
  my $cipher   = $socket->get_cipher;
  return $opened && $opened > 0 && $cipher && $cipher ne '(NONE)';
}

sub close_session {
  my ($self, $id) = @_;
  my $session = delete $self->{sessions}{$id};
  if ($session) {
    return $session->{socket}->close(SSL_no_shutdown => 1) if $session->{tls};
    return close $session->{socket};
  }
  return;
}

sub _is_worker_channel {
  my ($worker) = @_;
  return (blessed($worker) || q{}) eq 'Overnet::Program::LiveHandoff::WorkerIPC';
}

sub replace_worker {
  my ($self, @args) = @_;
  return {status => 'dispatch_uncertain'}            if $self->{duplex_failed};
  return $self->{coordinator}->replace_worker(@args) if !$self->{bound_channel};
  return $self->_replace_bound_channel(@args);
}

sub _replace_bound_channel {
  my ($self, $candidate, @args) = @_;
  return {status => 'unbound_candidate'} if !_is_worker_channel($candidate);
  return {status => 'stale_generation'}  if $candidate->generation <= $self->{highest_generation};
  return {status => 'unbound_candidate'} if $candidate->_shares_pipe_with($self->{bound_channel});

  # A generation that entered staging is never recycled, even on abort.
  $self->{highest_generation} = $candidate->generation;
  my $result = $self->{coordinator}->replace_worker($candidate, @args);
  if ($result->{status} eq 'committed') {
    $self->{bound_channel} = $candidate;
  }
  return $result;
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

# Private continuation experiment. The listener/loop remains the only caller.
# Socket handles and ordered bytes never pass to the worker.
sub _attach_recipient {
  my ($self, $socket, %options) = @_;
  croak "recipient identifier space exhausted\n" if $self->{duplex_recipient} >= 1_000_000_000;
  my $id = 'recipient-' . ++$self->{duplex_recipient};
  $self->_attach_stream($id, $socket, $options{tls} ? 1 : 0);
  return $id;
}

sub _dispatch_input {
  my ($self, $id, $timeout) = @_;
  croak "duplex dispatch unavailable\n" if $self->{duplex_failed};
  my $session = $self->{sessions}{$id} or croak "unknown stream session\n";
  _check_limit($timeout, 60_000, 'stream I/O timeout');
  my $state = $self->_read_frame($id, $session, clock_gettime(CLOCK_MONOTONIC) + $timeout / 1000);
  return $state if $state ne 'frame';
  my $frame = substr($session->{input}, 0, index($session->{input}, "\n") + 1, q{});
  chop $frame;
  return $self->_settle_event({kind => 'client', origin => $id, octets => $frame});
}

sub _dispatch_source {
  my ($self, $id, $data) = @_;
  croak "invalid source identifier\n" if !defined $id || ref $id || $id !~ /\A[A-Za-z0-9_.:-]{1,80}\z/mxs;
  croak "invalid source payload\n"
    if !defined $data
    || ref $data
    || !utf8::downgrade($data, 1)
    || length($data) > $self->{max_frame_bytes};
  return $self->_settle_event({kind => 'source', origin => $id, octets => $data});
}

sub _settle_event {
  my ($self, $event) = @_;
  croak "duplex dispatch unavailable\n" if $self->{duplex_failed};
  croak "event sequence exhausted\n"    if $self->{duplex_sequence} >= 1_000_000_000;
  $event->{sequence} = ++$self->{duplex_sequence};
  my $batch;
  my $ok = eval {
    $batch = $self->{coordinator}->dispatch($event);
    1;
  };
  return $self->_fail_duplex if !$ok;
  my $pending = $self->_validate_batch($batch);
  return $self->_enqueue_batch($pending);
}

sub _validate_batch {
  my ($self, $batch) = @_;
  return $self->_fail_duplex if ref $batch ne 'ARRAY' || @{$batch} > 256;
  my %pending;
  my $bytes = 0;
  for my $action (@{$batch}) {
    return $self->_fail_duplex if ref $action ne 'HASH' || keys %{$action} != 2;
    my ($target, $frame) = @{$action}{qw(recipient octets)};
    return $self->_fail_duplex
      if !defined $target
      || ref $target
      || $target !~ /\Arecipient-[1-9][0-9]{0,9}\z/mxs
      || !defined $frame
      || ref $frame
      || !utf8::downgrade($frame, 1)
      || $frame =~ /\n/mxs
      || length($frame) > $self->{max_frame_bytes};
    $bytes += length($frame) + 1;
    return $self->_fail_duplex if $bytes > 1_048_576;
    next                       if !exists $self->{sessions}{$target};    # A retired ID never means a newer socket.
    $pending{$target} .= "$frame\n";
  }
  return \%pending;
}

sub _enqueue_batch {
  my ($self, $pending) = @_;
  my @overflow;
  for my $id (sort keys %{$pending}) {
    my $session = $self->{sessions}{$id};
    if (length($session->{output}) + length($pending->{$id}) > $self->{duplex_max_bytes}) {
      $self->close_session($id);
      push @overflow, $id;
      next;
    }
    $session->{output} .= $pending->{$id};
  }

  # The embedding reports overflow as a disconnect; a settled batch is never retried.
  return {status => 'settled', overflow => \@overflow};
}

sub _fail_duplex {
  my ($self) = @_;
  $self->{duplex_failed} = 1;
  croak "duplex settlement failed\n";
}

sub _drain_recipient {
  my ($self, $id, $timeout) = @_;
  my $session = $self->{sessions}{$id} or croak "unknown stream session\n";
  _check_limit($timeout, 60_000, 'stream I/O timeout');
  return $self->_flush_output($id, $session, clock_gettime(CLOCK_MONOTONIC) + $timeout / 1000);
}

sub _read_frame {
  my ($self, $id, $s, $deadline) = @_;
  return 'pending' if exists $s->{tls_chunk};
  my $max = $self->{max_frame_bytes};
  while (1) {
    return 'frame' if index($s->{input}, "\n") >= 0;
    my $space = $max + 1 - length($s->{input});
    return $self->_fail_session($id, 'stream request exceeds frame limit') if $space <= 0;
    return 'idle'                                                          if !_stream_ready($s, $deadline, 0);
    my $chunk;
    my $count = $s->{tls} ? $s->{socket}->sysread($chunk, $space) : sysread($s->{socket}, $chunk, $space);
    if (!defined $count) {
      next if _stream_retry($s, 0);
      return $self->_fail_session($id, 'stream read failed');
    }
    delete $s->{tls_read_wants_write};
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
  return 'pending' if $s->{tls_read_wants_write};
  while (length $s->{output}) {
    return 'pending' if !_stream_ready($s, $deadline, 1);
    my $written = $s->{tls} ? _tls_write($s) : syswrite($s->{socket}, $s->{output});
    if (!defined $written) {
      next if _stream_retry($s, 1);
      return $self->_fail_session($id, 'stream write failed');
    }
    return $self->_fail_session($id, 'stream write failed') if $written == 0;
    delete @{$s}{qw(tls_chunk tls_write_wants_read)};
    substr($s->{output}, 0, $written, q{});
  }
  return 'served';
}

sub _tls_write {
  my ($s) = @_;

  # A WANT retry must reuse exactly the same bytes even if more output arrives.
  $s->{tls_chunk} //= substr($s->{output}, 0, 16_384);
  return $s->{socket}->syswrite($s->{tls_chunk});
}

sub _stream_ready {
  my ($s, $deadline, $writing) = @_;
  my $direction = $writing;
  if ($s->{tls}) {
    $direction = $writing ? !$s->{tls_write_wants_read} : !!$s->{tls_read_wants_write};
    return 0 if clock_gettime(CLOCK_MONOTONIC) >= $deadline;
    return 1 if !$writing && !$direction && $s->{socket}->pending;
  }
  return _await($s->{socket}, $deadline, $direction);
}

sub _stream_retry {
  my ($s, $writing) = @_;
  return _retryable() if !$s->{tls};
  my $socket     = $s->{socket};
  my $want_read  = $socket->want_read;
  my $want_write = $socket->want_write;
  if ($writing) {
    $s->{tls_write_wants_read} = !!$want_read;
  } else {
    $s->{tls_read_wants_write} = !!$want_write;
  }
  return $want_read || $want_write;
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

Public raw attachment does not accept TLS socket objects or unframed streams.
The private duplex experiment can take ownership of already-negotiated TLS
sockets; it does not perform handshake configuration or graceful close-notify.

=head1 BUGS AND LIMITATIONS

Do not use concurrently or from inside a worker callback. Each session
holds bounded frame bytes and at most one pending reply. The caller
provides acceptance, scheduling, authentication, TLS handshakes, worker
IPC, deployment integration, and the generation update trigger.
This is not continuity across restart of the transport host.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
