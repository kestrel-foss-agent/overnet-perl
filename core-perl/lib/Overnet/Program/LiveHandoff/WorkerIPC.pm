package Overnet::Program::LiveHandoff::WorkerIPC;

use strictures 2;
use Moo;
use Carp       qw(croak);
use English    qw(-no_match_vars);
use Errno      qw(EAGAIN EINTR EWOULDBLOCK);
use IO::Handle ();
use IO::Select;
use JSON        ();
use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime);

my %OPERATION = map { $_ => 1 } qw(ready snapshot restore dispatch);

our $VERSION = '0.001';

has reader              => (is => 'ro', required => 1);
has writer              => (is => 'ro', required => 1);
has dispatch_timeout_ms => (is => 'ro', default  => sub {1000});
has generation          => (is => 'ro', required => 1);
has max_message         => (is => 'ro', default  => sub {65_536});
has request_id          => (is => 'rw', default  => sub {0});
has failed              => (is => 'rw', default  => sub {0});

no Moo;

sub BUILDARGS {
  my ($class, @args) = @_;
  return {%{$args[0]}} if @args == 1 && ref $args[0] eq 'HASH';
  return {@args}       if @args % 2 == 0;
  croak "invalid worker IPC constructor arguments\n";
}

sub BUILD {
  my ($self) = @_;
  _correlation($self->generation) or croak "invalid IPC generation\n";
  my $dispatch_timeout = $self->dispatch_timeout_ms;
  croak "invalid IPC dispatch timeout\n" if !_correlation($dispatch_timeout) || $dispatch_timeout > 10_000;
  my $limit = $self->max_message;
  croak "invalid IPC frame limit\n" if !_correlation($limit) || $limit > 1_048_576;
  for my $handle ($self->reader, $self->writer) {
    croak "nonblocking IPC handle required\n" if !defined $handle->blocking(0);
  }
  return;
}

sub _shares_pipe_with {
  my ($self, $other) = @_;
  my %existing = map { $_ => 1 } grep {defined} map { fileno($_) } ($other->reader, $other->writer);
  for my $fd (map { fileno($_) } ($self->reader, $self->writer)) {
    return 1 if defined $fd && $existing{$fd};
  }
  return 0;
}

sub ready {
  my ($self, $deadline) = @_;
  return $self->_call('ready', undef, $deadline) eq 'ready';
}

sub state_format {
  return 'duplex-json-v1';
}

sub accepts_state_format {
  my ($self, $format) = @_;
  return $format eq $self->state_format;
}

sub snapshot {
  my ($self, $deadline) = @_;
  return $self->_call('snapshot', undef, $deadline);
}

sub restore {
  my ($self, $format, $state, $deadline) = @_;
  return 0 if !$self->accepts_state_format($format);
  return $self->_call('restore', $state, $deadline) eq 'stored';
}

sub dispatch {
  my ($self, $event) = @_;
  return $self->_call('dispatch', $event, clock_gettime(CLOCK_MONOTONIC) + $self->dispatch_timeout_ms / 1000);
}

sub _call {
  my ($self, $operation, $body, $deadline) = @_;
  croak "worker IPC unavailable\n" if $self->failed;
  my $id = $self->request_id + 1;
  $self->request_id($id);
  my $result = eval {
    my $request = {generation => $self->generation, id => $id, operation => $operation, body => $body};
    $self->_send($request, $deadline);
    my $reply = $self->_receive($deadline);
    croak "worker IPC deadline\n" if clock_gettime(CLOCK_MONOTONIC) >= $deadline;
    croak "IPC reply correlation failed\n"
      if $reply->{generation} ne $request->{generation}
      || $reply->{id} ne $id
      || $reply->{operation} ne $operation;
    $reply;
  };
  if (!$result) {
    $self->failed(1);
    croak "worker IPC settlement failed\n";
  }
  return $result->{body};
}

sub _correlation {
  my ($id) = @_;
  return defined $id && !ref $id && $id =~ /\A[1-9][0-9]{0,8}\z/mxs;
}

sub _send {
  my ($self, $message, $deadline) = @_;
  my $json  = JSON->new->utf8->encode($message);
  my $bytes = length $json;
  croak "worker IPC frame exceeds limit\n" if !$bytes || $bytes > $self->max_message;
  _write_exact($self->writer, pack('N', $bytes) . $json, $deadline);
  return;
}

sub _receive {
  my ($self, $deadline) = @_;
  my $header = _read_exact($self->reader, 4, $deadline);
  my $size   = unpack 'N', $header;
  croak "worker IPC frame exceeds limit\n" if !$size || $size > $self->max_message;
  my $parser  = JSON->new->utf8->max_depth(12);
  my $message = $parser->decode(_read_exact($self->reader, $size, $deadline));
  croak "invalid worker IPC envelope\n"
    if ref $message ne 'HASH'
    || keys %{$message} != 4
    || !_correlation($message->{generation})
    || !_correlation($message->{id})
    || !defined $message->{operation}
    || ref $message->{operation}
    || !$OPERATION{$message->{operation}}
    || !exists $message->{body};
  return $message;
}

sub _read_exact {
  my ($handle, $size, $deadline) = @_;
  my $data = q{};
  while (length($data) < $size) {
    _ready($handle, 0, $deadline);
    my $count = sysread($handle, my $chunk, $size - length($data));
    if (!defined $count) {
      next if _retryable();
      croak "worker IPC read failed\n";
    }
    croak "worker IPC disconnected\n" if !$count;
    $data .= $chunk;
  }
  return $data;
}

sub _write_exact {
  my ($handle, $data, $deadline) = @_;
  local $SIG{PIPE} = 'IGNORE';
  my $offset = 0;
  while ($offset < length $data) {
    _ready($handle, 1, $deadline);
    my $size = syswrite($handle, $data, length($data) - $offset, $offset);
    if (!defined $size) {
      next if _retryable();
      croak "worker IPC write failed\n";
    }
    croak "worker IPC write failed\n" if !$size;
    $offset += $size;
  }
  return;
}

sub _ready {
  my ($handle, $writing, $deadline) = @_;
  my $selector = IO::Select->new($handle);
  while (1) {
    my $remaining = $deadline - clock_gettime(CLOCK_MONOTONIC);
    croak "worker IPC deadline\n" if $remaining <= 0;
    local $OS_ERROR = 0;
    my @ready = $writing ? $selector->can_write($remaining) : $selector->can_read($remaining);
    return 1 if @ready;
    next     if $OS_ERROR == EINTR;
    croak "worker IPC deadline\n";
  }
  return;
}

sub _retryable {
  return $OS_ERROR == EAGAIN || $OS_ERROR == EWOULDBLOCK || $OS_ERROR == EINTR;
}

1;

__END__

=head1 NAME

Overnet::Program::LiveHandoff::WorkerIPC - private bounded worker transport experiment

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

    # An embedding supplies dedicated pipes, process lifecycle and a fresh generation.

=head1 DESCRIPTION

Serializes one request at a time over nonblocking pipes. Reads the size
before accepting payload bytes and treats missing or mismatched replies
as uncertain. Process supervision and transport polling stay in the embedding.

=head1 SUBROUTINES/METHODS

=head2 BUILDARGS

Normalizes construction arguments.

=head2 BUILD

Validates generation, limits and nonblocking handles.

=head2 ready

Checks that the candidate responds to the readiness operation.

=head2 state_format

Returns the experimental state format.

=head2 accepts_state_format

Checks whether a state format is recognized.

=head2 snapshot

Fetches an opaque state string with the supplied monotonic deadline.

=head2 restore

Stages an opaque state string with the supplied monotonic deadline.

=head2 dispatch_timeout_ms

The configured ordinary dispatch deadline in milliseconds.

=head2 dispatch

Sends a complete event and returns a settled response.

=head1 DIAGNOSTICS

An uncertain reply poisons the endpoint and reports a generic error.

=head1 CONFIGURATION AND ENVIRONMENT

Supply the pipes, generation and optional maximum frame size at construction.

=head1 DEPENDENCIES

L<Moo>, L<strictures>, and L<JSON>.

=head1 INCOMPATIBILITIES

No concurrent calls or asynchronous replies.

=head1 BUGS AND LIMITATIONS

Private experiment, not a service ABI.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
