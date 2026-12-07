package Overnet::Program::LiveHandoff;

use strictures 2;
use Moo;

use Carp         qw(croak);
use English      qw(-no_match_vars);
use Scalar::Util qw(blessed refaddr);
use Time::HiRes  qw(CLOCK_MONOTONIC clock_gettime);

our $VERSION = '0.001';

has worker             => (is => 'bare');
has max_snapshot_bytes => (is => 'bare');

no Moo;

sub BUILDARGS {
  my ($class, @args) = @_;
  my %args = _constructor_args_hash(@args);
  _check_worker($args{worker});
  my $max = $args{max_snapshot_bytes} // 1_048_576;
  _check_limit($max, 'max_snapshot_bytes');

  return {
    worker             => $args{worker},
    max_snapshot_bytes => 0 + $max,
  };
}

sub _constructor_args_hash {
  my (@args) = @_;
  return %{$args[0]} if @args == 1 && ref($args[0]) eq 'HASH';
  return @args       if @args % 2 == 0;
  croak "constructor arguments must be a hash or hash reference\n";
}

sub dispatch {
  my ($self, @args) = @_;
  if ($self->{dispatching} || $self->{updating}) {
    croak "live handoff is not accepting requests\n";
  }

  $self->{dispatching} = 1;
  my $reply;
  my $settled = eval {
    $reply = scalar $self->{worker}->dispatch(@args);
    1;
  };
  my $error = $EVAL_ERROR;
  $self->{dispatching} = 0;
  if (!$settled) {
    $self->{dispatch_uncertain} = 1;
    croak $error;
  }
  return $reply;
}

sub replace_worker {
  my ($self, $candidate, %args) = @_;
  _check_worker($candidate);
  if (refaddr($candidate) == refaddr($self->{worker})) {
    croak "candidate must differ from active worker\n";
  }
  my $timeout = $args{timeout_ms} // 5_000;
  _check_limit($timeout, 'timeout_ms');
  if ($self->{dispatching} || $self->{updating}) {
    return {status => 'busy'};
  }
  if ($self->{dispatch_uncertain}) {
    return {status => 'dispatch_uncertain'};
  }

  my $deadline = $self->_now + $timeout / 1000;
  if (exists $args{deadline_ms}) {
    my $cap = $args{deadline_ms};
    croak "deadline_ms must be an absolute monotonic millisecond timestamp\n"
      if !defined $cap || ref $cap || $cap !~ /\A[1-9][0-9]{0,14}\z/xsm;
    $deadline = $cap / 1000 if $cap / 1000 < $deadline;
    return {status => 'timed_out'} if $self->_now >= $deadline;
  }
  $self->{updating} = 1;
  my $current  = $self->{worker};
  my $status   = $self->_prepare($current, $candidate, $deadline);

  if ($status ne 'ready') {
    $self->{updating} = 0;
    return {status => $status};
  }

  # Nothing fallible or reentrant is called between preparation and this switch.
  $self->{worker}   = $candidate;
  $self->{updating} = 0;
  return {status => 'committed', retired => $current};
}

sub _prepare {
  my ($self, $current, $candidate, $deadline) = @_;
  my $phase  = 'candidate_not_ready';
  my $result = eval { $self->_stage($current, $candidate, $deadline, \$phase); };
  if ($self->_now >= $deadline) {
    return 'timed_out';
  }

  # Callback details may contain session data. Never include them in a result.
  return $result // $phase;
}

sub _stage {
  my ($self, $current, $candidate, $deadline, $phase) = @_;
  return ${$phase}   if !$candidate->ready($deadline);
  return 'timed_out' if $self->_now >= $deadline;

  ${$phase} = 'incompatible';
  my $format = $current->state_format($deadline);
  return ${$phase}   if !defined $format || ref $format || $format !~ /\A[a-zA-Z0-9_.:-]{1,80}\z/xsm;
  return 'timed_out' if $self->_now >= $deadline;
  return ${$phase}   if !$candidate->accepts_state_format($format, $deadline);
  return 'timed_out' if $self->_now >= $deadline;

  ${$phase} = 'snapshot_failed';
  my $max   = $self->{max_snapshot_bytes};
  my $state = $current->snapshot($deadline, $max);
  return ${$phase}          if !defined $state || ref $state;
  return 'timed_out'        if $self->_now >= $deadline;
  return 'invalid_snapshot' if !utf8::downgrade($state, 1) || length($state) > $max;

  ${$phase} = 'restore_failed';
  return ${$phase}   if !$candidate->restore($format, $state, $deadline);
  return 'timed_out' if $self->_now >= $deadline;

  ${$phase} = 'candidate_not_ready';
  return ${$phase} if !$candidate->ready($deadline);
  return 'ready';
}

sub _check_limit {
  my ($value, $name) = @_;
  if (ref $value || $value !~ /\A[1-9][0-9]{0,8}\z/xsm) {
    croak "$name must be a positive integer below one billion\n";
  }
  return;
}

sub _check_worker {
  my ($worker) = @_;
  if (!blessed($worker)) {
    croak "worker object is required\n";
  }
  for my $method (qw(dispatch ready state_format accepts_state_format snapshot restore)) {
    if (!$worker->can($method)) {
      croak "worker does not implement $method\n";
    }
  }
  return;
}

sub _now {
  return clock_gettime(CLOCK_MONOTONIC);
}

1;

__END__

=head1 NAME

Overnet::Program::LiveHandoff - opt-in routing of complete requests across a worker handoff

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

    my $handoff = Overnet::Program::LiveHandoff->new(worker => $current);
    my $reply = $handoff->dispatch($session_id, $request);

    my $result = $handoff->replace_worker($candidate, timeout_ms => 1000);
    if ($result->{status} eq 'committed') {
        $result->{retired}->shutdown;
    }

=head1 DESCRIPTION

The coordinator replaces one worker behind the host's stable transport at a
complete request boundary. It complements rather than replaces the host's
existing process lifecycle.

=head1 SUBROUTINES/METHODS

=head2 new

Accepts the initial C<worker> and optional C<max_snapshot_bytes> (default 1 MiB).

=head2 dispatch

Passes a complete request synchronously to the active worker and returns
its response. Dispatch during a handoff or another dispatch raises an exception.

=head2 replace_worker

Accepts a passive candidate and optionally C<timeout_ms> (default 5000).
An optional absolute monotonic C<deadline_ms> caps that budget, so preparation
started by the caller can share the same cutoff. Returns a hash reference with C<status> and, after commit,
the C<retired> worker.

=head1 CONTRACT

An embedding host retains client connections and parsing state. It calls
C<dispatch> for a complete request and writes the returned reply itself.
The coordinator is for a single serialized host loop. It does not own sockets,
run concurrently, queue work, or define the worker IPC. The host must bound
admission and buffering and provide transport backpressure. This does not
change the baseline program protocol.

The embedding pairs each service generation with a worker object. Its
C<dispatch> method completes the request and its side effects synchronously
before returning. A worker must not do independent state writes or emit client
traffic outside this call. Candidate startup is external and must be passive.
C<ready> is checked before and after restore; it must not activate the worker.

The active worker exports a format identifier via C<state_format> and an
opaque octet snapshot via C<snapshot($deadline, $max_bytes)>. Snapshotting must
not mutate live state. A candidate implements
C<accepts_state_format($format, $deadline)> and stages the snapshot with
C<restore($format, $bytes, $deadline)>. Staging must not change shared or
externally visible state. Restore acknowledges only after the handoff state
is usable. A new worker receives no client requests until commit.

Worker lifecycle calls receive an absolute monotonic deadline in seconds; the
trusted embedding must enforce it for any blocking IPC or asynchronous work.
The coordinator checks the same deadline between steps and commits only before
it expires. It cannot interrupt arbitrary Perl callbacks. Hosts must also reap
a failed/discarded candidate rather than reusing partially restored state.

Before commit, the active routing target is unchanged on refusal, timeout, or
exception. A successful replacement transfers routing in a single assignment;
the caller may then shut down the retired worker. An exceptional dispatch is not replayed and prevents a later live handoff:
its effects may be uncertain. Represent settled application errors as normal
results. The embedding records active and attempted version identities alongside
the returned status.

=head1 DIAGNOSTICS

Invalid arguments and dispatch failures raise Perl exceptions. A handoff
refusal returns a status without including snapshot or callback error details:
C<busy>, C<dispatch_uncertain>, C<candidate_not_ready>, C<incompatible>,
C<snapshot_failed>, C<invalid_snapshot>, C<restore_failed>, or C<timed_out>.
C<committed> means dispatch has switched to the candidate.

=head1 CONFIGURATION AND ENVIRONMENT

There are no module-specific environment settings.

=head1 DEPENDENCIES

Moo and modules shipped with the supported Perl.

=head1 INCOMPATIBILITIES

No baseline runtime protocol changes.

=head1 BUGS AND LIMITATIONS

Only cooperating programs behind a stable embedding can adopt this facility.
It is not recovery from host or active-worker failure.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
