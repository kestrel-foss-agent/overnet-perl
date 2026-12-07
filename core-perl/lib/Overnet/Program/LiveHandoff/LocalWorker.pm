package Overnet::Program::LiveHandoff::LocalWorker;

use strictures 2;
use Moo;
use Carp           qw(croak);
use English        qw(-no_match_vars);
use Errno          qw(ECHILD);
use File::Basename qw(dirname);
use File::Temp     qw(tempfile);
use POSIX          qw(WNOHANG);
use Time::HiRes    qw(CLOCK_MONOTONIC clock_gettime sleep);
use Overnet::Program::LiveHandoff;
use Overnet::Program::LiveHandoff::ReleaseSelector;
use Overnet::Program::LiveHandoff::WorkerIPC;

our $VERSION = '0.001';

has status_file       => (is => 'bare');
has settled_selection => (is => 'bare');
has last_receipt      => (is => 'bare');
has selector          => (is => 'bare', required => 1);
has releases          => (is => 'bare', required => 1);
has libraries         => (is => 'bare', default  => sub { [] });
has coordinator       => (is => 'bare');
has live              => (is => 'bare');
has observed_selector => (is => 'bare');
has generation        => (is => 'bare', default => sub {0});
has next_poll         => (is => 'bare', default => sub {0});
has pending_reap      => (is => 'bare', default => sub { [] });

no Moo;

sub BUILDARGS {
  my ($class, @args) = @_;
  return {%{$args[0]}} if @args == 1 && ref $args[0] eq 'HASH';
  return {@args}       if @args % 2 == 0;
  croak "invalid local worker options\n";
}

sub poll {
  my ($self) = @_;
  my $now = clock_gettime(CLOCK_MONOTONIC);
  return if $self->{next_poll} > $now;
  $self->{next_poll} = $now + 0.5;
  @{$self->{pending_reap}} = grep { !_try_reap($_) } @{$self->{pending_reap}};
  return if @{$self->{pending_reap}};
  $self->_retire_inactive;
  # Do not lose an unreported decision by accepting another request.
  $self->_write_receipt;
  return if defined $self->{last_receipt};
  my $selector  = 'Overnet::Program::LiveHandoff::ReleaseSelector';
  my $selection = eval { $selector->read_request($self->{selector}) };
  my $key =
      $selection && defined $selection->{request}
    ? $selection->{digest} . $selection->{request}
    : undef;

  if (!$self->{observed_selector}) {
    $self->{observed_selector} = 1;

    # A receipt records a past host's decision, not authorization to start
    # code in this host. Ignore even a previously committed selector.
    $self->{settled_selection} = $key;
    return;
  }
  return if !defined $key;
  my $digest = $selection->{digest};
  return if $key eq ($self->{settled_selection} || q{});
  my $deadline_ms = $selection->{deadline_ms};
  return $self->_settle_selection($selection, $key, 'rejected', 'missing-deadline') if !defined $deadline_ms;
  my $clock_id = $selector->clock_id;
  return $self->_settle_selection($selection, $key, 'rejected', 'clock-mismatch')
    if !defined $clock_id || $clock_id ne $selection->{clock_id};
  return $self->_settle_selection($selection, $key, 'rejected', 'expired') if _expired($deadline_ms);
  if ($self->{live} && $self->{live}{digest} eq $digest) {
    return $self->_settle_selection($selection, $key, 'committed', 'already-active');
  }
  my $stage = eval { $selector->stage_request($selection, $self->{releases}) };
  return $self->_settle_selection($selection, $key, 'rejected', 'invalid-artifact') if !$stage;
  return $self->_settle_selection($selection, $key, 'rejected', 'expired') if _expired($deadline_ms);
  my $launched = eval {
    $selector->launch(staged => $stage, generation => ++$self->{generation}, trusted_libraries => $self->{libraries});
  };
  if (!$launched) {
    return $self->_settle_selection($selection, $key, 'rejected', 'launch-failed');
  }
  my $ipc = eval {
    Overnet::Program::LiveHandoff::WorkerIPC->new(
      reader              => $launched->{reader},
      writer              => $launched->{writer},
      generation          => $self->{generation},
      dispatch_timeout_ms => 80,
    );
  };
  my $promoted = _expired($deadline_ms) ? 'expired' : $ipc ? $self->_promote($ipc, $deadline_ms) : 'candidate-failed';
  if ($promoted ne 'committed') {
    $self->_stop_process($launched);
    return $self->_settle_selection($selection, $key, 'rejected', $promoted);
  }
  my $old = $self->{live};
  $self->{live} = {%{$launched}, digest => $digest, ipc => $ipc};
  $self->_stop_process($old);
  return $self->_settle_selection($selection, $key, 'committed', 'promoted');
}

sub _settle_selection {
  my ($self, $selection, $key, $status, $reason) = @_;
  $self->{settled_selection} = $key;
  $self->{last_receipt}      = join(q{ }, $selection->{request}, $selection->{digest}, $status, $reason);
  $self->_write_receipt;
  return;
}

sub _write_receipt {
  my ($self) = @_;
  my $path   = $self->{status_file};
  my $text   = $self->{last_receipt};
  return if !defined $text;
  if (!defined $path || $path !~ /\A\/[^\x00-\x1f]+\z/mxs) {
    delete $self->{last_receipt};
    return;
  }
  my $temporary;
  my $ok = eval {
    my $handle;
    ($handle, $temporary) = tempfile('.worker-status-XXXXXX', DIR => dirname($path), UNLINK => 0);
    print {$handle} "$text\n" or croak "write local worker receipt failed\n";
    close $handle             or croak "close local worker receipt failed\n";
    chmod 0x1a4, $temporary or croak "make local worker receipt readable\n";
    rename $temporary, $path or croak "publish local worker receipt failed\n";
    1;
  };
  if ($ok) {
    delete $self->{last_receipt};
  }
  elsif (defined $temporary) {
    unlink $temporary or return;
  }
  return;
}

sub _expired {
  my ($deadline_ms) = @_;
  return clock_gettime(CLOCK_MONOTONIC) >= $deadline_ms / 1000;
}

sub _promote {
  my ($self, $ipc, $deadline_ms) = @_;
  if (!$self->{coordinator}) {
    my $deadline = clock_gettime(CLOCK_MONOTONIC) + 0.25;
    $deadline = $deadline_ms / 1000 if $deadline_ms / 1000 < $deadline;
    my $candidate = eval {
      $ipc->ready($deadline) ? Overnet::Program::LiveHandoff->new(worker => $ipc) : undef;
    };
    return 'expired' if _expired($deadline_ms);
    return 'candidate-failed' if !$candidate || clock_gettime(CLOCK_MONOTONIC) >= $deadline;
    $self->{coordinator} = $candidate;
    return 'committed';
  }
  my $result = eval { $self->{coordinator}->replace_worker($ipc, timeout_ms => 250, deadline_ms => $deadline_ms) };
  return 'committed' if $result && $result->{status} eq 'committed';
  return _expired($deadline_ms) ? 'expired' : 'candidate-failed';
}

sub dispatch_read_only {
  my ($self, $request) = @_;
  return if !$self->{coordinator};
  my $result = eval { $self->{coordinator}->dispatch($request) };
  $self->_retire_inactive;
  return $result;
}

sub _retire_inactive {
  my ($self) = @_;
  my $live = $self->{live};
  return if !$live;
  my $exited = _try_reap($live->{pid});
  return if !$exited && !$live->{ipc}->failed;
  delete $self->{coordinator};
  delete $self->{live};
  $self->_stop_process($live, $exited);
  return;
}

sub stop {
  my ($self) = @_;
  delete $self->{coordinator};
  $self->_stop_process(delete $self->{live});
  return;
}

sub _try_reap {
  my ($pid) = @_;
  local $OS_ERROR = 0;
  my $result = waitpid($pid, WNOHANG);
  return $result == $pid || ($result < 0 && $OS_ERROR == ECHILD);
}

sub _stop_process {
  my ($self, $process, $reaped) = @_;
  return if !$process;
  my $pid = $process->{pid};
  for my $handle (@{$process}{qw(writer reader errors)}) {
    next if !$handle || close $handle;
  }
  return if $reaped || _try_reap($pid);
  kill 'TERM', $pid;
  sleep 0.01;
  return if _try_reap($pid);
  kill 'KILL', $pid;
  sleep 0.01;
  if (!_try_reap($pid)) {
    push @{$self->{pending_reap}}, $pid;
  }
  return;
}

1;

__END__

=head1 NAME

Overnet::Program::LiveHandoff::LocalWorker - private bounded local read-only worker lifecycle

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

    $worker->poll;

=head1 DESCRIPTION

An embedding can poll the explicitly configured local worker selector and
dispatch bounded read-only projections. Failed selection leaves the active
worker in service. An exited or failed worker is retired without replaying
its request or reloading the last selector. The host starts with its built-in
behavior and waits for a fresh request after its first poll. A historical
receipt is not startup authorization. The embedding must keep privileged
effects outside the worker and make the trusted operator its only selector
writer. Each request needs a fresh identifier, a monotonic deadline in
milliseconds and the inode of the shared Linux time namespace.

=head1 SUBROUTINES/METHODS

=head2 BUILDARGS

Normalizes constructor arguments.

=head2 poll

Checks for a versioned local artifact no more than twice per second.

=head2 dispatch_read_only

Returns a settled worker projection, or undef on failure. No replay.

=head2 stop

Retires the local worker during service shutdown.

=head1 DIAGNOSTICS

Failed candidates do not replace the active worker.

=head1 CONFIGURATION AND ENVIRONMENT

Use trusted absolute release and dependency paths.

=head1 DEPENDENCIES

L<Overnet::Program::LiveHandoff>, L<Overnet::Program::LiveHandoff::ReleaseSelector> and
L<Overnet::Program::LiveHandoff::WorkerIPC>.

=head1 INCOMPATIBILITIES

Not a general process supervisor or deployment API.

=head1 BUGS AND LIMITATIONS

Private experiment. Selector I/O uses the local filesystem; scheduling
and process/watchdog policy remain the responsibility of the embedding.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
