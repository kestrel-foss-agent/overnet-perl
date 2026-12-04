package Overnet::Program::LiveHandoff::LocalWorker;

use strictures 2;
use Moo;
use Carp           qw(croak);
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
has rejected          => (is => 'bare');
has generation        => (is => 'bare', default => sub {0});
has next_poll         => (is => 'bare', default => sub {0});
has pending_reap      => (is => 'bare');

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
  if ($self->{pending_reap}) {
    return if !_try_reap($self->{pending_reap});
    delete $self->{pending_reap};
  }
  my $selector  = 'Overnet::Program::LiveHandoff::ReleaseSelector';
  my $selection = eval { $selector->read_request($self->{selector}) };
  return if !$selection;
  my $digest = $selection->{digest};
  my $key    = $digest . ($selection->{request} || q{});
  if ($key eq ($self->{settled_selection} || q{})) {
    $self->_write_receipt;
    return;
  }
  if ($self->{live} && $self->{live}{digest} eq $digest) {
    return $self->_settle_selection($selection, $key, 'committed', 'already-active');
  }
  return if !$selection->{request} && $digest eq ($self->{rejected} || q{});
  my $stage = eval { $selector->stage_request($selection, $self->{releases}) };
  return $self->_settle_selection($selection, $key, 'rejected', 'invalid-artifact') if !$stage;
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
  if (!$ipc || !$self->_promote($ipc)) {
    $self->_stop_process($launched);
    return $self->_settle_selection($selection, $key, 'rejected', 'candidate-failed');
  }
  my $old = $self->{live};
  $self->{live} = {%{$launched}, digest => $digest};
  delete $self->{rejected};
  $self->_stop_process($old);
  return $self->_settle_selection($selection, $key, 'committed', 'promoted');
}

sub _settle_selection {
  my ($self, $selection, $key, $status, $reason) = @_;
  $self->{settled_selection} = $key;
  if ($status eq 'rejected') {
    $self->{rejected} = $selection->{digest};
  }
  if (defined $selection->{request}) {
    $self->{last_receipt} = join(q{ }, $selection->{request}, $selection->{digest}, $status, $reason);
    $self->_write_receipt;
  }
  return;
}

sub _write_receipt {
  my ($self) = @_;
  my $path   = $self->{status_file};
  my $text   = $self->{last_receipt};
  return if !defined $text || !defined $path || $path !~ /\A\/[^\x00-\x1f]+\z/mxs;
  my $ok = eval {
    my ($handle, $temporary) = tempfile('.worker-status-XXXXXX', DIR => dirname($path), UNLINK => 1);
    print {$handle} "$text\n" or croak "write local worker receipt failed\n";
    close $handle             or croak "close local worker receipt failed\n";
    chmod 0x1a4, $temporary or croak "make local worker receipt readable\n";
    rename $temporary, $path or croak "publish local worker receipt failed\n";
    1;
  };
  if ($ok) {
    delete $self->{last_receipt};
  }
  return;
}

sub _promote {
  my ($self, $ipc) = @_;
  if (!$self->{coordinator}) {
    return 0 if !eval { $ipc->ready(clock_gettime(CLOCK_MONOTONIC) + 0.25) };
    $self->{coordinator} = Overnet::Program::LiveHandoff->new(worker => $ipc);
    return 1;
  }
  my $result = eval { $self->{coordinator}->replace_worker($ipc, timeout_ms => 250) };
  return $result && $result->{status} eq 'committed';
}

sub dispatch_read_only {
  my ($self, $request) = @_;
  return if !$self->{coordinator};
  return eval { $self->{coordinator}->dispatch($request) };
}

sub stop {
  my ($self) = @_;
  delete $self->{coordinator};
  $self->_stop_process(delete $self->{live});
  return;
}

sub _try_reap {
  my ($pid) = @_;
  return waitpid($pid, WNOHANG) != 0;
}

sub _stop_process {
  my ($self, $process) = @_;
  return if !$process;
  my $pid = $process->{pid};
  for my $handle (@{$process}{qw(writer reader errors)}) {
    next if !$handle || close $handle;
  }
  return if _try_reap($pid);
  kill 'TERM', $pid;
  sleep 0.01;
  return if _try_reap($pid);
  kill 'KILL', $pid;
  sleep 0.01;
  if (!_try_reap($pid)) {
    $self->{pending_reap} = $pid;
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
worker in service. The embedding must keep privileged effects outside it.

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
