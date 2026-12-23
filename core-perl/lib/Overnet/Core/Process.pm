package Overnet::Core::Process;

use strictures 2;
use Carp    qw(croak);
use English qw(-no_match_vars);
use Errno   qw(EINTR);
use Fcntl   qw(F_SETFD FD_CLOEXEC);
use IO::Select;
use List::Util  qw(any);
use POSIX       qw(_exit WNOHANG);
use Time::HiRes ();

our $VERSION = '0.001';

sub run {
  my ($class, %args) = @_;
  my ($argv, $stdout, $stderr, $stdin, $env, $timeout) = _validate(\%args);
  my $result = {
    stdout    => q{},
    stderr    => q{},
    status    => undef,
    exit_code => undef,
    signal    => undef,
    error     => undef,
    timed_out => 0,
  };
  my %pipes;

  for my $stream ('error', ($stdout eq 'capture' ? 'stdout' : ()), ($stderr eq 'capture' ? 'stderr' : ())) {
    my ($reader, $writer);

    # uncoverable branch true reason: pipe creation failure requires OS fault injection
    if (!pipe($reader, $writer)) {
      $result->{error} = "pipe $stream: $OS_ERROR";    # uncoverable statement reason: pipe creation failed
      return $result;                                  # uncoverable statement reason: pipe creation failed
    }
    $pipes{$stream} = [$reader, $writer];
  }

  # uncoverable branch true reason: the fresh pipe descriptor is valid
  if (!fcntl($pipes{error}[1], F_SETFD, FD_CLOEXEC)) {
    $result->{error} = "close-on-exec: $OS_ERROR";    # uncoverable statement reason: fcntl failed
    return $result;                                   # uncoverable statement reason: fcntl failed
  }

  my $pid = fork;

  # uncoverable branch true reason: fork failure requires OS fault injection
  if (!defined $pid) {
    $result->{error} = "fork: $OS_ERROR";             # uncoverable statement reason: fork failed
    return $result;                                   # uncoverable statement reason: fork failed
  }
  if ($pid == 0) {
    _exec_child(\%pipes, $argv, $args{cwd}, $env, $stdin, $stdout, $stderr, $timeout);
  }

  if (defined $timeout) {

    # Race with child setpgid is harmless: either process can establish it.
    POSIX::setpgid($pid, $pid);
  }
  return _collect(\%pipes, $pid, $timeout, $result);
}

sub _collect {
  my ($pipes, $pid, $timeout, $result) = @_;
  my $select = IO::Select->new;
  my %streams;
  for my $stream (keys %{$pipes}) {
    _close_parent($pipes->{$stream}[1], $result);
    my $reader = $pipes->{$stream}[0];
    $streams{fileno($reader)} = $stream;
    $select->add($reader);
  }
  my $state = {
    select        => $select,
    streams       => \%streams,
    pid           => $pid,
    result        => $result,
    deadline      => defined $timeout ? _now() + $timeout : undef,
    status        => undef,
    child_error   => q{},
    kill_deadline => undef,
  };

  while ($select->count || !defined $state->{status}) {
    last if !_poll_child($state);
    _handle_timeout($state);
    if (!$select->count) {
      if (!defined $state->{status}) {
        Time::HiRes::sleep(0.02);
      }
      next;
    }
    my @ready = $select->can_read(0.02);

    # Descendants can outlive the command while holding pipes open.
    # Drain available output but don't wait for those descendants.
    if (defined $state->{status} && !@ready && !$result->{timed_out}) {
      _close_readers($state);
      next;
    }
    for my $fh (@ready) {
      _read_ready($state, $fh);
    }
  }
  return _finish_result($state);
}

sub _poll_child {
  my ($state) = @_;
  if (defined $state->{status}) {
    return 1;
  }
  my $blocking = !$state->{select}->count && !defined $state->{deadline};
  my $waited   = waitpid($state->{pid}, $blocking ? 0 : WNOHANG);
  if ($waited == $state->{pid}) {
    $state->{status} = $CHILD_ERROR;

    # uncoverable branch true reason: only this runner reaps its own child
  } elsif ($waited < 0 && $OS_ERROR != EINTR) {
    $state->{result}{error} = "waitpid: $OS_ERROR";    # uncoverable statement reason: waitpid failed
    return 0;                                          # uncoverable statement reason: waitpid failed
  }
  return 1;
}

sub _handle_timeout {
  my ($state) = @_;
  my $result  = $state->{result};
  my $pid     = $state->{pid};
  if ( defined $state->{deadline}
    && !$result->{timed_out}
    && _now() >= $state->{deadline}
    && (!defined $state->{status} || $state->{select}->count)) {
    $result->{timed_out} = 1;
    kill 'TERM', -$pid;
    $state->{kill_deadline} = _now() + 2;
  }
  if (defined $state->{kill_deadline} && _now() >= $state->{kill_deadline}) {
    kill 'KILL', -$pid;
    $state->{kill_deadline} = undef;
    _close_readers($state);
  }
  return;
}

sub _read_ready {
  my ($state, $fh) = @_;
  my $result = $state->{result};
  my $stream = $state->{streams}{fileno($fh)};
  my $count  = sysread $fh, my $chunk, 65_536;

  # uncoverable branch true reason: a signal must interrupt the ready pipe read
  if (!defined $count && $OS_ERROR == EINTR) {
    return;    # uncoverable statement reason: sysread interrupted
  }

  # uncoverable branch true reason: select returned this valid readable pipe
  if (!defined $count) {
    $result->{error} //= "read $stream: $OS_ERROR";    # uncoverable statement reason: sysread failed
  }
  if (!$count) {
    $state->{select}->remove($fh);
    _close_parent($fh, $result);
  } elsif ($stream eq 'error') {
    $state->{child_error} .= $chunk;
  } else {
    $result->{$stream} .= $chunk;
  }
  return;
}

sub _close_readers {
  my ($state) = @_;
  for my $fh ($state->{select}->handles) {
    $state->{select}->remove($fh);
    _close_parent($fh, $state->{result});
  }
  return;
}

sub _close_parent {
  my ($fh, $result) = @_;

  # uncoverable branch true reason: a fresh local pipe closes without error
  if (!close $fh) {
    $result->{error} //= "close pipe: $OS_ERROR";    # uncoverable statement reason: closing a pipe failed
  }
  return;
}

sub _finish_result {
  my ($state) = @_;
  my $result = $state->{result};

  # After a timeout the leader may exit before all of its descendants.
  if ($result->{timed_out} && defined $state->{kill_deadline}) {
    kill 'KILL', -$state->{pid};
  }
  if (length $state->{child_error}) {
    $result->{error} //= $state->{child_error};
  }
  my $status = $state->{status};

  # uncoverable branch false reason: status is unset only if waitpid fails
  if (defined $status) {
    $result->{status}    = $status;
    $result->{signal}    = $status & 127;
    $result->{exit_code} = $result->{signal} ? undef : $status >> 8;
  }
  return $result;
}

sub _validate {
  my ($args) = @_;
  my $argv = $args->{argv};
  croak "argv must be a non-empty array of strings\n"
    if ref($argv) ne 'ARRAY' || !@{$argv} || any { !defined || ref || /\0/mxs } @{$argv};
  croak "executable must not be empty\n" if !length $argv->[0];
  my $stdout = $args->{stdout} // 'capture';
  my $stderr = $args->{stderr} // 'inherit';
  my $stdin  = $args->{stdin}  // 'inherit';
  croak "invalid stdout mode\n" if !any { $stdout eq $_ } qw(capture inherit discard);
  croak "invalid stderr mode\n" if !any { $stderr eq $_ } qw(capture inherit discard merge);
  croak "invalid stdin mode\n"  if !any { $stdin eq $_ } qw(inherit discard);
  my $env = $args->{env} // {};
  croak "env must be a hash reference\n" if ref($env) ne 'HASH';
  my $timeout = $args->{timeout};
  croak "timeout must be a positive number\n"
    if defined($timeout) && (ref($timeout) || $timeout !~ /\A(?:\d+(?:\.\d*)?|\.\d+)\z/mxs || $timeout <= 0);

  return ($argv, $stdout, $stderr, $stdin, $env, $timeout);
}

sub _now {
  return Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC());
}

sub _exec_child {
  my ($pipes, $argv, $cwd, $env, $stdin, $stdout, $stderr, $timeout) = @_;
  my $error = $pipes->{error}[1];
  for my $pipe (values %{$pipes}) {
    close $pipe->[0]
      or _child_fail($error, 'close');    # uncoverable branch true reason: closing the fresh child pipe cannot fail
  }
  if (defined $timeout) {
    defined POSIX::setpgid(0, 0)
      or _child_fail($error, 'setpgid');    # uncoverable branch true reason: fresh child can create its own group
  }

  # uncoverable branch true reason: tested by failed chdir but child exits via POSIX::_exit before writing coverage
  if (defined $cwd && !chdir $cwd) {
    _child_fail($error, 'chdir');           # uncoverable statement reason: child _exit prevents recording coverage
  }
  local %ENV = (%ENV, %{$env});
  _redirect_child($pipes, $stdin, $stdout, $stderr, $error);
  return _exec_argv($argv, $error);
}

sub _redirect_child {
  my ($pipes, $stdin, $stdout, $stderr, $error) = @_;
  if ($stdin eq 'discard') {
    open STDIN, '<', '/dev/null'
      or _child_fail($error, 'stdin')
      ;    # uncoverable branch true reason: a valid pipe or /dev/null is redirected in a fresh child
  }
  if ($stdout eq 'capture') {
    open STDOUT, '>&', $pipes->{stdout}[1]
      or _child_fail($error, 'stdout')
      ;    # uncoverable branch true reason: a valid pipe or /dev/null is redirected in a fresh child
    close $pipes->{stdout}[1]
      or _child_fail($error, 'close');   # uncoverable branch true reason: closing the duplicated child pipe cannot fail
  } elsif ($stdout eq 'discard') {
    open STDOUT, '>', '/dev/null'
      or _child_fail($error, 'stdout')
      ;    # uncoverable branch true reason: a valid pipe or /dev/null is redirected in a fresh child
  }
  if ($stderr eq 'capture') {
    open STDERR, '>&', $pipes->{stderr}[1]
      or _child_fail($error, 'stderr')
      ;    # uncoverable branch true reason: a valid pipe or /dev/null is redirected in a fresh child
    close $pipes->{stderr}[1]
      or _child_fail($error, 'close');   # uncoverable branch true reason: closing the duplicated child pipe cannot fail
  } elsif ($stderr eq 'merge') {
    open STDERR, '>&', \*STDOUT
      or _child_fail($error, 'stderr')
      ;    # uncoverable branch true reason: a valid pipe or /dev/null is redirected in a fresh child
  } elsif ($stderr eq 'discard') {
    open STDERR, '>', '/dev/null'
      or _child_fail($error, 'stderr')
      ;    # uncoverable branch true reason: a valid pipe or /dev/null is redirected in a fresh child
  }
  return;
}

sub _exec_argv {
  my ($argv, $error) = @_;
  no warnings 'exec';    ## no critic (TestingAndDebugging::ProhibitNoWarnings) - exec errors go through the private diagnostic pipe
      # uncoverable branch true reason: tested failed exec ends via POSIX::_exit before recording coverage
      # uncoverable branch false reason: successful exec replaces the process before recording coverage
  if (!exec {$argv->[0]} @{$argv}) {
    return _child_fail($error, 'exec');    # uncoverable statement reason: POSIX::_exit prevents recording coverage
  }
  return;                                  # uncoverable statement reason: successful exec replaces the process
}

sub _child_fail {
  my ($fh, $stage) = @_;
  my $message = "$stage: $OS_ERROR";
  syswrite $fh, $message;
  return _exit(127);
}

1;

=head1 NAME

Overnet::Core::Process - Run a synchronous external command

=head1 SYNOPSIS

  use Overnet::Core::Process;

  my $result = Overnet::Core::Process->run(
    argv   => ['git', '--version'],
    stderr => 'capture',
  );

=head1 DESCRIPTION

Runs a one-shot child process without interpreting the argument list as
shell code. Captured bytes stay in memory. The runner does not log commands,
arguments, output or environment variables.

=head1 SUBROUTINES/METHODS

=head2 run

Run a child process and wait for it to finish. Pass a shell explicitly as the
executable only if shell interpretation is intended.

=head3 Arguments

Named arguments:

=over 4

=item C<argv> (required)

Nonempty array reference containing the executable and its arguments.

=item C<cwd> (optional)

Working directory of the child, without changing the parent directory.

=item C<env> (optional)

Environment variable overrides for the child.

=item C<stdout> (optional)

C<capture> (default), C<inherit>, or C<discard>.

=item C<stderr> (optional)

C<inherit> (default), C<capture>, C<merge> into stdout, or C<discard>.

=item C<stdin> (optional)

C<inherit> (default) or C<discard> (read end-of-file).

=item C<timeout> (optional)

Positive number of seconds before terminating the child's process group
with TERM, followed by KILL if necessary.

=back

=head3 Returns

Hash reference with C<stdout> and C<stderr> (empty strings for streams not
captured), C<status> (raw wait status or undef), C<exit_code> (normal exit
code or undef), C<signal> (zero for normal exit), C<error> (process setup or
I/O error string or undef), and C<timed_out> (boolean). Inspect the error,
timeout, signal and exit code before treating output as successful.
A command may produce output even when it fails.

=head3 Failures

Invalid arguments throw an exception. Process errors and nonzero exit status
are returned rather than thrown. This helper does not limit output size.

=head1 DIAGNOSTICS

Process setup and I/O errors describe the failed operation without including
the argument list or captured data.

=head1 CONFIGURATION AND ENVIRONMENT

Uses the inherited environment with optional child-only overrides.

=head1 DEPENDENCIES

Uses Perl core process, pipe, and timing primitives and the distribution's
standard C<strictures> module.

=head1 INCOMPATIBILITIES

Requires a POSIX-compatible host supporting fork, process groups, and pipes.

=head1 BUGS AND LIMITATIONS

Does not manage long-running services, bound captured output, or implement
a streaming input protocol. Output from descendants after the command exits
is not part of the result.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
