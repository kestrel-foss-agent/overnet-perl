package Overnet::Core::Process;

use strictures 2;
use Carp        qw(croak);
use File::pushd qw(pushd);
use File::Spec;
use IPC::Run   ();
use List::Util qw(any);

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

    my @redirect;
    my $null = File::Spec->devnull;
    if ($stdin eq 'discard') {
        push @redirect, '<', $null;
    }
    if ($stdout eq 'capture') {
        push @redirect, '>', \$result->{stdout};
    } elsif ($stdout eq 'discard') {
        push @redirect, '>', $null;
    }
    if ($stderr eq 'capture') {
        push @redirect, '2>', \$result->{stderr};
    } elsif ($stderr eq 'discard') {
        push @redirect, '2>', $null;
    } elsif ($stderr eq 'merge') {
        push @redirect, '2>&1';
    }

    my $timer = defined $timeout ? IPC::Run::timeout($timeout) : undef;

    # IPC::Run's debug mode can expose captured data, including signing keys.
    local %ENV = (%ENV, %{$env}, IPCRUNDEBUG => 'none');
    my $harness;
    my $stage   = 'chdir';
    my $started = eval {
        my $directory = defined $args{cwd} ? pushd($args{cwd}) : undef;
        $stage = 'exec';
        IPC::Run::clearcache();    # cwd and PATH may have changed since the last run
        $harness = IPC::Run::start($argv, @redirect, ($timer ? ($timer) : ()));
        1;
    };
    if (!$started) {
        $result->{error} = "$stage: unable to start command";
        return $result;
    }

    my $finished = eval { $harness->finish; 1 };
    if (!$finished) {
        $result->{timed_out} = $timer && $timer->is_expired ? 1 : 0;
        if (!$result->{timed_out}) {
            $result->{error} = 'wait: unable to complete command';
        }

        # A failed finish leaves the harness responsible for reaping the child.
        my $cleaned = eval { $harness->kill_kill(grace => 2); 1 };
        if (!$cleaned) {
            $result->{error} = 'wait: unable to terminate command';
            return $result;
        }
    }

    my $status = $harness->full_result(0);
    $result->{status}    = $status;
    $result->{signal}    = $status & 127;
    $result->{exit_code} = $result->{signal} ? undef : $status >> 8;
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

A thin wrapper around L<IPC::Run> that provides a common Overnet API
for synchronous external commands. It runs an argument list without
shell interpretation. Captured bytes stay in memory, and the runner
does not log commands, arguments, output or environment variables.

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

Working directory for launch. The parent directory is restored after
launch; this option is intended for synchronous, non-threaded callers.

=item C<env> (optional)

Environment variable overrides for the child.

=item C<stdout> (optional)

C<capture> (default), C<inherit>, or C<discard>.

=item C<stderr> (optional)

C<inherit> (default), C<capture>, C<merge> into stdout, or C<discard>.

=item C<stdin> (optional)

C<inherit> (default) or C<discard> (read end-of-file).

=item C<timeout> (optional)

Positive number of seconds before terminating the immediate child using
IPC::Run. Descendants are not automatically terminated.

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

Uses C<IPC::Run> for subprocess execution and C<File::pushd> for the
scoped working directory.

=head1 INCOMPATIBILITIES

Platform behavior follows C<IPC::Run>; Unix signals are not portable to
Windows.

=head1 BUGS AND LIMITATIONS

Does not manage long-running services, terminate process trees, bound
captured output, or implement a streaming input protocol. Descendants
that inherit captured streams may delay completion.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
