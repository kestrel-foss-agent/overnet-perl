use strictures 2;
use Test2::V0;
use Cwd        qw(getcwd);
use File::Temp qw(tempdir);
use Overnet::Core::Process;

sub run_perl {
  my ($source, %args) = @_;
  return Overnet::Core::Process->run(argv => [$^X, '-e', $source], %args);
}

my $result = run_perl('print "out"; print STDERR "err"; exit 7', stderr => 'capture');
is $result,
  {
  stdout    => 'out',
  stderr    => 'err',
  status    => 7 << 8,
  exit_code => 7,
  signal    => 0,
  error     => undef,
  timed_out => 0,
  },
  'stdout, stderr and exit status are separate';
$result = run_perl('$|=1; print "out"; print STDERR "err"', stderr => 'merge');
is $result->{stdout}, 'outerr', 'merged streams';
is $result->{stderr}, q{},      'no separate stderr when merged';
$result = run_perl('print "out"; print STDERR "err"', stdout => 'discard', stderr => 'discard');
is [$result->{stdout}, $result->{stderr}, $result->{exit_code}], [q{}, q{}, 0], 'discard both streams';

my $cwd       = getcwd();
my $directory = tempdir(CLEANUP => 1);
$result =
  run_perl('use Cwd; print getcwd(), " ", $ENV{RUNNER_TEST}', cwd => $directory, env => {RUNNER_TEST => 'child'});
is $result->{stdout}, "$directory child", 'child cwd and environment apply';
is getcwd(),          $cwd,               'parent directory is unchanged';
ok !exists $ENV{RUNNER_TEST}, 'parent environment is unchanged';

$result = Overnet::Core::Process->run(argv => [$^X, '-e', 'print $ARGV[0]', 'a; echo should-not-run']);
is $result->{stdout}, 'a; echo should-not-run', 'arguments are not shell interpreted';
$result = run_perl('exit 127');
is $result->{exit_code}, 127,   'normal exit 127';
is $result->{error},     undef, 'normal exit is not a launch error';
$result = Overnet::Core::Process->run(argv => ["$directory/missing"], stderr => 'capture');
like $result->{error}, qr/exec:/, 'failed exec is identified';
$result = run_perl('print "not-run"', cwd => "$directory/missing");
like $result->{error}, qr/chdir:/, 'failed chdir is identified';
is $result->{stdout}, q{}, 'failed setup does not execute';

$result = run_perl('kill "TERM", $$');
is $result->{signal},    15,    'signal is separate from exit';
is $result->{exit_code}, undef, 'no normal exit code after signal';
$result = run_perl('print "o" x 200000; print STDERR "e" x 200000', stderr => 'capture');
is length($result->{stdout}), 200000, 'large stdout drained';
is length($result->{stderr}), 200000, 'large stderr drained';
$result = run_perl('sleep 30', timeout => 0.1);
ok $result->{timed_out}, 'timeout terminates the child';
is $result->{signal}, 15, 'timeout sent TERM';
like dies { Overnet::Core::Process->run(argv => []) }, qr/argv must be/, 'empty argument vector rejected';
$result = run_perl('print defined(<STDIN>) ? "input" : "eof"', stdin => 'discard');
is $result->{stdout}, 'eof', 'discarded stdin is EOF';
$result = run_perl('exit 0', stdout => 'inherit');
is $result->{stdout}, q{}, 'inherited stdout is not captured';
$result = run_perl('$SIG{TERM} = "IGNORE"; $|=1; print "ready"; sleep 30', timeout => 0.5);
ok $result->{timed_out}, 'a TERM-resistant process times out';
is $result->{signal}, 9,       'KILL escalation is reported';
is $result->{stdout}, 'ready', 'output before timeout is retained';

for my $case (
  [{argv    => [q{}]},   qr/executable must not be empty/],
  [{stdout  => 'bogus'}, qr/invalid stdout/],
  [{stderr  => 'bogus'}, qr/invalid stderr/],
  [{stdin   => 'bogus'}, qr/invalid stdin/],
  [{env     => []},      qr/env must be/],
  [{timeout => 0},       qr/timeout must be/],
) {
  like dies { Overnet::Core::Process->run(argv => [$^X], %{$case->[0]}) }, $case->[1], 'invalid option rejected';
}
$result = run_perl('if (fork() == 0) {sleep 1; exit} print "parent complete"');
is $result->{stdout}, 'parent complete', 'a descendant holding the pipe does not delay the completed command';
$result = run_perl('sleep 30', stdout => 'inherit', stderr => 'inherit', timeout => 0.1);
ok $result->{timed_out}, 'timeout works without captured output';

# _child_fail uses POSIX::_exit to avoid running parent END blocks. Coverage
# cannot record that subprocess path, so separately verify its error reporting
# and exit status with the exit primitive intercepted.
{
  no warnings qw(redefine once);
  local *Overnet::Core::Process::_exit = sub { die "child exit $_[0]\n" };
  pipe my $read, my $write or die "pipe: $!";
  local $! = 2;
  like dies { Overnet::Core::Process::_child_fail($write, 'exec') }, qr/child exit 127/, 'child failure exits 127';
  close $write;
  like do { local $/; <$read> }, qr/exec: /, 'child failure reports the failed stage';
  close $read;
}
done_testing;
