use strictures 2;
use Test2::V0;
use Digest::SHA qw(sha256_hex);
use File::Spec ();
use File::Temp qw(tempdir);
use Overnet::Program::LiveHandoff::LocalWorker;
use Overnet::Program::LiveHandoff::ReleaseSelector;
use Overnet::Program::LiveHandoff::WorkerIPC;
use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime sleep);

my $root = tempdir(CLEANUP => 1);
my @libraries = grep {-d} map { File::Spec->rel2abs($_) } grep { !ref } @INC;
my $selector = 'Overnet::Program::LiveHandoff::ReleaseSelector';
my $worker = new_worker();
my $first = '1' x 32;
my $second = '2' x 32;
my $third = '3' x 32;
my $fourth = '4' x 32;
my $fifth = '5' x 32;
my $sixth = '6' x 32;
my $seventh = '7' x 32;
my $eighth = '8' x 32;
my $ninth = '9' x 32;
my $missing = '0' x 64;

is($worker->dispatch_read_only('ping'), undef, 'no worker is a safe read-only fallback');
my $a = write_release('first', 0);
write_request($a, $ninth);
write_file("$root/status", "$ninth $a committed promoted\n");
observe();
is($worker->dispatch_read_only('ping'), undef, 'cold start does not treat a previous commit receipt as authority');
is(read_status(), "$ninth $a committed promoted\n", 'cold start does not fabricate or replace a past receipt');
settle($missing, $first, 'rejected invalid-artifact');

my $stage = $selector->stage_request({digest => $a}, $root);
is($selector->digest($stage), $a, 'opaque stage is bound to verified bytes');
settle($a, $second, 'committed promoted');
is($worker->dispatch_read_only('ping'), 'first', 'first worker is active');

my $b = write_release('invalid', 1);
settle($b, $third, 'rejected candidate-failed');
is($worker->dispatch_read_only('ping'), 'first', 'failed restore leaves the old worker active');
my $c = write_release('second', 0);
settle($c, $fourth, 'committed promoted');
is($worker->dispatch_read_only('ping'), 'second', 'good candidate is active');
settle($c, $fifth, 'committed already-active');
is($worker->dispatch_read_only('poison'), undef, 'an unsettled result is not replayed and falls back');
is($worker->dispatch_read_only('ping'), undef, 'poisoned channel is retired rather than reused');
observe();
is($worker->dispatch_read_only('ping'), undef, 'unchanged selector does not restart a poisoned worker');
is(read_status(), "$fifth $c committed already-active\n", 'historical receipt is left unchanged after worker failure');
settle($c, $sixth, 'committed promoted');
is($worker->dispatch_read_only('ping'), 'second', 'a fresh same-digest request boots a clean worker, not already-active');
is($worker->dispatch_read_only('exit-with-result'), 'second', 'the last settled reply from an exiting worker is usable');
observe();
is($worker->dispatch_read_only('ping'), undef, 'poll detects process exit without a later request reaching its pipe');
settle($a, $seventh, 'committed promoted');
is($worker->dispatch_read_only('ping'), 'first', 'healthy worker starts without snapshot from dead process');
$worker->stop;
is($worker->dispatch_read_only('ping'), undef, 'shutdown removes active projection');
$worker = new_worker();
observe();
is($worker->dispatch_read_only('ping'), undef, 'restarted host again falls back for the historical selection');
settle($a, $eighth, 'committed promoted');
is($worker->dispatch_read_only('ping'), 'first', 'fresh post-start request restores optional behavior');
$worker->stop;

subtest 'expired and mismatched deadlines cannot promote' => sub {
  my $local = new_worker();
  $local->poll;
  my $initial = '3' x 32;
  write_request($a, $initial);
  sleep 0.55;
  $local->poll;
  is($local->dispatch_read_only('ping'), 'first', 'start with a working worker');
  my $old_time = int(clock_gettime(CLOCK_MONOTONIC) * 1000);
  my $expired = '4' x 32;
  write_request($c, $expired, $old_time);
  sleep 0.55;
  $local->poll;
  is(read_status(), "$expired $c rejected expired\n", 'expired request rejected before starting a candidate');
  is($local->dispatch_read_only('ping'), 'first', 'old worker still serves');
  my $wrong_clock = '5' x 32;
  write_request($c, $wrong_clock, undef, 1);
  sleep 0.55;
  $local->poll;
  is(read_status(), "$wrong_clock $c rejected clock-mismatch\n", 'non-shared monotonic clock rejected');
  is($local->dispatch_read_only('ping'), 'first', 'old worker stays active');
  $local->stop;
};

subtest 'operator receipt can recover from a temporary publication failure' => sub {
  my $class = 'Overnet::Program::LiveHandoff::LocalWorker';
  like dies { $class->new('selector') }, qr/invalid local worker options/, 'missing configuration value is rejected';
  my $path = "$root/delayed-status";
  mkdir $path or die "create receipt path collision: $!";
  my $local = new_worker(status_file => $path);
  $local->poll;
  write_file("$root/selector", "$a\n");
  next_poll($local);
  is($local->dispatch_read_only('ping'), undef, 'legacy digest without request does not launch');
  write_file("$root/selector", "not a request\n");
  next_poll($local);
  is($local->dispatch_read_only('ping'), undef, 'malformed selection remains inactive');
  my $fresh = 'f' x 32;
  write_request($a, $fresh);
  next_poll($local);
  is($local->dispatch_read_only('ping'), 'first', 'publication failure does not undo healthy promotion');
  ok(-d $path, 'receipt publication leaves operator directory untouched');
  is([glob "$root/.worker-status-*"], [], 'failed receipt publication leaves no temporary files');
  rmdir $path or die "remove temporary receipt collision: $!";
  next_poll($local);
  is(read_status($path), "$fresh $a committed promoted\n", 'same request gains its original promotion receipt without relaunch');
  $local->stop;
};

subtest 'startup failures do not launch repeatedly' => sub {
  my $path = "$root/startup-status";
  my $bad_libraries = Overnet::Program::LiveHandoff::LocalWorker->new(
    selector => "$root/selector", releases => $root, status_file => $path, libraries => ['relative'],
  );
  $bad_libraries->poll;
  my $request = 'c' x 32;
  write_request($a, $request);
  next_poll($bad_libraries);
  is(read_status($path), "$request $a rejected launch-failed\n", 'bad trusted dependency option rejects exact launch request');
  is($bad_libraries->dispatch_read_only('ping'), undef, 'launch failure leaves regular host behavior');
  $bad_libraries->stop;

  my $candidate = new_worker(status_file => $path);
  $candidate->poll;
  my $pidfile = "$root/stalled-start-pid";
  my $source = <<"SCRIPT";
\$SIG{TERM} = 'IGNORE';
open my \$file, '>', '$pidfile' or exit 2;
print {\$file} "\$\$\\n" or exit 2;
close \$file or exit 2;
sleep 5;
SCRIPT
  my $digest = sha256_hex($source);
  write_file("$root/$digest.pl", $source);
  $request = 'd' x 32;
  write_request($digest, $request);
  next_poll($candidate);
  is(read_status($path), "$request $digest rejected candidate-failed\n", 'unready process is rejected under bounded startup');
  my $pid = 0 + (read_status($pidfile) // 0);
  ok($pid > 1, 'unready candidate started as a separate process');
  next_poll($candidate);
  ok($pid > 1 && !kill(0, $pid), 'unready candidate is retired and reaped without automatic launch');
  is(read_status($path), "$request $digest rejected candidate-failed\n", 'rejected request remains stable');
  $candidate->stop;
};

subtest 'missing receipt configuration leaves built-in fallback available' => sub {
  my $local = new_worker(status_file => undef);
  $local->poll;
  write_request($a, 'e' x 32);
  next_poll($local);
  is($local->dispatch_read_only('ping'), 'first', 'embeddings without receipt configuration can still project');
  $local->stop;
  is($local->dispatch_read_only('ping'), undef, 'fallback remains available after shutdown');
  write_request($a, '8' x 32);
};

subtest 'operator input must be a bounded exact local artifact' => sub {
  like dies { $selector->read_request('relative') }, qr/absolute/, 'relative selector path rejected';
  like dies { $selector->read_request("$root/missing") }, qr/could not open/, 'missing input reported';
  like dies { $selector->read_request($root) }, qr/protected regular/, 'directories are not selectors';
  write_file("$root/malformed", "not a request\n");
  like dies { $selector->read_request("$root/malformed") }, qr/invalid local release selector/, 'bad selector reported';
  chmod 0666, "$root/malformed" or die "fixture mode: $!";
  like dies { $selector->read_request("$root/malformed") }, qr/protected regular/, 'group writable selector rejected';
  write_file("$root/oversize", 'x' x 131);
  like dies { $selector->read_request("$root/oversize") }, qr/invalid local release input size/, 'oversized selector rejected';
  write_file("$root/empty", q{});
  like dies { $selector->read_request("$root/empty") }, qr/invalid local release input size/, 'empty selector rejected';
  symlink "$root/selector", "$root/selector-link" or die "fixture symlink: $!";
  like dies { $selector->read_request("$root/selector-link") }, qr/could not open/, 'selector symlink is not followed';
  like dies { $selector->stage_request({digest => []}, $root) }, qr/invalid local release digest/, 'non-digest rejected';
  my $null = sha256_hex("text\0");
  write_file("$root/$null.pl", "text\0");
  like dies { $selector->stage_request({digest => $null}, $root) }, qr/null byte/, 'argv cannot contain a null';
  write_file("$root/$null.pl", 'changed');
  like dies { $selector->stage_request({digest => $null}, $root) }, qr/digest mismatch/, 'changed bytes rejected';
  my $sealed = $selector->stage(selector => "$root/selector", releases => $root);
  like dies { $selector->digest({}) }, qr/invalid staged/, 'cannot manufacture a staged handle';
  like dies { $selector->launch(staged => $sealed, generation => 0) }, qr/invalid local release generation/, 'zero generation rejected';
  like dies { $selector->launch(staged => $sealed, generation => 1, trusted_libraries => {}) },
    qr/invalid trusted library/, 'invalid dependency path list rejected';
  like dies { $selector->launch(staged => $sealed, generation => 1, trusted_libraries => ['relative']) },
    qr/absolute trusted library/, 'relative dependencies rejected';
  write_file("$root/$a.pl", 'replacement text after verified stage');
  my $child = $selector->launch(staged => $sealed, generation => 19, trusted_libraries => \@libraries);
  my $ipc = Overnet::Program::LiveHandoff::WorkerIPC->new(
    generation => 19, reader => $child->{reader}, writer => $child->{writer},
  );
  ok $ipc->ready(clock_gettime(CLOCK_MONOTONIC) + 1), 'launch runs already verified bytes, not current file contents';
  is $ipc->dispatch('ping'), 'first', 'verified implementation replies after input filename was overwritten';
  ok !$ipc->restore('wrong-format', 'state', clock_gettime(CLOCK_MONOTONIC) + 1), 'wrong snapshot format rejected locally';
  close $child->{writer} or die "close fixture IPC: $!";
  waitpid $child->{pid}, 0;
  is $? >> 8, 0, 'normal EOF exits the worker successfully';
};

subtest 'ordinary IPC disconnect and local frame bounds cannot settle a request' => sub {
  pipe(my $request_read, my $request_write) or die "request fixture pipe: $!";
  pipe(my $reply_read, my $reply_write) or die "reply fixture pipe: $!";
  my %handles = (reader => $reply_read, writer => $request_write, generation => 20);
  my $class = 'Overnet::Program::LiveHandoff::WorkerIPC';
  like dies { $class->new('invalid') }, qr/constructor arguments/, 'rejects malformed constructor arguments';
  like dies { $class->new({%handles, generation => 0}) }, qr/invalid IPC generation/, 'rejects invalid IPC generation';
  like dies { $class->new(%handles, max_message => 0) }, qr/invalid IPC frame limit/, 'requires a positive frame limit';
  like dies { $class->new(%handles, dispatch_timeout_ms => 10_001) }, qr/invalid IPC dispatch timeout/, 'caps deadline budget';
  my $small = $class->new(%handles, max_message => 4);
  like dies { $small->dispatch('normal') }, qr/settlement failed/, 'request that exceeds frame budget is not sent';
  ok $small->failed, 'the generation is fenced after an unsettled request';
  like dies { $small->dispatch('another') }, qr/IPC unavailable/, 'never retries on a fenced channel';
  my $disconnected = $class->new(%handles);
  close $reply_write or die "close reply fixture: $!";
  like dies { $disconnected->dispatch('normal') }, qr/settlement failed/, 'EOF without reply does not confirm dispatch';
  ok $disconnected->failed, 'disconnect poisons the channel';
};

done_testing;

sub new_worker {
  return Overnet::Program::LiveHandoff::LocalWorker->new({
    selector => "$root/selector", releases => $root, status_file => "$root/status", libraries => \@libraries, @_,
  });
}

sub observe { next_poll($worker) }

sub next_poll {
  my ($current) = @_;
  sleep 0.55;
  $current->poll;
  return;
}

sub read_status {
  my ($path) = @_;
  open my $status, '<', ($path // "$root/status") or return;
  my $have = <$status>;
  close $status or die "close receipt: $!";
  return $have;
}

sub settle {
  my ($digest, $request, $outcome) = @_;
  write_request($digest, $request);
  my $have;
  for (1 .. 35) {
    $worker->poll;
    $have = read_status();
    last if defined $have && index($have, "$request $digest ") == 0;
    sleep 0.05;
  }
  is($have, "$request $digest $outcome\n", "settled request: $outcome");
}

sub write_release {
  my ($label, $reject) = @_;
  my $source = "my \$label = '$label'; my \$reject = $reject;\n" . <<'SCRIPT';
use strictures 2;
use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime);
use Overnet::Program::LiveHandoff::WorkerIPC;
my ($generation) = @ARGV;
my $wire = Overnet::Program::LiveHandoff::WorkerIPC->new(
  reader => \*STDIN, writer => \*STDOUT, generation => $generation,
);
while (1) {
  my $deadline = clock_gettime(CLOCK_MONOTONIC) + 8;
  my $request = eval { $wire->_receive($deadline) } or exit 0;
  my $operation = $request->{operation};
  my $reply = $operation eq 'ready' ? 'ready'
    : $operation eq 'snapshot' ? 'state'
    : $operation eq 'restore' ? ($reject ? 'invalid' : 'stored') : $label;
  my $body = $request->{body};
  if ($operation eq 'dispatch' && $body eq 'poison') {
    $wire->_send({%{$request}, id => $request->{id} + 1, body => $reply}, $deadline);
    next;
  }
  $wire->_send({%{$request}, body => $reply}, $deadline);
  exit 0 if $operation eq 'dispatch' && $body eq 'exit-with-result';
}
SCRIPT
  my $digest = sha256_hex($source);
  write_file("$root/$digest.pl", $source);
  return $digest;
}

sub write_request {
  my ($digest, $request, $deadline_ms, $clock_id) = @_;
  $deadline_ms //= int(clock_gettime(CLOCK_MONOTONIC) * 1000) + 5_000;
  $clock_id //= $selector->clock_id;
  write_file("$root/selector", "$digest $request $deadline_ms $clock_id\n");
}

sub write_file {
  my ($path, $value) = @_;
  open my $output, '>:raw', "$path.tmp" or die "open fixture: $!";
  print {$output} $value or die "write fixture: $!";
  close $output or die "close fixture: $!";
  rename "$path.tmp", $path or die "publish fixture: $!";
}
