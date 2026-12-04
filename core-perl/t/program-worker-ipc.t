use strictures 2;
use Test2::V0;
use JSON ();
use Overnet::Program::LiveHandoff::WorkerIPC;
use POSIX qw(_exit);
use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime sleep ualarm);

my $class = 'Overnet::Program::LiveHandoff::WorkerIPC';

subtest 'ordinary request and fragmented reply cross real nonblocking pipes' => sub {
  my ($ipc, $request, $reply, $request_writer, $reply_reader) = channel(800);
  my $greeting = 'local foreground projection';
  my $large = 'a' x 48_000;  # Force multiple writes on a regular Linux pipe.
  my $child = fork;
  die "fork worker: $!" if !defined $child;
  if (!$child) {
    close $request_writer;
    close $reply_reader;
    my $input = JSON::decode_json(read_exact($request, unpack('N', read_exact($request, 4))));
    _exit(3) if ($input->{body} // q{}) ne $large;
    my $wire = frame({%{$input}, body => $greeting});
    _exit(4) if syswrite($reply, substr $wire, 0, 2) != 2;
    sleep 0.035;
    my $size = length($wire) - 2;
    _exit(5) if syswrite($reply, $wire, $size, 2) != $size;
    _exit(0);
  }
  close $request;
  close $reply;
  my $signals = 0;
  {
    local $SIG{ALRM} = sub { ++$signals };
    ualarm(10_000);
    is($ipc->dispatch($large), $greeting, 'one ordered response assembles header and body after interrupted wait');
    ualarm(0);
  }
  ok($signals, 'readiness wait encountered a harmless local timer');
  waitpid $child, 0;
  is($? >> 8, 0, 'worker received one complete unmodified request');
  ok(!$ipc->failed, 'successful fragmented response leaves generation available');
};

subtest 'ordinary worker transport faults do not settle a dispatch' => sub {
  my @faults = (
    ['empty reply record', pack('N', 0)],
    ['peer disagrees on record size', pack('N', 70_000)],
    ['reply shape has no operation', frame({generation => 27, id => 1, status => 'dispatch', body => 'ignored'})],
    ['previous generation cannot settle this one', frame({generation => 26, id => 1, operation => 'dispatch', body => 'ignored'})],
    ['unrelated operation cannot settle this one', frame({generation => 27, id => 1, operation => 'ready', body => 'ignored'})],
    ['worker exits mid-record', pack('N', 72) . '{}'],
  );
  for my $case (@faults) {
    my ($label, $wire) = @{$case};
    my ($ipc, $request, $reply) = channel(250);
    is(syswrite($reply, $wire), length($wire), "fixture writes bounded response: $label");
    close $reply or die "close synthetic reply: $!";
    like dies { $ipc->dispatch('projection') }, qr/settlement failed/, $label;
    ok($ipc->failed, 'cannot reuse unsettled generation');
  }
  my ($silent, $request, $reply) = channel(30);
  like dies { $silent->dispatch('projection') }, qr/settlement failed/, 'live but silent worker cannot block host indefinitely';
  ok($silent->failed, 'silent process channel fenced');
  my ($late, $late_request, $late_reply) = channel(30);
  like dies { $late->ready(clock_gettime(CLOCK_MONOTONIC) - 1) },
    qr/settlement failed/, 'expired phase deadline does not admit more pipe I/O';
  my ($closed, $closed_request, $closed_reply) = channel(50);
  close $closed_request or die "close synthetic request reader: $!";
  like dies { $closed->dispatch('projection') }, qr/settlement failed/, 'closed worker input is a regular failed write';
};

subtest 'transport descriptors must be suitable for actual nonblocking I/O' => sub {
  my ($ipc, $request, $reply, $request_writer, $reply_reader) = channel(100);
  close $reply_reader or die "close synthetic reply reader: $!";
  like dies { $class->new(reader => $reply_reader, writer => $request_writer, generation => 27) },
    qr/nonblocking IPC handle required/, 'closed descriptor cannot be registered';

  open my $write_only, '>', '/dev/null' or die "open ordinary wrong-direction fixture: $!";
  my $wrong_direction = $class->new(reader => $write_only, writer => $request_writer, generation => 27);
  like dies { $wrong_direction->dispatch('projection') }, qr/settlement failed/,
    'read error cannot settle the request on an accidentally swapped endpoint';
};

done_testing;

sub channel {
  my ($budget) = @_;
  pipe(my $request, my $request_writer) or die "fixture request pipe: $!";
  pipe(my $reply_reader, my $reply) or die "fixture reply pipe: $!";
  my $ipc = $class->new(
    reader => $reply_reader, writer => $request_writer, generation => 27, dispatch_timeout_ms => $budget,
  );
  return ($ipc, $request, $reply, $request_writer, $reply_reader);
}

sub frame {
  my ($reply) = @_;
  my $body = JSON::encode_json($reply);
  return pack('N', length($body)) . $body;
}

sub read_exact {
  my ($handle, $size) = @_;
  my $data = q{};
  while (length($data) < $size) {
    my $size_read = sysread($handle, my $chunk, $size - length($data));
    _exit(2) if !$size_read;
    $data .= $chunk;
  }
  return $data;
}
