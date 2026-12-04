use strictures 2;
use FindBin;
use Encode qw(encode);
use lib "$FindBin::Bin/../../lib";
use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime sleep);
use Overnet::Program::LiveHandoff::WorkerIPC;

my ($version, $generation) = @ARGV;
my $irc_server;
if ($version =~ /\Airc-/mxs) {
  require Overnet::Program::IRC::Server;
  $irc_server = Overnet::Program::IRC::Server->new;
}
sub irc_ping_batch {
  my ($server, $event, $version) = @_;
  my $recipient = $event->{origin};
  if ($event->{kind} eq 'source' && $event->{origin} eq 'release-fixture' && $event->{octets} eq 'identity') {
    return [{recipient => 'recipient-1', octets => "NOTICE AUTH :fixture worker $version\r"}];
  }
  return [] if $event->{kind} ne 'client' || $recipient !~ /\Arecipient-[1-9][0-9]{0,9}\z/mxs;
  my $frame = $event->{octets};
  $frame =~ s/\r\z//mxs;
  my $parsed = $server->_parse_irc_message($frame);
  return [] if !$parsed || $parsed->{command} ne 'PING';
  my $session = $server->{clients}{$recipient} //= {id => $recipient, registered => 0};
  my @batch;
  no warnings 'redefine';
  local *Overnet::Program::IRC::Server::_send_client_line = sub {
    my ($sender, $id, $line) = @_;
    die "bad fixture PONG output" if !Overnet::Program::IRC::Renderer::line_is_valid($line);
    push @batch, {recipient => $id, octets => encode('UTF-8', "$line\r", Encode::FB_CROAK)};
    return 1;
  };
  $server->_handle_client_line($recipient, $frame);
  die "fixture opened registration or key state" if $session->{registered} || exists $session->{dm_key};
  return \@batch;
}

my $wire = Overnet::Program::LiveHandoff::WorkerIPC->new(
  reader => \*STDIN, writer => \*STDOUT, generation => $generation,
);
my ($last, $ordinal, $total) = (0, 0, 0);
while (1) {
  my $deadline = clock_gettime(CLOCK_MONOTONIC) + 5;
  my $request = eval { $wire->_receive($deadline) } or exit 0;
  exit 2 if $request->{generation} ne $generation || $request->{id} != ++$last;
  my ($op, $arg) = @{$request}{qw(operation body)};
  my $reply;
  if ($op eq 'ready') {
    $reply = 'ready';
  } elsif ($op eq 'snapshot') {
    $reply = "$ordinal:$total";
  } elsif ($op eq 'restore') {
    exit 3 if $version eq 'crash' || $version eq 'irc-crash' || !defined $arg || $arg !~ /\A([0-9]+):([0-9]+)\z/mxs;
    ($ordinal, $total) = ($1, $2);
    $reply = 'stored';
  } elsif ($op eq 'dispatch') {
    exit 4 if ref($arg) ne 'HASH' || $arg->{sequence} != $ordinal + 1 || ref $arg->{octets};
    ($ordinal, $total) = ($arg->{sequence}, $total + 1);
    if ($version eq 'oversize') {
      syswrite STDOUT, pack('N', 1_048_577);
      exit 0;
    }
    if ($version eq 'truncated') {
      syswrite STDOUT, pack('N', 8) . '{';
      exit 0;
    }
    sleep 2 if $version eq 'late';
    # Perform recipient selection and rendering in this worker, not in the host.
    # This neutral fixture's source events and either client can notify both.
    my $proof = "$version:$ordinal:$total";
    $proof .= ':p' if $arg->{kind} eq 'client' && $arg->{octets} eq 'partial';
    $reply = $irc_server ? irc_ping_batch($irc_server, $arg, $version) : [
      {recipient => 'recipient-1', octets => "a:$proof"},
      {recipient => 'recipient-2', octets => "b:$proof"},
    ];
  }
  my %response = (%{$request}, body => $reply);
  if ($op eq 'dispatch') {
    $response{generation}++ if $version eq 'stale';
    $response{id}++ if $version eq 'wrong-id';
    $response{operation} = 'restore' if $version eq 'wrong-op';
  }
  $wire->_send(\%response, $deadline);
}
