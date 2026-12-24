use v5.40;
use Digest::SHA qw(sha256_hex);
use File::Temp  qw(tempfile);
use JSON::PP    qw(encode_json);
use Test::More;
use Overnet::Adapter::Postfix;

my ($cfg, $cfg_path) = tempfile();
print {$cfg} '{"target":"test"}';
close $cfg;
my $meta = {
    source_id       => 'fixture-source',
    idempotency_key => 'fixture-token',
    recipient       => 'alice@reference.invalid',
    received_at     => 123,
};
my $raw     = "Subject: exact\r\n\r\n.\x00\xff\r\n";
my $receipt = {entry_id => 1, content_sha256 => sha256_hex($raw), received_at => 123};

sub check ($payload, $metadata, $receive, $config_path = $cfg_path) {
    my ($in, $in_path) = tempfile();
    binmode $in;
    print {$in} $payload;
    close $in;
    open my $read, '<:raw', $in_path or die $!;
    my $ack = '';
    open my $out, '>', \$ack or die $!;
    my $status = Overnet::Adapter::Postfix->run_pipe(
        args    => [$config_path, encode_json($metadata)],
        input   => $read,
        output  => $out,
        receive => $receive,
    );
    return [$status, $ack];
}

my @received;
my $ok = sub ($config, $metadata, $bytes) {
    push @received, [$config, $metadata, $bytes];
    return {status => 'received', receipt => $receipt};
};
is_deeply(check($raw, $meta, $ok), [0, "received\n"],      'exact committed custody acknowledged');
is_deeply($received[0], [{target => 'test'}, $meta, $raw], 'callback gets the exact MIME bytes and envelope metadata');
is_deeply(check($raw, $meta, $ok), [0, "received\n"],      'same backend result can acknowledge a retry');
is_deeply($received[0],            $received[1],           'retry supplies the identical delivery token and bytes');
is_deeply(check($raw, $meta, sub { die "synthetic storage failure\n"; }), [75, ''], 'exception becomes a deferral');
is_deeply(check($raw, $meta, sub { {status => 'unknown_recipient'}; }),
    [75, ''], 'unknown route never acknowledges custody');
is_deeply(check($raw, $meta, sub { {status => 'received', receipt => {%$receipt, content_sha256 => 'wrong'}}; }),
    [75, ''], 'receipt for different bytes defers');
is_deeply(check($raw, $meta, sub { {status => 'received', receipt => {%$receipt, received_at => 124}}; }),
    [75, ''], 'receipt with wrong timestamp defers');
is_deeply(check($raw, {%$meta, mailbox     => 'untrusted'}, $ok), [75, ''], 'extra metadata defers before backend');
is_deeply(check($raw, {%$meta, received_at => []},          $ok), [75, ''], 'structured timestamp is rejected');
is_deeply(check('x' x 65537, $meta, $ok), [75, ''], 'oversized message is rejected');
is_deeply(check($raw, $meta, $ok, "$cfg_path.missing"), [75, ''], 'missing backend config is rejected');
is scalar @received, 2, 'bad metadata, sizes, and configuration did not call the backend';

is_deeply(
    check(
        $raw, $meta,
        sub {
            $_[2] .= "changed";
            return {status => 'received', receipt => {%$receipt, content_sha256 => sha256_hex($_[2])}};
        }
    ),
    [75, ''],
    'a receipt for bytes modified by the callback defers'
);
is_deeply(
    check(
        $raw, $meta,
        sub ($config, $metadata, $bytes) {
            $metadata->{received_at}++;
            return {status => 'received', receipt => {%$receipt, received_at => $metadata->{received_at}}};
        }
    ),
    [75, ''],
    'a receipt for a timestamp modified by the callback defers'
);

subtest 'custody keys are recipient-scoped' => sub {
    my %stored;
    my $next    = 1;
    my $backend = sub ($config, $metadata, $bytes) {
        my $key    = encode_json([@$metadata{qw(source_id recipient idempotency_key)}]);
        my $result = $stored{$key} //= {
            entry_id       => $next++,
            content_sha256 => sha256_hex($bytes),
            received_at    => $metadata->{received_at},
        };
        return {status => 'received', receipt => $result};
    };
    my $second = {%$meta, recipient => 'bob@reference.invalid'};
    for my $delivery ($meta, $second, $meta) {
        is_deeply check($raw, $delivery, $backend), [0, "received\n"], "acknowledged $delivery->{recipient}";
    }
    is scalar(keys %stored), 2, 'two durable entries, no duplicate on retry';
    my $alice = encode_json([@$meta{qw(source_id recipient idempotency_key)}]);
    my $bob   = encode_json([@$second{qw(source_id recipient idempotency_key)}]);
    is $stored{$alice}{entry_id}, 1, 'retry retains first recipient receipt';
    is $stored{$bob}{entry_id},   2, 'shared token does not replace second recipient receipt';
};

done_testing;
