# SPDX-License-Identifier: GPL-3.0-only
package Overnet::Adapter::Postfix;

use v5.40;
use Digest::SHA qw(sha256_hex);
use JSON::PP    ();

our $VERSION = '0.001';

my $MAX_MESSAGE = 65536;
my $MAX_CONFIG  = 8192;
my $DEADLINE    = 12;
my @FIELDS      = qw(source_id idempotency_key recipient received_at);

sub run_pipe ($class, %args) {
    my $ack = eval {
        local $SIG{ALRM} = sub { die "delivery deadline\n"; };
        alarm $DEADLINE;
        _deliver($args{args}, $args{input}, $args{receive});
        my $output = $args{output};
        print {$output} "received\n" or die "write acknowledgement\n";
        close $output                or die "close acknowledgement\n";
        1;
    };
    alarm 0;
    return $ack ? 0 : 75;
}

sub _deliver ($args, $input, $receive) {
    die "backend arguments\n"
        unless ref $args eq 'ARRAY'
        && @$args == 2
        && length($args->[1]) <= 2048
        && ref $receive eq 'CODE';
    open my $file, '<:raw', $args->[0] or die "configuration\n";
    my $config = JSON::PP::decode_json(_read_bounded($file, $MAX_CONFIG));
    close $file or die "configuration\n";
    die "configuration\n" unless ref $config eq 'HASH';

    my $metadata = JSON::PP::decode_json($args->[1]);
    die "metadata\n" unless ref $metadata eq 'HASH' && keys(%$metadata) == @FIELDS;
    for my $field (@FIELDS) {
        die "metadata\n" unless defined $metadata->{$field} && !ref $metadata->{$field};
    }
    die "received_at\n" unless $metadata->{received_at} =~ /\A[0-9]{1,10}\z/a;

    my $raw             = _read_bounded($input, $MAX_MESSAGE);
    my $expected_digest = sha256_hex($raw);
    my $expected_time   = 0 + $metadata->{received_at};
    my $result          = $receive->($config, $metadata, $raw);
    die "custody\n"
        unless ref $result eq 'HASH'
        && ($result->{status} // '') eq 'received'
        && ref $result->{receipt} eq 'HASH';
    my $receipt = $result->{receipt};
    die "receipt\n" unless keys(%$receipt) == 3;

    for my $field (qw(entry_id content_sha256 received_at)) {
        die "receipt\n" unless defined $receipt->{$field} && !ref $receipt->{$field};
    }
    die "receipt\n"
        unless $receipt->{entry_id} =~ /\A[1-9][0-9]{0,17}\z/a
        && $receipt->{content_sha256} eq $expected_digest
        && $receipt->{received_at} =~ /\A[0-9]{1,10}\z/a
        && $receipt->{received_at} == $expected_time;
    return;
}

sub _read_bounded ($file, $limit) {
    my $bytes = '';
    while (1) {
        my $count = sysread $file, my $chunk, $limit + 1 - length($bytes);
        die "read\n" unless defined $count;
        last if !$count;
        $bytes .= $chunk;
        die "size\n" if length($bytes) > $limit;
    }
    return $bytes;
}

1;
