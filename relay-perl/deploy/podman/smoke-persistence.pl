use strict;
use warnings;

use Net::Nostr::Key;
use Overnet::Core::Nostr;
use JSON ();

my ($action, $url, $role, $relay_url, $grant_kind, $id) = @ARGV;
if ($action eq 'publish') {
    my $key = Net::Nostr::Key->new;
    my $event;
    if ($role eq 'authority') {
        $event = $key->create_event(
            kind    => $grant_kind,
            content => q{},
            tags    => [
                [relay      => $relay_url],
                [server     => 'irc://smoke.example.test/network'],
                [delegate   => Net::Nostr::Key->new->pubkey_hex],
                [session    => 'sqlite-smoke'],
                [expires_at => (time + 600) . q{}],
            ],
        );
    } else {
        my $object = 'irc:smoke:#sqlite';
        $event = $key->create_event(
            kind => 37_800,
            tags => [
                [overnet_v   => '0.1.0'],
                [overnet_et  => 'chat.topic'],
                [overnet_ot  => 'chat.channel'],
                [overnet_oid => $object],
                [v           => '0.1.0'],
                [t           => 'chat.topic'],
                [o           => 'chat.channel'],
                [d           => $object],
            ],
            content =>
                JSON::encode_json({provenance => {type => 'native'}, body => {text => 'SQLite persistence smoke'}}),
        );
    }
    my $result = Overnet::Core::Nostr->publish_event(relay_url => $url, event => $event->to_hash);
    die "publication not accepted: $result->{message}\n" if !$result->{accepted};
    print $event->id, "\n";
} elsif ($action eq 'query') {
    die "missing exact event ID\n" unless defined $id && $id =~ /\A[0-9a-f]{64}\z/mxs;
    my $events = Overnet::Core::Nostr->query_events(relay_url => $url, filters => [{ids => [$id]}]);
    die "exact event not retrieved after restart\n" unless @{$events} == 1 && $events->[0]{id} eq $id;
} else {
    die "unknown smoke action\n";
}
