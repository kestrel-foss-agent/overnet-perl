use strictures 2;
use FindBin;
use lib "$FindBin::Bin/lib";
use Overnet::Test::Postgres qw(with_schema);
use Test2::V0;
use File::Temp qw(tempdir);
use JSON       ();
use Net::Nostr::Key;
use Overnet::Authority::Delegation;
use Overnet::Authority::HostedChannel::Relay qw(build_authoritative_relay);

{

    package t::authority_audit::Connection;
    sub send { push @{$_[0]{messages}}, $_[1]; }
    sub on { $_[0]{handlers}{$_[1]} = $_[2]; }
    sub close { $_[0]{closed} = 1; }
}
{

    package t::authority_audit::Message;
    sub body { $_[0]{body} }
}
my $directory = tempdir(CLEANUP => 1);
my $now       = 2_000_000_000;
my $expires   = $now + 60;
my $user      = Net::Nostr::Key->new;
my @delegates = (Net::Nostr::Key->new, Net::Nostr::Key->new);

sub relay {
    return build_authoritative_relay(
        relay_url  => 'ws://authority.test',
        grant_kind => 14142,
        database   => "$directory/store.sqlite",
        clock      => sub {$now}
    );
}

sub publish {
    my ($relay, $event) = @_;
    my $connection = bless {messages => []}, 't::authority_audit::Connection';
    $relay->_connections({audit => $connection});
    $relay->_subscriptions({});
    $relay->_handle_event('audit', $event);
    return JSON::decode_json($connection->{messages}[-1]);
}
my @grants = map {
    $user->create_event(
        kind       => 14142,
        created_at => $now,
        content    => q{},
        tags       => [
            [relay      => 'ws://authority.test'],
            [server     => 'irc://service.test/network'],
            [session    => 'session-' . $_],
            [delegate   => $delegates[$_]->pubkey_hex],
            [expires_at => "$expires"],
        ]
    );
} 0 .. 1;
my $relay = relay();
for my $grant (@grants) {
    ok publish($relay, $grant)->[2], 'concurrent grant accepted';
}
$relay = relay();
for my $grant (@grants) {
    ok $relay->store->get_by_id($grant->id), 'grant retained across restart';
}

sub action {
    my (%args) = @_;
    my $index  = $args{index} // 0;
    my $kind   = $args{kind}  // 9000;
    return $delegates[$index]->create_event(
        kind       => $kind,
        created_at => $args{created_at} // $now,
        content    => $args{content}    // q{},
        tags       => [
            [$kind == 39000 ? 'd' : 'h', 'group'],
            [overnet_actor     => $user->pubkey_hex],
            [overnet_authority => $grants[$index]->id],
            [overnet_sequence  => '1'],
            [p                 => $user->pubkey_hex, 'irc.operator'],
            @{$args{extra_tags} // []},
        ]
    );
}
my $accepted = action();
ok publish($relay, $accepted)->[2],          'first session can establish the operator';
ok publish($relay, action(index => 1))->[2], 'concurrent session remains usable';
is $relay->store->acceptance_for($accepted->id), {event_id => $accepted->id, accepted_at => $now},
    'authority stores exact-ID local acceptance evidence';
$now = $expires;
my $reply = publish($relay, action(created_at => $expires - 1, content => 'new backdated event'));
ok !$reply->[2], 'backdated new ID is refused at receiver expiry';
like $reply->[3], qr/expired/, 'failure explains expiry';
my $count = $relay->store->event_count;
$relay = relay();
ok publish($relay, $accepted)->[2], 'already accepted ID remains an idempotent replay after restart';
is $relay->store->event_count,                                  $count, 'replay stores nothing and repeats no mutation';
is $relay->store->acceptance_for($accepted->id)->{accepted_at}, $expires - 60, 'replay preserves the original receipt';
subtest 'Nostr deletion and blanket eviction cannot discard authority history' => sub {
    like dies {
        build_authoritative_relay(
            relay_url  => 'ws://authority.test',
            grant_kind => 14142,
            store      => Overnet::Relay::Store->new(max_events => 1)
        )
    }, qr/blanket eviction/, 'unsafe authority store refused';
    for my $tag ([e => $grants[0]->id], [a => '14142:' . $user->pubkey_hex . ':']) {
        my $request = $user->create_event(kind => 5, tags => [$tag], content => q{});
        like publish($relay, $request)->[3], qr/cannot delete authority history/, 'cannot delete retained evidence';
        ok $relay->store->get_by_id($grants[0]->id), 'retained by ID';
    }
    my $ordinary = $user->create_event(kind => 1, content => 'temporary');
    ok publish($relay, $ordinary)->[2], 'ordinary content stored';
    my $delete = $user->create_event(
        kind    => 5,
        tags    => [[e => $ordinary->id], [a => '30000:test:item'], [a => '']],
        content => q{}
    );
    ok publish($relay, $delete)->[2],            'ordinary content can still be deleted';
    ok !$relay->store->get_by_id($ordinary->id), 'ordinary deletion takes effect';
};

sub _named_move {
    my ($backend) = @_;
    my $clock     = $expires - 60;
    my $url       = 'ws://authority.test';
    my ($old, $new) = ('a' x 64, 'b' x 64);

    # The destination previously signed a delegated 39000. Changing the
    # snapshot signer must not change the ordering of that historical write.
    my ($source, $destination) = (Net::Nostr::Key->new, $delegates[0]);
    my $profile = {group_id => 'group', bootstrap_pubkey => $user->pubkey_hex};
    my $route   = {
        valid         => 1,
        outcome       => 'resolved',
        profile_data  => $profile,
        usable_until  => $clock + 10,
        assignment_id => $old,
        assignments   => {$old => {relay_url => $url, pubkey => $source->pubkey_hex}},
    };
    my %sessions;
    my $naming = {
        resolve        => sub { return $route },
        activation_for => sub { my ($group, $id) = @_; return $sessions{$group}{$id} },
    };
    my %base = (relay_url => $url, grant_kind => 14142, clock => sub {$clock}, naming => $naming);
    my $path = "$directory/named.$backend";
    my %storage =
          $backend eq 'postgres' ? (store_backend => 'postgres', database => $ENV{OVERNET_TEST_POSTGRES_DSN})
        : $backend eq 'sqlite'   ? (database => $path)
        :                          (store_file => $path);
    my $open = sub {
        my ($key, @options) = @_;
        return build_authoritative_relay(%base, snapshot_pubkeys => [$key->pubkey_hex], %storage, @options);
    };
    for my $invalid (undef, [], {}, {resolve => sub { }}) {
        like dies { $open->($source, naming => $invalid) }, qr/naming requires/,
            'bad config cannot fall back to static';
    }
    like dies { $open->($source, snapshot_pubkeys => []) }, qr/naming requires/, 'named relay needs an assigned signer';
    like dies { $open->($source, store => Net::Nostr::RelayStore->new) }, qr/acceptance evidence/,
        'named relay requires a store that preserves admission evidence';
    my $activate = sub {
        my ($index) = @_;
        my $verified = Overnet::Authority::Delegation->verify_delegation_grant(
            event            => $grants[$index]->to_hash,
            authority_pubkey => $user->pubkey_hex,
            scope            => 'irc://service.test/network',
            relay_url        => $url,
            session_id       => "session-$index",
            delegate_pubkey  => $delegates[$index]->pubkey_hex,
            expires_at       => $expires,
            now              => $clock,
            assignment_id    => $route->{assignment_id},
        );
        ok $verified->{valid}, 'verified the service-issued session';
        $sessions{group}{$grants[$index]->id} = $verified->{activation};
    };
    my $snapshot = sub {
        my ($signer, $kind, $group) = @_;
        return $signer->create_event(
            kind       => $kind,
            created_at => $clock,
            content    => q{},
            tags       => [[d => $group // 'group']]
        );
    };
    my $host = $open->($source);
    ok publish($host,  $grants[0])->[2], 'grant retained, without activating it';
    ok !publish($host, $accepted)->[2],  'mere publication grants no rights';
    $activate->(0);
    ok !publish($host, $snapshot->($source, 39000))->[2], 'a snapshot cannot seed an operator';
    like publish($host, $snapshot->($source, 39001, ''))->[3], qr/^invalid: named event needs a group/,
        'a group identifier is required before lookup';
    $profile->{bootstrap_pubkey} = $destination->pubkey_hex;

    for my $kind (9000, 39000) {
        ok !publish($host, action(kind => $kind, created_at => $clock))->[2],
            'only the bound user can create this group';
    }
    $profile->{bootstrap_pubkey} = $user->pubkey_hex;
    my $metadata = action(kind => 39000, created_at => $clock);
    ok publish($host, $metadata)->[2], 'bound user may create metadata';
    ok publish($host, $accepted)->[2], 'bound user becomes operator';
    my $join = action(kind => 9021, created_at => $clock);
    ok publish($host, $join)->[2], 'a same-second join follows the creation metadata';
    my $original_snapshot = $source->create_event(
        kind       => 39000,
        created_at => $clock,
        content    => q{},
        tags       => $metadata->tags,
    );
    ok publish($host, $original_snapshot)->[2], 'assigned snapshot identity accepted';
    is $host->store->acceptance_for($accepted->id)->{assignment_id}, $old, 'original assignment recorded';
    ++$clock;
    my $restrict =
        action(kind => 9002, created_at => $clock, extra_tags => [['closed'], [ban => '*!*@banned.test']]);
    ok publish($host, $restrict)->[2], 'operator closes the group and applies a ban before moving';
    my $state = sub {
        my ($signer) = @_;
        return Overnet::Authority::HostedChannel::Relay::_derive_group_state(
            relay            => $host,
            group_id         => 'group',
            snapshot_signers => {$signer->pubkey_hex => 1},
        );
    };
    my $before_move = $state->($source);
    ok $before_move->{closed}, 'closure is in force at the source';
    is $before_move->{ban_masks}, ['*!*@banned.test'], 'ban is in force at the source';
    $clock = $route->{usable_until};
    my $old_write = action(kind => 9002, created_at => $clock);
    like publish($host, $old_write)->[3], qr/no current hosting assignment/,
        'proof stops being usable at conservative boundary';
    my $original  = $route;
    my $refreshed = {%{$original}, usable_until => $clock + 20};

    for my $bad (
        undef,
        {valid         => 0},
        {outcome       => 'suspended'},
        {outcome       => 'conflict'},
        {assignment_id => undef},
        {usable_until  => 'invalid'},
        {profile_data  => {%{$profile}, bootstrap_pubkey => 'bad'}},
        {profile_data  => {%{$profile}, group_id         => 'another'}},
        {assignments   => {$old => {relay_url => 'ws://other.test', pubkey => $source->pubkey_hex}}},
    ) {
        $route = $bad ? {%{$refreshed}, %{$bad}} : undef;
        like publish($host, $old_write)->[3], qr/no current hosting assignment/,
            'unavailable, mismatched or invalid route refuses the write even when the previous grant is still active';
    }
    $route = {%{$refreshed}, assignment_id => $new, assignments => {$new => $original->{assignments}{$old}}};
    like publish($host, $snapshot->($source, 39003))->[3], qr/history/,
        'warm cache cannot admit an unrelated registration at the same group, key and URL';
    $route = {
        %{$original},
        assignment_id => $new,
        usable_until  => $clock + 30,
        assignments   => {%{$original->{assignments}}, $new => {relay_url => $url, pubkey => $destination->pubkey_hex}}
    };
    ok !publish($host, $old_write)->[2], 'source cannot use a route that selects another authority';
    undef $host;
    like dies { build_authoritative_relay(relay_url => $url, grant_kind => 14142, %storage) },
        qr/named authority history/, 'named store cannot silently revert to static admission';
    $host = $open->($destination, store => Overnet::Relay::Store->new);
    like publish($host, $old_write)->[3], qr/history/, 'reactivation cannot start an empty group';
    $host = $open->($destination, store => $relay->store);
    like publish($host, $old_write)->[3], qr/history/, 'static history cannot establish a named group';

    for my $invalid ([$destination, $clock - 1], [$source, $clock + 1]) {
        my $store = Overnet::Relay::Store->new;
        $store->store($snapshot->($invalid->[0], 39001), $invalid->[1], $old);
        $host = $open->($destination, store => $store);
        like publish($host, $old_write)->[3], qr/history/,
            'the wrong historical signer or a future receipt invalidates recovery';
    }
    $host = $open->($destination, naming => {%{$naming}, resolve => sub { die 'offline' }});
    like publish($host, $old_write)->[3], qr/unavailable/, 'failed lookup refuses admission';
    $host = $open->($destination);
    my $before = $host->store->event_count;
    ok publish($host, $accepted)->[2],  'historical replay remains idempotent';
    ok publish($host, $grants[0])->[2], 'republishing the old grant does not activate it';
    is $host->store->event_count, $before, 'no duplicate effects';
    like publish($host, $old_write)->[3], qr/not active/,
        'even an unexpired session at the same URL cannot authorize a new ID';
    my @ordered =
        Overnet::Authority::HostedChannel::Relay::_group_events($host, 'group', {$destination->pubkey_hex => 1});
    is [map { $_->id } grep { $_->kind != 9000 } @ordered],
        [map { $_->id } ($metadata, $join, $original_snapshot, $restrict)],
        'even with identical tags, metadata and snapshots retain their phases under the original authority';
    is $state->($destination), $before_move, 'operators, membership, closure and bans survive a move';
    ok !publish($host, $snapshot->($source, 39001))->[2],               'previous snapshot signer loses live authority';
    ok !publish($host, $snapshot->($destination, 39001, 'other'))->[2], 'assignment is scoped to its group';
    ok publish($host,  $grants[1])->[2],                                'new grant retained';
    my $new_write = action(index => 1, kind => 9002, created_at => $clock);
    ok !publish($host, $new_write)->[2], 'new grant still needs trusted activation';
    $activate->(1);
    ok publish($host, $new_write)->[2], 'fresh session can use the original operator role';
    is $host->store->acceptance_for($new_write->id)->{assignment_id}, $new, 'new action recorded under new assignment';
    {
        local $naming->{resolve} = sub { ++$clock; return $route };
        ok publish($host, $snapshot->($destination, 39003))->[2], 'snapshot signer still admitted after a slow lookup';
    }
    $host = $open->($destination);
    ok publish($host, action(index => 1, kind => 9002, content => 'again', created_at => $clock))->[2],
        'history from both assignments verifies after reopening';
    {
        my $start = $clock;
        my $finish;
        local $naming->{activation_for} = sub {
            my ($group, $id) = @_;
            $clock = $finish;
            return $sessions{$group}{$id};
        };
        my $pending = action(index => 1, kind => 9002, content => 'delayed', created_at => $start);
        for my $end (undef, "$start.5", $start - 1, $route->{usable_until}, $expires) {
            $clock  = $start;
            $finish = $end;
            my $grant_expired = defined $end && $end == $expires;
            local $route->{usable_until} = $expires + 1 if $grant_expired;
            my $response = publish($host, $pending);
            ok !$response->[2], 'an uncertain clock or expired proof or grant during admission stops the write';
            my $reason = $grant_expired ? qr/^unauthorized:.*expired/ : qr/^unavailable:.*clock/;
            like $response->[3], $reason, 'distinguish grant expiry from an unusable proof or clock';
            ok !$host->store->get_by_id($pending->id), 'refusal leaves no receipt or side effect';
        }
        $clock  = $start;
        $finish = $start + 1;
        ok publish($host, $pending)->[2], 'a delay inside both validity intervals is allowed';
        is $host->store->acceptance_for($pending->id)->{accepted_at}, $finish, 'receipt records the time of admission';
    }
    $host->store->delete_by_id($grants[0]->id);
    $host = $open->($destination);
    like publish($host, action(index => 1, created_at => $clock))->[3], qr/history/,
        'loss of the original grant prevents trusting the recovered roles';
}

subtest "same URL hosting move retains signed state and requires a fresh session ($_)" => sub { _named_move($_) }
    for qw(file sqlite);
if ($ENV{OVERNET_TEST_POSTGRES_DSN}) {
    subtest 'same URL hosting move retains signed state and requires a fresh session (postgres)' => sub {
        with_schema(sub { _named_move('postgres') });
    };
}

subtest 'authority transport binds strict wire validation to new connections' => sub {
    my $transport = build_authoritative_relay(relay_url => 'ws://authority.test', grant_kind => 14142);
    my $socket    = bless {messages => []}, 't::authority_audit::Connection';
    $transport->_on_connection($socket, '127.0.0.1');
    my ($connection) = values %{$transport->_connections};
    isa_ok $connection, ['Overnet::Relay::Connection'];
    my $message = bless {body => ' ["EVENT", {"kind":14142,"kind":14142}]'}, 't::authority_audit::Message';
    $socket->{handlers}{each_message}->($socket, $message);
    is JSON::decode_json($socket->{messages}[-1])->[0], 'NOTICE',
        'ambiguous original JSON never reaches authority admission';
    is $transport->store->event_count, 0, 'invalid connection input stores nothing';
};

subtest 'authority transport checks clock, protection, expiry and rejection outcomes' => sub {
    my $clock     = 2_000_000_000;
    my $transport = build_authoritative_relay(
        relay_url  => 'ws://authority.test',
        grant_kind => 14142,
        clock      => sub {$clock}
    );
    my $grant = $grants[0];
    for my $bad_clock (undef, {}, 'not-a-time') {
        $clock = $bad_clock;
        like publish($transport, $grant)->[3], qr/\Aunavailable:/, 'an unavailable receiver clock fails closed';
    }
    $clock = 2_000_000_000;
    my $protected = $user->create_event(
        kind       => 14142,
        created_at => $clock,
        content    => q{},
        tags       => [@{$grant->tags}, ['-']]
    );
    like publish($transport, $protected)->[3], qr/protected/, 'protected authority requires authenticated ownership';
    $transport->_authenticated({audit => {$user->pubkey_hex => 1}});
    ok publish($transport, $protected)->[2], 'the protected author can publish after authentication';
    my $expired = $user->create_event(
        kind       => 14142,
        created_at => $clock,
        content    => q{},
        tags       => [@{$grant->tags}, ['expiration', '1']]
    );
    like publish($transport, $expired)->[3], qr/expired/, 'expired authority is rejected before side effects';
    $transport->on_event(sub { return (0, undef) });
    like publish($transport, $grant)->[3], qr/unauthorized: authority rejected/,
        'a reasonless admission denial still has a typed outcome';
    my $malformed = $user->create_event(kind => 14142, created_at => $clock, content => q{}, tags => [[bad => 7]]);
    like publish($transport, $malformed)->[3], qr/malformed/, 'non-string tag data is rejected on direct admission too';
};

subtest 'the authority never acknowledges an unretained grant' => sub {
    my $transport = build_authoritative_relay(relay_url => 'ws://authority.test', grant_kind => 14142);
    for my $status (0, 1) {
        no warnings 'redefine';
        local *Overnet::Relay::Store::store = sub { return $status };
        my $result = publish($transport, $grants[0]);
        ok !$result->[2], 'requires both successful storage and a retained grant';
        like $result->[3], qr/\Aunavailable:/, 'returns a typed refusal';
    }
};

subtest 'ordinary content invokes retention only when newly stored' => sub {
    my $transport = build_authoritative_relay(relay_url => 'ws://authority.test', grant_kind => 14142);
    my $stored    = 0;
    $transport->{authority_on_stored} = sub { $stored++ };
    my $note = $user->create_event(kind => 1, content => 'ordinary', tags => []);
    ok publish($transport, $note)->[2], 'ordinary Nostr content follows the normal path';
    ok publish($transport, $note)->[2], 'a duplicate stays accepted';
    is $stored, 1, 'duplicate content does not repeat retention side effects';
    my $expired = $user->create_event(kind => 1, content => 'expired', tags => [['expiration', '1']]);
    ok !publish($transport, $expired)->[2], 'expired content is refused';
    is $stored, 1, 'rejected content does not invoke retention';
};

done_testing;
