use strictures 2;
use Test2::V0;

use Net::Nostr::Key;
use Overnet::Authority::Delegation;
use Overnet::Core::Nostr;

subtest 'create_auth_event builds a verifiable kind 22242 auth event' => sub {
    my $key        = Overnet::Core::Nostr->generate_key;
    my $challenge  = 'c' x 64;
    my $scope      = 'irc://irc.example.test/overnet';
    my $created_at = 1_744_301_000;

    my $event = Overnet::Authority::Delegation->create_auth_event(
        key        => $key,
        challenge  => $challenge,
        scope      => $scope,
        created_at => $created_at,
    );

    is $event->{kind},       22242,       'the auth event uses kind 22242';
    is $event->{created_at}, $created_at, 'the auth event preserves the requested timestamp';
    is $event->{content},    '',          'the auth event uses an empty content payload';
    is $event->{tags},
        [[relay => $scope], [challenge => $challenge],],
        'the auth event includes the required relay scope and challenge tags';
    like $event->{id},  qr/\A[0-9a-f]{64}\z/mx,  'the auth event is signed';
    like $event->{sig}, qr/\A[0-9a-f]{128}\z/mx, 'the auth event includes a Schnorr signature';

    my $verification = Overnet::Authority::Delegation->verify_auth_event(
        challenge => $challenge,
        scope     => $scope,
        event     => $event,
    );

    ok $verification->{valid}, 'the generated auth event verifies';
    is $verification->{pubkey}, $key->pubkey_hex, 'the generated auth event preserves the signing pubkey';
};

subtest 'create_delegation_grant_event builds a verifiable kind 14142 delegation grant' => sub {
    my $key             = Overnet::Core::Nostr->generate_key;
    my $relay_url       = 'ws://127.0.0.1:7448';
    my $scope           = 'irc://irc.example.test/overnet';
    my $delegate_pubkey = 'd' x 64;
    my $session_id      = 'session-123';
    my $expires_at      = 1_744_304_600;
    my $created_at      = 1_744_301_100;

    my $event = Overnet::Authority::Delegation->create_delegation_grant_event(
        key             => $key,
        relay_url       => $relay_url,
        scope           => $scope,
        delegate_pubkey => $delegate_pubkey,
        session_id      => $session_id,
        expires_at      => $expires_at,
        created_at      => $created_at,
        nick            => 'alice',
    );

    is $event->{kind},       14142,       'the delegation grant uses the default kind 14142';
    is $event->{created_at}, $created_at, 'the delegation grant preserves the requested timestamp';
    is $event->{content},    '',          'the delegation grant uses an empty content payload';
    is $event->{tags},
        [
        [relay      => $relay_url],
        [server     => $scope],
        [delegate   => $delegate_pubkey],
        [session    => $session_id],
        [expires_at => $expires_at],
        [nick       => 'alice'],
        ],
        'the delegation grant includes the required relay, scope, delegate, session, and expiration tags';
    like $event->{id},  qr/\A[0-9a-f]{64}\z/mx,  'the delegation grant is signed';
    like $event->{sig}, qr/\A[0-9a-f]{128}\z/mx, 'the delegation grant includes a Schnorr signature';

    my $verification = Overnet::Authority::Delegation->verify_delegation_grant(
        now              => $created_at,
        authority_pubkey => $key->pubkey_hex,
        relay_url        => $relay_url,
        scope            => $scope,
        delegate_pubkey  => $delegate_pubkey,
        session_id       => $session_id,
        expires_at       => $expires_at,
        event            => $event,
    );

    ok $verification->{valid}, 'the generated delegation grant verifies';
    is $verification->{pubkey}, $key->pubkey_hex, 'the generated delegation grant preserves the signing pubkey';
};

subtest 'auth event creation and verification reject invalid inputs' => sub {
    my $key = Overnet::Core::Nostr->generate_key;

    like dies { Overnet::Authority::Delegation->create_auth_event(key => 'junk') },
        qr/key must be an Overnet::Core::Nostr::Key instance/, 'unwrapped keys croak';

    my $create = sub {
        return Overnet::Authority::Delegation->create_auth_event(key => $key, @_);
    };
    is $create->(scope     => 's')->{reason}, 'challenge is required', 'a challenge is required';
    is $create->(challenge => 'c', scope => [])->{reason}, 'scope is required', 'a scalar scope is required';
    is $create->(challenge => 'c', scope => 's', created_at => undef)->{reason},
        'created_at is required', 'an explicit undef created_at is refused';
    ok $create->(challenge => 'c', scope => 's')->{created_at}, 'created_at defaults to now';

    my $event  = $create->(challenge => 'c' x 64, scope => 'irc://net/scope');
    my $verify = sub {
        my (%override) = @_;
        return Overnet::Authority::Delegation->verify_auth_event(
            challenge => 'c' x 64,
            scope     => 'irc://net/scope',
            event     => $event,
            %override,
        );
    };
    is $verify->(challenge => q{})->{reason},    'challenge is required',   'verification requires a challenge';
    is $verify->(scope     => undef)->{reason},  'scope is required',       'verification requires a scope';
    is $verify->(event     => 'junk')->{reason}, 'event must be an object', 'events must be hashes';
    is $verify->(event     => {kind => 22_242})->{reason},
        'event must be a valid signed Nostr event', 'unsigned events are refused';

    my $wrong_kind = $key->sign_event_hash(
        event => {
            kind       => 1,
            created_at => 1,
            tags       => [['relay', 'irc://net/scope'], ['challenge', 'c' x 64]],
            content    => q{}
        },
    );
    is $verify->(event => $wrong_kind)->{reason}, 'auth event requires kind 22242', 'wrong kinds are refused';

    my $wrong_challenge = $key->sign_event_hash(
        event => {
            kind       => 22_242,
            created_at => 1,
            tags       => [['relay', 'irc://net/scope'], ['challenge', 'x']],
            content    => q{}
        },
    );
    is $verify->(event => $wrong_challenge)->{reason},
        'auth event challenge does not match', 'foreign challenges are refused';

    my $wrong_scope =
        $key->sign_event_hash(
        event => {kind => 22_242, created_at => 1, tags => [['challenge', 'c' x 64]], content => q{}},);
    is $verify->(event => $wrong_scope)->{reason},
        'auth event relay scope does not match', 'missing relay scopes are refused';
};

subtest 'delegation grants validate every field' => sub {
    my $key  = Overnet::Core::Nostr->generate_key;
    my %base = (
        relay_url       => 'ws://127.0.0.1:1',
        scope           => 'irc://net/scope',
        delegate_pubkey => 'd' x 64,
        session_id      => 'session-1',
        expires_at      => 100,
        created_at      => 50,
    );

    my $create = sub {
        my (%override) = @_;
        return Overnet::Authority::Delegation->create_delegation_grant_event(key => $key, %base, %override);
    };

    is $create->(relay_url       => q{})->{reason},   'relay_url is required', 'relay_url is validated';
    is $create->(scope           => undef)->{reason}, 'scope is required',     'scope is validated';
    is $create->(delegate_pubkey => 'D' x 64)->{reason}, 'delegate_pubkey is required',
        'delegate pubkeys must be lowercase hex';
    is $create->(session_id => [])->{reason},      'session_id is required',          'session_id is validated';
    is $create->(expires_at => 'later')->{reason}, 'expires_at is required',          'expires_at must be digits';
    is $create->(kind       => 0)->{reason},       'kind must be 14142',              'kind is validated';
    is $create->(created_at => undef)->{reason},   'created_at is required',          'created_at is validated';
    is $create->(nick       => q{})->{reason},     'nick must be a non-empty string', 'empty nicks are refused';
    is $create->(nick       => {})->{reason},      'nick must be a non-empty string', 'reference nicks are refused';

    my $nickless = $create->();
    is $nickless->{kind},                  14_142, 'grants always use the protocol kind';
    is $create->(kind => 14_143)->{valid}, 0,      'noncanonical kinds are refused';
    is $create->(kind => 14_142)->{kind},  14_142, 'canonical legacy kind is accepted';
    is scalar(grep { ref($_) eq 'ARRAY' && $_->[0] eq 'nick' } @{$nickless->{tags}}), 0, 'nick tags are optional';
    ok $create->()->{id}, 'the default grant signs';

    my $grant  = $create->();
    my $verify = sub {
        my (%override) = @_;
        return Overnet::Authority::Delegation->verify_delegation_grant(
            now              => 50,
            authority_pubkey => $key->pubkey_hex,
            %base,
            event => $grant,
            %override,
        );
    };

    is $verify->(authority_pubkey => 'nope')->{reason}, 'authority_pubkey is required',
        'the authority pubkey is validated first';
    is $verify->(assignment_id => 'bad')->{valid}, 0, 'malformed assignment cannot activate a grant';
    is $verify->(assignment_id => 'e' x 64, session_id => 'fresh')->{valid}, 0,
        'recovered grant cannot match a freshly issued session identifier';
    is $verify->(assignment_id => 'e' x 64)->{activation},
        {assignment_id => 'e' x 64, grant_id => $grant->{id}}, 'activation binds an exact grant ID';
    is $verify->(event => [])->{reason},     'event must be an object',                    'events must be hashes';
    is $verify->(kind  => 14_143)->{reason}, 'delegation event uses the wrong event kind', 'kind overrides are refused';
    ok $verify->(kind  => 14_142)->{valid}, 'canonical legacy kind is accepted';
    my $foreign_kind = $key->create_event_hash(
        kind       => 14_143,
        created_at => $grant->{created_at},
        content    => $grant->{content},
        tags       => $grant->{tags},
    );
    is $verify->(event => $foreign_kind)->{reason}, 'delegation event uses the wrong event kind',
        'a signed noncanonical event is refused';
    is $verify->(event => $foreign_kind, kind => 14_143)->{valid}, 0, 'an override cannot permit a foreign kind';
    is $verify->(authority_pubkey => 'e' x 64)->{reason},
        'delegation event pubkey does not match the authenticated user', 'foreign signers are refused';
    is $verify->(relay_url => 'ws://other:1')->{reason},
        'delegation event relay does not match', 'relay mismatches are refused';
    is $verify->(scope => 'irc://other/scope')->{reason},
        'delegation event server scope does not match', 'scope mismatches are refused';
    is $verify->(delegate_pubkey => 'e' x 64)->{reason},
        'delegation event delegate pubkey does not match', 'delegate mismatches are refused';
    is $verify->(session_id => 'session-2')->{reason},
        'delegation event session does not match', 'session mismatches are refused';
    is $verify->(expires_at => 101)->{reason},
        'delegation event expiration does not match', 'expiration mismatches are refused';

    my $verified = Overnet::Authority::Delegation->verify_delegation_grant(
        now              => 50,
        authority_pubkey => $key->pubkey_hex,
        %base,
        event => $grant,
    );
    ok $verified->{valid}, 'a matching grant verifies';
    is $verified->{event_id}, $grant->{id}, 'the verified grant echoes its event id';

    my $duplicate_tags = $key->sign_event_hash(
        event => {
            kind       => 14_142,
            created_at => 50,
            content    => q{},
            tags       => [
                ['relay', 'ws://127.0.0.1:1'],
                ['relay', 'ws://ignored:1'],
                ['short'],
                ['server',     'irc://net/scope'],
                ['delegate',   'd' x 64],
                ['session',    'session-1'],
                ['expires_at', '100'],
            ],
        },
    );
    ok(
        Overnet::Authority::Delegation->verify_delegation_grant(
            now              => 50,
            authority_pubkey => $key->pubkey_hex,
            %base,
            event => $duplicate_tags,
        )->{valid},
        'duplicate and malformed tags are tolerated with first-value-wins semantics',
    );
};

subtest 'delegated action checks are reusable outside hosted IRC channels' => sub {
    my $user      = Overnet::Core::Nostr->load_key(privkey => '1' x 64);
    my $delegate  = Overnet::Core::Nostr->load_key(privkey => '2' x 64);
    my $relay_url = 'wss://authority.example.test';
    my @tags      = (
        [relay      => $relay_url],
        [server     => 'https://lists.example.test/family'],
        [delegate   => $delegate->pubkey_hex],
        [session    => 'list-session'],
        [expires_at => '2000'],
    );
    my $grant_for = sub {
        my (%override) = @_;
        return Overnet::Core::Nostr->event_from_wire(
            $user->create_event_hash(kind => 14_142, created_at => 1_000, content => q{}, tags => \@tags, %override),);
    };
    my $grant  = $grant_for->();
    my $action = Overnet::Core::Nostr->event_from_wire(
        $delegate->create_event_hash(kind => 1, created_at => 1_999, content => 'list action', tags => []),);
    ok lives { $grant->validate; $action->validate; }, 'caller supplies signature-validated events';
    my $check = sub {
        my (%override) = @_;
        return Overnet::Authority::Delegation->verify_delegated_action_grant(
            grant        => $grant,
            event        => $action,
            actor_pubkey => $user->pubkey_hex,
            relay_url    => $relay_url,
            now          => 1_999,
            %override,
        );
    };
    is $check->(), {valid => 1, pubkey => $user->pubkey_hex},
        'the matching grant identifies the acting user before the exclusive expiry boundary';
    is $check->(now => 2_000)->{valid}, 0, 'a backdated action cannot pass at receiver expiry';
    is $check->(now => undef)->{valid}, 0, 'an unavailable clock fails closed';
    is $check->(now => 2_001, trusted_acceptance => {event_id => $action->id, accepted_at => 1_999})->{valid},
        1, 'trusted history of this exact action permits later verification';
    is $check->(now => 2_001, trusted_acceptance => {event_id => '0' x 64, accepted_at => 1_999})->{valid},
        0, 'another event receipt cannot authorize a new ID';
    my $assignment_id = 'a' x 64;
    my $activation    = {assignment_id => $assignment_id, grant_id => $grant->id};
    my $receipt       = {assignment_id => $assignment_id, accepted_at => 1_999, event_id => $action->id};
    my %live          = (assignment_id => $assignment_id, activation => $activation);
    my %past          = (assignment_id => $assignment_id, historical => 1, trusted_acceptance => $receipt);
    is $check->(%live)->{valid}, 1, 'a current session authorizes a new action under its original assignment';
    is $check->(%live, assignment_id => 'b' x 64)->{valid}, 0, 'the same grant is inactive after a move';
    is $check->(trusted_acceptance   => $receipt)->{valid}, 0, 'a named receipt cannot be used as static evidence';
    is $check->(assignment_id => undef)->{valid},          0, 'unknown assignment cannot downgrade to static admission';
    is $check->(activation    => $activation)->{valid},    0, 'activation without a trusted route is insufficient';
    is $check->(assignment_id => $assignment_id)->{valid}, 0, 'missing activation fails closed';
    is $check->(%live, activation => {%{$activation}, grant_id => 'f' x 64})->{valid}, 0,
        'activation cannot be borrowed from another grant';
    is $check->(%live, now => 2_000, trusted_acceptance => $receipt)->{valid}, 0,
        'receipt cannot extend live admission';
    is $check->(%past, now                => 2_000)->{valid}, 1, 'original evidence works after expiry';
    is $check->(%past, trusted_acceptance => undef)->{valid}, 0, 'named history always requires a receipt';

    for my $change ({event_id => 'b' x 64}, {accepted_at => 'never'}, {accepted_at => 2_000}, {assignment_id => undef})
    {
        is $check->(%past, trusted_acceptance => {%{$receipt}, %{$change}})->{valid}, 0,
            'invalid historical evidence rejected even while grant unexpired';
    }
    is $check->(%past, now => 1_998)->{valid}, 0, 'future acceptance evidence is unusable';
    my $boundary_action = Overnet::Core::Nostr->event_from_wire(
        $delegate->create_event_hash(kind => 1, created_at => 2_000, content => q{}, tags => []));
    is $check->(event      => $boundary_action)->{valid}, 0, 'event time at expiry is also rejected';
    is $check->(grant      => undef)->{valid},            0, 'a missing grant is refused';
    is $check->(grant_kind => 14_142)->{valid},           1, 'canonical legacy kind is accepted';
    is $check->(grant_kind => 1)->{valid},                0, 'noncanonical kind override is refused';
    is $check->(grant      => $grant_for->(kind => 1))->{reason}, 'delegation grant uses the wrong event kind',
        'a signed noncanonical grant is refused without an expected-kind argument';
    is $check->(grant => $grant_for->(kind => 1), grant_kind => 1)->{valid}, 0,
        'an override cannot permit a noncanonical grant';
    is $check->(actor_pubkey => $delegate->pubkey_hex)->{valid},      0, 'a different acting user is refused';
    is $check->(relay_url    => 'wss://other.example.test')->{valid}, 0, 'a different authority endpoint is refused';
    my $wrong_signer = Overnet::Core::Nostr->event_from_wire(
        $user->create_event_hash(kind => 1, created_at => 2_000, content => q{}, tags => []),);
    is $check->(event => $wrong_signer)->{valid}, 0, 'an action signed by another key is refused';
    my $late_action = Overnet::Core::Nostr->event_from_wire(
        $delegate->create_event_hash(kind => 1, created_at => 2_001, content => q{}, tags => []),);
    is $check->(event => $late_action)->{reason}, 'delegation grant has expired',
        'actions after grant expiry are refused';

    for my $field (qw(delegate relay server session expires_at)) {
        my @missing = grep { $_->[0] ne $field } @tags;
        is $check->(grant => $grant_for->(tags => \@missing))->{valid}, 0, "missing $field is refused";
        for my $value (q{}, 'incorrect') {
            next if $value eq 'incorrect' && ($field eq 'server' || $field eq 'session');
            my @changed = map { $_->[0] eq $field ? [$field, $value] : $_ } @tags;
            is $check->(grant => $grant_for->(tags => \@changed))->{valid}, 0, "invalid $field is refused";
        }
    }
};

subtest 'load_key accepts PEM text, raw hex, and nsec secrets' => sub {
    my $net_key = Net::Nostr::Key->new;

    my $pem_key = Overnet::Core::Nostr->load_key(privkey => $net_key->privkey_pem,);
    is $pem_key->pubkey_hex, $net_key->pubkey_hex, 'PEM key text loads correctly';

    my $hex_key = Overnet::Core::Nostr->load_key(privkey => $net_key->privkey_hex,);
    is $hex_key->pubkey_hex, $net_key->pubkey_hex, 'raw hex key text loads correctly';

    my $nsec_key = Overnet::Core::Nostr->load_key(privkey => $net_key->privkey_nsec,);
    is $nsec_key->pubkey_hex, $net_key->pubkey_hex, 'nsec key text loads correctly';
};

done_testing;
