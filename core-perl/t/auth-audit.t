use strictures 2;
use Test2::V0;
use JSON ();
use Overnet::Auth::Agent;
use Overnet::Auth::Config;
use Overnet::Auth::Exchange;
use Overnet::Auth::StateStore;
use File::Temp qw(tempdir);
use Overnet::Authority::Delegation;
use Overnet::Core::Nostr;

my $key   = Overnet::Core::Nostr->load_key(privkey => '1' x 64);
my $now   = 2_000_000_000;
my $agent = Overnet::Auth::Agent->new(
    identities => [
        {
            identity_id     => 'alice',
            backend_config  => {secret => '1' x 64},
            public_identity => {scheme => 'nostr.pubkey', value => $key->pubkey_hex}
        }
    ],
    allow_unattended_autoapprove => 1,
    clock                        => sub {$now},
);
my $admin = {admin      => 1, program_id => 'admin'};
my $alice = {program_id => 'app.alice'};
my $bob   = {program_id => 'app.bob'};

sub request {
    my ($method, $params) = @_;
    return {type => 'request', id => 'audit', method => $method, params => $params || {}};
}

sub authorize {
    return request(
        'sessions.authorize',
        {
            program_id  => 'app.alice',
            identity_id => 'alice',
            service     => {locators => ['irc://example.test/overnet']},
            %{Overnet::Auth::Exchange->authentication_request(
                    scope     => 'irc://example.test/overnet',
                    challenge => 'challenge'
                )
            },
            @_,
        }
    );
}
subtest 'request content cannot authenticate a caller or authorize administration' => sub {
    for my $method (
        qw(policies.list policies.grant policies.revoke service_pins.list service_pins.set service_pins.forget sessions.list)
    ) {
        my $message = request($method, {caller => $admin, admin => JSON::true});
        $message->{caller} = $message->{_caller} = $admin;
        is $agent->dispatch($message)->{error}{code}, 'auth.policy_denied', $method;
    }
    is $agent->dispatch(authorize(interactive => JSON::true))->{error}{code},
        'auth.policy_denied', 'operator autoapproval does not authenticate callers';
    is $agent->dispatch(authorize(), caller => $bob)->{error}{code},
        'auth.policy_denied', 'bound program cannot claim another program';
    ok $agent->dispatch(request('agent.info'))->{ok}, 'discovery remains available';
};
my $session;
subtest 'sessions belong to the bound program' => sub {
    my $result = $agent->dispatch(authorize(), caller => $alice);
    ok $result->{ok}, 'authenticated program can use operator approval';
    $session = $result->{result}{session_handle};
    ok $session, 'bound caller receives a handle';
    my $listed = $agent->dispatch(request('sessions.list'), caller => $bob);
    is $listed->{result}{sessions}, [], 'other program cannot enumerate it';
    for my $method (qw(sessions.renew sessions.revoke)) {
        is $agent->dispatch(request($method, {session_handle => $session}), caller => $bob)->{error}{code},
            'auth.policy_denied', "$method cannot use a known foreign handle";
    }
    is scalar @{$agent->dispatch(request('sessions.list'), caller => $alice)->{result}{sessions}},
        1, 'failed foreign revocation changed nothing';
};
subtest 'a missing service identity cannot downgrade an existing pin' => sub {
    ok $agent->dispatch(
        request(
            'service_pins.set',
            {
                locator          => 'irc://example.test/overnet',
                service_identity => {scheme => 'nostr.pubkey', value => 'a' x 64},
            }
        ),
        caller => $admin
    )->{ok}, 'trusted administrator pins the service';
    is $agent->dispatch(authorize(), caller => $alice)->{error}{code},
        'auth.service_identity_mismatch', 'omitting an established identity fails closed';
};
subtest 'session expiry is enforced independently of the current policy' => sub {
    ok $agent->dispatch(request('service_pins.forget', {locator => 'irc://example.test/overnet'}), caller => $admin)
        ->{ok};
    ok $agent->dispatch(
        request(
            'policies.grant',
            {
                policy => {
                    identity_id => 'alice',
                    program_id  => 'app.alice',
                    scope       => 'irc://example.test/overnet',
                    action      => 'session.authenticate',
                    locators    => ['irc://example.test/overnet'],
                }
            }
        ),
        caller => $admin
    )->{ok};
    my $listed = $agent->dispatch(request('sessions.list'), caller => $alice)->{result}{sessions}[0];
    ok defined $listed->{expires_at}, 'every session has an expiry';
    $now = $listed->{expires_at} // $now + 86_400;
    is $agent->dispatch(
        request(
            'sessions.renew',
            {
                session_handle => $session,
                challenge      => {value => 'new'}
            }
        ),
        caller => $alice
        )->{error}{code},
        'auth.policy_denied', 'expiry is exclusive even with a matching policy';
};
subtest 'invalid saved trust data cannot be silently downgraded' => sub {
    like dies { Overnet::Auth::Agent->new(service_pins => {'irc://pinned' => 'broken'}) },
        qr/invalid stored service pin/, 'an unreadable pin prevents startup';
    my $policy = {
        identity_id      => 'alice',
        program_id       => 'app.alice',
        scope            => 'scope',
        action           => 'session.authenticate',
        locators         => ['irc://pinned'],
        service_identity => []
    };
    like dies { Overnet::Auth::Agent->new(policies => [$policy]) },
        qr/invalid stored auth policy/, 'a broken identity-bound policy cannot become locator-only';
    is $agent->dispatch(request('policies.grant', {policy => $policy}), caller => $admin)->{error}{code},
        'protocol.invalid_params', 'new malformed policies also fail closed';
};

subtest 'backend identity must match the approved public identity' => sub {
    my $mismatch = Overnet::Auth::Agent->new(
        identities => [
            {
                identity_id     => 'alice',
                backend_config  => {secret => '2' x 64},
                public_identity => {scheme => 'nostr.pubkey', value => $key->pubkey_hex}
            }
        ],
        allow_unattended_autoapprove => 1,
    );
    is $mismatch->dispatch(authorize(), caller => $alice)->{error}{code},
        'auth.backend_unavailable', 'a substituted backend key cannot sign as the selected identity';
};

subtest 'session requests preserve declared JSON parameter types' => sub {
    for my $override (
        {scope          => 42},
        {service        => {locators => [42]}},
        {service        => {locators => ['irc://test'], service_identity => {scheme => 4,        value => 'value'}}},
        {service        => {locators => ['irc://test'], service_identity => {scheme => 'scheme', value => 4}}},
        {interactive    => 0},
        {identity_id    => 42},
        {identity_id    => undef},
        {challenge      => []},
        {bridge_context => []},
    ) {
        is $agent->dispatch(authorize(%{$override}), caller => $alice)->{error}{code},
            'protocol.invalid_params', 'malformed typed fields cannot authorize a session';
    }
    for my $override ({interactive => 0}, {challenge => []}, {bridge_context => undef}) {
        is $agent->dispatch(request('sessions.renew', {session_handle => $session, %{$override}}), caller => $alice)
            ->{error}{code},
            'protocol.invalid_params', 'renewal applies the same optional field types';
    }
    ok $agent->dispatch(authorize(interactive => JSON::false, bridge_context => {}), caller => $alice)->{ok},
        'valid optional values continue to work with explicit operator approval';
};

subtest 'session listings encode expiry as a number and renewable as a boolean' => sub {
    my $grant = Overnet::Auth::Exchange->delegation_request(
        scope           => 'irc://example.test/overnet',
        relay_url       => 'ws://relay.test',
        delegate_pubkey => 'd' x 64,
        session_id      => 'remote',
        expires_at      => $now + 30
    );
    my $reply = $agent->dispatch(authorize(%{$grant}), caller => $alice);
    ok $reply->{ok}, 'short-lived delegation is approved';
    my $sessions = $agent->dispatch(request('sessions.list'), caller => $alice)->{result}{sessions};
    my ($listed) = grep { $_->{session_handle}{id} eq $reply->{result}{session_handle}{id} } @{$sessions};
    is JSON::encode_json($listed->{expires_at}), q{} . ($now + 30), 'a tag string becomes a numeric descriptor expiry';
    is JSON::encode_json($listed->{renewable}),  'true',            'renewable is a JSON boolean';
};

subtest 'saved decisions follow the original public key through restarts' => sub {
    my $saved   = {};
    my $restart = sub {
        my ($digit) = @_;
        my $secret  = $digit x 64;
        my $pubkey  = Overnet::Core::Nostr->load_key(privkey => $secret)->pubkey_hex;
        return Overnet::Auth::Agent->new(
            %{$saved},
            clock        => sub {$now},
            state_writer => sub { $saved = shift; return 1 },
            identities   => [
                {
                    identity_id     => 'alice',
                    backend_config  => {secret => $secret},
                    public_identity => {scheme => 'nostr.pubkey', value => $pubkey}
                }
            ],
        );
    };
    my $grant = request(
        'policies.grant',
        {
            policy => {
                identity_id     => 'alice',
                program_id      => 'app.alice',
                scope           => 'irc://example.test/overnet',
                action          => 'session.authenticate',
                locators        => ['irc://example.test/overnet'],
                identity_pubkey => 'a' x 64,
            }
        }
    );
    my $original = $restart->('1');
    ok $original->dispatch($grant, caller => $admin)->{ok}, 'administrator approves this identity';
    my $old = $original->dispatch(authorize(), caller => $alice)->{result}{session_handle};
    is $saved->{policies}[0]{identity_pubkey}, $key->pubkey_hex, 'the agent binds the key itself';
    is $saved->{sessions}[0]{identity_pubkey}, $key->pubkey_hex, 'session records the same key';
    my $renew   = request('sessions.renew', {session_handle => $old, challenge => {value => 'fresh-challenge'}});
    my $renewed = $restart->('1')->dispatch($renew, caller => $alice);
    ok $renewed->{ok}, 'same key and policy permit renewal with a fresh challenge';
    is $renewed->{result}{session_handle}, $old, 'renewal keeps the original handle';
    my %proof    = (event => $renewed->{result}{artifacts}[0]{value}, scope => 'irc://example.test/overnet');
    my $verified = Overnet::Authority::Delegation->verify_auth_event(%proof, challenge => 'fresh-challenge');
    is $verified->{pubkey}, $key->pubkey_hex, 'renewal signs the new challenge for the original scope and key';
    ok !Overnet::Authority::Delegation->verify_auth_event(%proof, challenge => 'challenge')->{valid},
        'the previous challenge is not reused';
    my $tags = $saved->{sessions}[0]{artifacts}[0]{params}{tags};
    is $tags->[1][1], 'challenge', 'renewal leaves the stored template intact';
    {
        local $tags->[0][1] = 'irc://other.test/overnet';
        is $restart->('1')->dispatch($renew, caller => $alice)->{error}{code}, 'protocol.invalid_params',
            'renewal still checks the saved relay scope';
    }
    {
        local $tags->[1] = ['challenge'];
        is $restart->('1')->dispatch($renew, caller => $alice)->{error}{code}, 'protocol.invalid_params',
            'a damaged template cannot be renewed';
    }
    for my $invalid (undef, q{}, 42, []) {
        local $renew->{params}{challenge}{value} = $invalid;
        is $restart->('1')->dispatch($renew, caller => $alice)->{error}{code}, 'protocol.invalid_params',
            'renewal requires a nonempty string challenge';
    }

    my $replacement = $restart->('2');
    my $fresh       = authorize(
        %{Overnet::Auth::Exchange->authentication_request(
                scope     => 'irc://example.test/overnet',
                challenge => 'new'
            )
        }
    );
    is $replacement->dispatch($fresh, caller => $alice)->{error}{code}, 'auth.headless_unavailable',
        'replacement key has no approval even under the same identity id';
    is $replacement->dispatch(request('sessions.list'), caller => $alice)->{result}{sessions}, [],
        'old sessions are unavailable to a replacement';
    ok $replacement->dispatch($grant, caller => $admin)->{ok}, 'new key can be approved separately';
    is $replacement->dispatch($renew, caller => $alice)->{error}{code}, 'auth.policy_denied',
        'fresh approval does not revive a former session';
    ok $replacement->dispatch($fresh, caller => $alice)->{ok}, 'fresh authorization works';
    delete $_->{identity_pubkey} for @{$saved->{policies}}, @{$saved->{sessions}};
    my $legacy = $restart->('2');
    is $legacy->dispatch($fresh, caller => $alice)->{error}{code}, 'auth.headless_unavailable',
        'an unbound stored approval cannot be adopted';
    ok $legacy->dispatch($grant, caller => $admin)->{ok}, 'an unbound record can be replaced';
    is $legacy->dispatch($renew, caller => $alice)->{error}{code}, 'auth.policy_denied',
        'legacy sessions without a trustworthy key binding cannot renew';
    my $config = Overnet::Auth::Config->new(
        config => {
            identities => [
                {
                    identity_id     => 'alice',
                    backend_config  => {secret => '1' x 64},
                    public_identity => {scheme => 'nostr.pubkey', value => $key->pubkey_hex},
                }
            ]
        }
    );
    my $state = {policies => [{%{$grant->{params}{policy}}}]};
    delete $state->{policies}[0]{identity_pubkey};
    my $restored = Overnet::Auth::Agent->new($config->agent_args(state => $state));
    is $restored->dispatch($fresh, caller => $alice)->{error}{code}, 'auth.headless_unavailable',
        'a legacy state file without policy IDs cannot be mistaken for initial configuration';
};

subtest 'revocation and restart cannot reassign a session handle' => sub {
    my $state   = {};
    my $restart = sub {
        return Overnet::Auth::Agent->new(
            identities => [
                {
                    identity_id     => 'alice',
                    backend_config  => {secret => '1' x 64},
                    public_identity => {scheme => 'nostr.pubkey', value => $key->pubkey_hex}
                }
            ],
            policies => [
                {
                    identity_id => 'alice',
                    program_id  => 'app.alice',
                    scope       => 'irc://example.test/overnet',
                    action      => 'session.authenticate',
                    locators    => ['irc://example.test/overnet']
                }
            ],
            %{$state},
            clock        => sub {$now},
            state_writer => sub { $state = shift; return 1 },
        );
    };
    my $host = $restart->();
    my $open = sub { $host->dispatch(authorize(), caller => $alice)->{result}{session_handle} };
    my ($revoked, $kept) = ($open->(), $open->());
    ok $host->dispatch(request('sessions.revoke', {session_handle => $revoked}), caller => $alice)->{ok},
        'the first session is revoked while the second stays active';
    $host = $restart->();
    my ($third, $fourth) = ($open->(), $open->());
    isnt $third->{id},               $revoked->{id}, 'a revoked handle is never issued to another session';
    isnt $fourth->{id},              $kept->{id},    'a later session cannot overwrite the retained session';
    is scalar @{$state->{sessions}}, 3,              'all remaining sessions are distinct';
    my $renew = sub {
        return $host->dispatch(
            request(
                'sessions.renew',
                {
                    session_handle => shift,
                    challenge      => {value => 'after-restart'}
                }
            ),
            caller => $alice
        );
    };
    is $renew->($revoked)->{error}{message}, 'unknown session_handle', 'a cached revoked handle cannot renew';
    ok $renew->($kept)->{ok}, 'the retained handle still renews';
    {
        my @draws = qw(x x y);
        my $random =
            mock 'Overnet::Auth::Agent' => (override => [random_bytes => sub : prototype($) { shift(@draws) x 16 }]);
        ok $open->(), 'a unique handle can be issued';
        my $collision = $host->dispatch(authorize(), caller => $alice);
        is $collision->{error}{code},    'auth.internal_failure', 'a repeated random handle fails closed';
        is scalar @{$state->{sessions}}, 4,                       'a collision leaves existing sessions intact';
    }
    push @{$state->{sessions}}, $state->{sessions}[0];
    like dies { $restart->() }, qr/duplicate session handle/, 'ambiguous restored handles prevent startup';
};

subtest 'a zero string remains a distinct program and policy ID' => sub {
    my $owner  = {program_id => '0'};
    my $scoped = Overnet::Auth::Agent->new(
        clock      => sub {$now},
        identities => [
            {
                identity_id     => 'alice',
                backend_config  => {secret => '1' x 64},
                public_identity => {scheme => 'nostr.pubkey', value => $key->pubkey_hex}
            }
        ],
        policies => [
            {
                identity_id     => 'alice',
                identity_pubkey => $key->pubkey_hex,
                program_id      => '0',
                policy_id       => '0',
                scope           => 'irc://example.test/overnet',
                locators        => ['irc://example.test/overnet'],
                action          => 'session.authenticate'
            }
        ],
    );
    my $call   = sub { $scoped->dispatch(authorize(program_id => '0'), caller => $owner) };
    my $handle = $call->()->{result}{session_handle};
    ok $handle, 'policy authorizes only its caller';
    is $scoped->dispatch(request('sessions.list'), caller => $owner)->{result}{sessions}[0]{session_handle},
        $handle, 'owner sees its session';
    ok $scoped->dispatch(request('sessions.revoke', {session_handle => $handle}), caller => $owner)->{ok},
        'owner can revoke its session';
    ok $scoped->dispatch(request('policies.revoke', {policy_id => '0'}), caller => $admin)->{ok}, 'policy revoked';
    is $call->()->{error}{code}, 'auth.headless_unavailable', 'revocation takes effect';
};

subtest 'JSON booleans and numbers cannot turn into program identifiers' => sub {
    my $identity = {identity_id => 'alice', public_identity => {scheme => 'nostr.pubkey', value => $key->pubkey_hex}};
    my $dir      = tempdir(CLEANUP => 1);
    my $store    = Overnet::Auth::StateStore->new(path => "$dir/state.json");
    my $config   = Overnet::Auth::Config->new(config => {identities => [$identity]});
    for my $bad (JSON::false, JSON::true, 0, 1) {
        my $invalid =
            Overnet::Auth::Config->new(config => {identities => [{%{$identity}, allowed_program_ids => [$bad]}]},);
        like dies { Overnet::Auth::Agent->new($invalid->agent_args) }, qr/allowed_program_ids/,
            'a malformed allowlist cannot select a caller';

        my $handle = {id => 'bad-owner'};
        $store->save_state(
            state => {
                sessions => [
                    {
                        session_handle  => $handle,
                        program_id      => $bad,
                        identity_id     => 'alice',
                        identity_pubkey => $key->pubkey_hex
                    }
                ],
            }
        );
        my $restored = Overnet::Auth::Agent->new($config->agent_args(state => $store->load_state));
        my $caller   = {program_id => $bad ? '1' : '0'};
        is $restored->dispatch(request('sessions.list'), caller => $caller)->{result}{sessions}, [],
            'a malformed saved owner cannot disclose a session';
        is $restored->dispatch(request('sessions.revoke', {session_handle => $handle}), caller => $caller)
            ->{error}{code},
            'auth.policy_denied', 'a malformed saved owner cannot confer control';
    }
};

subtest 'identity visibility follows trusted program context' => sub {
    my $identity = {
        identity_id         => 'alice',
        backend_config      => {secret => '1' x 64},
        public_identity     => {scheme => 'nostr.pubkey', value => $key->pubkey_hex},
        allowed_program_ids => ['app.alice']
    };
    my $scoped = Overnet::Auth::Agent->new(
        allow_unattended_autoapprove => 1,
        identities                   => [$identity, {identity_id => 'work', allowed_program_ids => []}]
    );
    my $list = request('identities.list', {program_id => 'app.alice', admin => JSON::true});
    is $scoped->dispatch($list)->{result}{identities},                 [], 'unverified callers cannot enumerate keys';
    is $scoped->dispatch($list, caller => $bob)->{result}{identities}, [], 'another program sees no identifiers';
    is [map { $_->{identity_id} } @{$scoped->dispatch($list, caller => $alice)->{result}{identities}}],
        ['alice'], 'the allowed caller sees only its configured identity';
    is scalar @{$scoped->dispatch($list, caller => $admin)->{result}{identities}}, 2, 'trusted controls see both';
    is $scoped->dispatch(authorize(program_id => 'app.bob'), caller => $bob)->{error}{code},
        'auth.unknown_identity', 'guessing a hidden identity does not authorize signing';
    ok $scoped->dispatch(authorize(), caller => $alice)->{ok}, 'the allowed program can still sign';
    like dies { Overnet::Auth::Agent->new(identities => [{%{$identity}, allowed_program_ids => [undef]}]) },
        qr/allowed_program_ids/, 'malformed visibility policy fails closed';
    like dies { Overnet::Auth::Agent->new(identities => [$identity, {%{$identity}, allowed_program_ids => []}]) },
        qr/duplicate identity_id/, 'a duplicate name cannot overwrite the configured visibility policy';
    my $handle     = {id => 'incomplete'};
    my $incomplete = Overnet::Auth::Agent->new(
        identities => [$identity],
        clock      => sub {$now},
        sessions   => [
            {
                session_handle  => $handle,
                program_id      => 'app.alice',
                identity_pubkey => $key->pubkey_hex,
                renewable       => 1,
                expires_at      => $now + 60
            }
        ]
    );
    is $incomplete->dispatch(request('sessions.list'), caller => $alice)->{result}{sessions}, [],
        'an incomplete saved session stays hidden';
    is $incomplete->dispatch(request('sessions.renew', {session_handle => $handle}), caller => $alice)->{error}{code},
        'auth.policy_denied', 'a saved session cannot choose a missing identity by default';

    for my $public ({scheme => 'other', value => $key->pubkey_hex}, {scheme => 'nostr.pubkey', value => 'bad'}) {
        my $invalid = Overnet::Auth::Agent->new(
            identities => [{%{$identity}, public_identity => $public}],
            sessions   => [
                {
                    session_handle  => $handle,
                    program_id      => 'app.alice',
                    identity_id     => 'alice',
                    identity_pubkey => $public->{value},
                    expires_at      => $now + 60
                }
            ]
        );
        is $invalid->dispatch(request('sessions.list'), caller => $alice)->{result}{sessions}, [],
            'a matching string under a different scheme or malformed key cannot identify a session';
    }
};

done_testing;
