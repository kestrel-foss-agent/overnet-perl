package Overnet::Auth::Agent;

use strictures 2;
use Moo;
use English qw(-no_match_vars);

use B            ();
use Crypt::PRNG  qw(random_bytes);
use JSON         ();
use List::Util   qw(any);
use Time::HiRes  qw(time);
use Scalar::Util qw(blessed weaken);
use Overnet::Authority::Delegation;
use Overnet::Core::Nostr::Event;
use Overnet::CommandBus;

our $VERSION = '0.001';

has identities                   => (is => 'rw',   accessor => '_identities');
has identity_order               => (is => 'rw',   accessor => '_identity_order');
has policies                     => (is => 'rw',   accessor => '_policies');
has service_pins                 => (is => 'rw',   accessor => '_service_pins');
has sessions                     => (is => 'rw',   accessor => '_sessions');
has state_writer                 => (is => 'ro',   reader   => '_state_writer');
has next_policy_id               => (is => 'rw',   accessor => '_next_policy_id_value');
has allow_unattended_autoapprove => (is => 'ro',   reader   => '_allow_unattended_autoapprove');
has clock                        => (is => 'ro',   reader   => '_clock');
has bus                          => (is => 'lazy', init_arg => undef);

no Moo;

sub BUILDARGS {
    my ($class, @args) = @_;
    my %args = _constructor_args_hash(@args);

    my $state = {
        identities                   => {},
        identity_order               => [],
        policies                     => [],
        service_pins                 => {},
        sessions                     => {},
        state_writer                 => $args{state_writer},
        clock                        => $args{clock} || sub { int(time()) },
        next_policy_id               => 1,
        allow_unattended_autoapprove => $args{allow_unattended_autoapprove} ? 1 : 0,
    };

    for my $identity (@{$args{identities} || []}) {
        if (!(ref($identity) eq 'HASH')) {
            next;
        }
        my $identity_id = $identity->{identity_id};
        if (!_non_empty_string($identity_id)) {
            next;
        }

        die "duplicate identity_id\n" if exists $state->{identities}{$identity_id};
        my %stored = %{$identity};
        if (exists $identity->{allowed_program_ids}) {
            my $programs = $identity->{allowed_program_ids};
            die "invalid allowed_program_ids\n"
                if ref($programs) ne 'ARRAY' || any { !_non_empty_string($_) } @{$programs};
            $stored{allowed_program_ids} = [@{$programs}];
        }
        if (ref($identity->{public_identity}) eq 'HASH') {
            $stored{public_identity} = {%{$identity->{public_identity}}};
        }
        $state->{identities}{$identity_id} = \%stored;
        push @{$state->{identity_order}}, $identity_id;
    }

    _load_trust_state($state, \%args);

    for my $session (@{$args{sessions} || []}) {
        if (!(ref($session) eq 'HASH')) {
            next;
        }
        my $handle = _session_handle_id($session->{session_handle});
        if (!(defined $handle)) {
            next;
        }
        die "duplicate session handle\n" if exists $state->{sessions}{$handle};
        $state->{sessions}{$handle} = _clone_hash($session);
    }

    return $state;
}

sub _load_trust_state {
    my ($state, $args) = @_;
    for my $policy (@{$args->{policies} || []}) {
        die "invalid stored auth policy\n" if ref($policy) ne 'HASH';
        my $stored = _normalize_policy_input($policy);
        die "invalid stored auth policy\n" if !$stored;

        my $policy_id = _policy_id_value($policy->{policy_id});

        # Only a new, explicitly configured policy can take its initial binding
        # from configuration. Never guess the key behind a remembered approval.
        $stored->{identity_pubkey} = $policy->{identity_pubkey};
        if (!$args->{restoring_state} && !exists $policy->{policy_id} && !exists $policy->{identity_pubkey}) {
            $stored->{identity_pubkey} = _identity_pubkey($state->{identities}{$stored->{identity_id}});
        }
        if (!(defined $policy_id)) {
            $policy_id = _next_policy_id($state);
        }
        $stored->{policy_id} = $policy_id;
        push @{$state->{policies}}, $stored;
        _note_policy_id($state, $policy_id);
    }

    for my $locator (keys %{$args->{service_pins} || {}}) {
        my $pin = _normalize_service_identity($args->{service_pins}{$locator});
        die "invalid stored service pin\n" if !length($locator) || !$pin;
        $state->{service_pins}{$locator} = $pin;
    }

    return;
}

sub _caller_rejection {
    my ($method, $params, $caller) = @_;
    if ($method =~ /\A(?:policies|service_pins)\./mxs && !$caller->{admin}) {
        return 'trusted administration is required';
    }
    if ($method =~ /\Asessions\./mxs && !$caller->{admin} && !_non_empty_string($caller->{program_id})) {
        return 'caller program identity is unverified';
    }
    if (
        $method eq 'sessions.authorize'
        && (!_non_empty_string($caller->{program_id})
            || (_non_empty_string($params->{program_id}) && $params->{program_id} ne $caller->{program_id}))
    ) {
        return 'program_id does not match the bound caller';
    }
    return;
}

sub _constructor_args_hash {
    my (@args) = @_;
    return %{$args[0]} if @args == 1 && ref($args[0]) eq 'HASH';
    return @args       if @args % 2 == 0;
    die "constructor arguments must be a hash or hash reference\n";
}

sub dispatch {
    my ($self, $request, %options) = @_;
    my $id =
        (ref($request) eq 'HASH' && defined($request->{id}) && !ref($request->{id}))
        ? $request->{id}
        : undef;

    if (!(ref($request) eq 'HASH')) {
        return $self->_error_response($id, 'protocol.invalid_message', 'request must be an object');
    }
    if (!((($request->{type} || q{}) eq 'request'))) {
        return $self->_error_response($id, 'protocol.invalid_message', 'request type must be request');
    }

    my $method = $request->{method};
    if (!(defined $method && !ref($method) && length($method))) {
        return $self->_error_response($id, 'protocol.invalid_message', 'method is required');
    }

    if (!($self->bus->has_handler($method))) {
        return $self->_error_response($id, 'protocol.unknown_method', "unsupported method: $method");
    }

    if (exists($request->{params}) && ref($request->{params}) ne 'HASH') {
        return $self->_error_response($id, 'protocol.invalid_params', 'params must be an object');
    }
    my $params = $request->{params} || {};
    if ($method =~ /\Asessions[.](?:authorize|renew)\z/mxs) {
        my $type_error = _optional_session_parameter_error($params);
        if ($type_error) {
            return $self->_error_response($id, 'protocol.invalid_params', $type_error);
        }
    }

    # Only the embedding host / transport resolver supplies this context. Never
    # copy caller identity or administration claims from the request envelope.
    my $caller       = ref($options{caller}) eq 'HASH' ? $options{caller} : {};
    my $caller_error = _caller_rejection($method, $params, $caller);
    if ($caller_error) {
        return $self->_error_response($id, 'auth.policy_denied', $caller_error);
    }
    $request = {%{$request}, params => $params};

    my $result;
    my $error;
    eval {
        $result = $self->bus->dispatch($method, $params, {request => $request, caller => $caller});
        1;
    } or $error = $EVAL_ERROR;

    if ($error) {
        my $normalized = Overnet::CommandBus->normalize_error($error, code => 'auth.internal_failure');
        return $self->_error_response($id, $normalized->{code}, $normalized->{message});
    }

    return {
        type   => 'response',
        id     => $id,
        ok     => JSON::true,
        result => $result,
    };
}

sub _build_bus {
    my ($self) = @_;
    weaken(my $agent = $self);

    my %method_impls = (
        'agent.info'          => '_dispatch_agent_info',
        'identities.list'     => '_dispatch_identities_list',
        'policies.list'       => '_dispatch_policies_list',
        'policies.grant'      => '_dispatch_policies_grant',
        'policies.revoke'     => '_dispatch_policies_revoke',
        'service_pins.list'   => '_dispatch_service_pins_list',
        'service_pins.set'    => '_dispatch_service_pins_set',
        'service_pins.forget' => '_dispatch_service_pins_forget',
        'sessions.list'       => '_dispatch_sessions_list',
        'sessions.authorize'  => '_dispatch_authorize',
        'sessions.renew'      => '_dispatch_renew',
        'sessions.revoke'     => '_dispatch_revoke',
    );

    my $bus =
        Overnet::CommandBus->new(middleware => [Overnet::CommandBus->error_normalizer(code => 'auth.internal_failure')],
        );
    for my $method (sort keys %method_impls) {
        my $impl = $method_impls{$method};
        $bus->register(
            $method,
            sub {
                my (undef, undef, $context) = @_;
                return $agent->$impl($context->{request}, $context->{caller});
            }
        );
    }

    return $bus;
}

sub _dispatch_agent_info {
    my ($self, $request) = @_;

    return {
        protocol_version => '0.2.0',
        capabilities     => [
            'agent.info',      'identities.list',    'policies.list',    'policies.grant',
            'policies.revoke', 'service_pins.list',  'service_pins.set', 'service_pins.forget',
            'sessions.list',   'sessions.authorize', 'sessions.renew',   'sessions.revoke',
        ],
    };
}

sub _identity_available {
    my ($identity, $caller) = @_;
    return 0 if !$identity;
    return 1 if $caller->{admin};
    return 0 if !_non_empty_string($caller->{program_id});
    return 1 if !exists $identity->{allowed_program_ids};
    return any { $_ eq $caller->{program_id} } @{$identity->{allowed_program_ids}};
}

sub _identity_pubkey {
    my ($identity) = @_;
    my $public = $identity && $identity->{public_identity};
    return if ref($public) ne 'HASH' || ($public->{scheme} // q{}) ne 'nostr.pubkey';
    my $key = $public->{value};
    return _non_empty_string($key) && $key =~ /\A[0-9a-f]{64}\z/mxs ? $key : undef;
}

sub _bound_to_identity {
    my ($decision, $identity) = @_;
    my $key = _identity_pubkey($identity);
    return defined($key) && _non_empty_string($decision->{identity_pubkey}) && $key eq $decision->{identity_pubkey};
}

sub _dispatch_identities_list {
    my ($self, $request, $caller) = @_;

    my @identities;
    for my $identity_id (@{$self->{identity_order}}) {
        my $identity = $self->{identities}{$identity_id} || {};
        next if !_identity_available($identity, $caller);
        my %descriptor = (
            identity_id     => $identity_id,
            public_identity => _clone_hash($identity->{public_identity}),
        );
        if (   defined $identity->{backend_type}
            && !ref($identity->{backend_type})
            && length($identity->{backend_type})) {
            $descriptor{backend_type} = $identity->{backend_type};
        }
        push @identities, \%descriptor;
    }

    return {identities => \@identities,};
}

sub _dispatch_policies_list {
    my ($self, $request) = @_;

    return {policies => [map { _policy_descriptor($_) } @{$self->{policies}}],};
}

sub _dispatch_policies_grant {
    my ($self, $request) = @_;
    my $params = $request->{params};

    if (!(ref($params) eq 'HASH')) {
        CORE::die {code => 'protocol.invalid_params', message => 'params must be an object'};
    }

    my $stored = _normalize_policy_input($params->{policy})
        or CORE::die {code => 'protocol.invalid_params', message => 'policy must be a valid policy object'};
    $stored->{identity_pubkey} = _identity_pubkey($self->{identities}{$stored->{identity_id}});

    my ($policy, $persist_error) = $self->_persist_mutation(
        sub {
            my $policy_id = $self->_next_policy_id;
            $stored->{policy_id} = $policy_id;
            push @{$self->{policies}}, $stored;
            return _policy_descriptor($stored);
        }
    );
    if (!($policy)) {
        CORE::die {code => $persist_error->[0], message => $persist_error->[1]};
    }

    return {policy => $policy,};
}

sub _dispatch_policies_revoke {
    my ($self, $request) = @_;
    my $params = $request->{params};

    if (!(ref($params) eq 'HASH')) {
        CORE::die {code => 'protocol.invalid_params', message => 'params must be an object'};
    }

    my $policy_id = _policy_id_value($params->{policy_id});
    if (!(defined $policy_id)) {
        CORE::die {code => 'protocol.invalid_params', message => 'policy_id is required'};
    }

    my ($revoked, $persist_error) = $self->_persist_mutation(
        sub {
            $self->{policies} = [grep { (($_->{policy_id} // q{}) ne $policy_id) } @{$self->{policies}}];
            return 1;
        }
    );
    if (!($revoked)) {
        CORE::die {code => $persist_error->[0], message => $persist_error->[1]};
    }

    return {policy_id => $policy_id,};
}

sub _dispatch_service_pins_list {
    my ($self, $request) = @_;

    return {
        service_pins => [
            map { {locator => $_, service_identity => _clone_hash($self->{service_pins}{$_}),} }
            sort keys %{$self->{service_pins}}
        ],
    };
}

sub _dispatch_service_pins_set {
    my ($self, $request) = @_;
    my $params = $request->{params};

    if (!(ref($params) eq 'HASH')) {
        CORE::die {code => 'protocol.invalid_params', message => 'params must be an object'};
    }

    my $locator = $params->{locator};
    if (!(defined $locator && !ref($locator) && length($locator))) {
        CORE::die {code => 'protocol.invalid_params', message => 'locator is required'};
    }

    my $service_identity = _normalize_service_identity($params->{service_identity});
    if (!($service_identity)) {
        CORE::die {code => 'protocol.invalid_params', message => 'service_identity must be a valid descriptor'};
    }

    my ($stored, $persist_error) = $self->_persist_mutation(
        sub {
            $self->{service_pins}{$locator} = $service_identity;
            return _clone_hash($service_identity);
        }
    );
    if (!($stored)) {
        CORE::die {code => $persist_error->[0], message => $persist_error->[1]};
    }

    return {
        locator          => $locator,
        service_identity => $stored,
    };
}

sub _dispatch_service_pins_forget {
    my ($self, $request) = @_;
    my $params = $request->{params};

    if (!(ref($params) eq 'HASH')) {
        CORE::die {code => 'protocol.invalid_params', message => 'params must be an object'};
    }

    my $locator = $params->{locator};
    if (!(defined $locator && !ref($locator) && length($locator))) {
        CORE::die {code => 'protocol.invalid_params', message => 'locator is required'};
    }

    my ($forgotten, $persist_error) = $self->_persist_mutation(
        sub {
            delete $self->{service_pins}{$locator};
            return 1;
        }
    );
    if (!($forgotten)) {
        CORE::die {code => $persist_error->[0], message => $persist_error->[1]};
    }

    return {locator => $locator,};
}

sub _program_owns_session {
    my ($session, $caller) = @_;
    return _non_empty_string($session->{program_id}) && $session->{program_id} eq $caller->{program_id};
}

sub _session_visible {
    my ($self, $session, $caller) = @_;
    return 1 if $caller->{admin};
    return 0 if !_program_owns_session($session, $caller);
    return 0 if !_non_empty_string($session->{identity_id});
    my $identity = $self->{identities}{$session->{identity_id}};
    return _identity_available($identity, $caller) && _bound_to_identity($session, $identity);
}

sub _dispatch_sessions_list {
    my ($self, $request, $caller) = @_;

    return {
        sessions => [
            map  { _session_descriptor($self->{sessions}{$_}) }
            grep { $self->_session_visible($self->{sessions}{$_}, $caller) }
            sort keys %{$self->{sessions}}
        ],
    };
}

sub _dispatch_authorize {
    my ($self, $request, $caller) = @_;
    my ($context, $context_error) = $self->_authorize_context($request->{params}, $caller);
    if (!($context)) {
        CORE::die {code => $context_error->[0], message => $context_error->[1]};
    }

    my ($service_pin_state, $service_error) = $self->_service_pin_state($context->{service});
    if (!(defined $service_pin_state)) {
        CORE::die {code => $service_error->[0], message => $service_error->[1]};
    }

    if (!($self->_authorize_allowed($context))) {
        CORE::die {
            code    => 'auth.headless_unavailable',
            message => 'approval is required but interactive approval is unavailable'
        };
    }

    my ($returned, $artifact_error) = $self->_authorize_artifacts($context);
    if (!($returned)) {
        CORE::die {code => $artifact_error->[0], message => $artifact_error->[1]};
    }

    my ($session_handle, $persist_error) = $self->_persist_authorized_session($context, $service_pin_state);
    if (!($session_handle)) {
        CORE::die {code => $persist_error->[0], message => $persist_error->[1]};
    }

    return _authorize_response(
        identity_id       => $context->{identity}{identity_id},
        service_pin_state => $service_pin_state,
        artifacts         => $returned,
        session_handle    => $session_handle,
    );
}

sub _authorize_context {
    my ($self, $params, $caller) = @_;
    if (!(ref($params) eq 'HASH')) {
        return (undef, ['protocol.invalid_params', 'params must be an object']);
    }
    my $error = _validate_authorize_params($params);
    if ($error) {
        return (undef, $error);
    }
    my ($identity, $identity_error) = $self->_resolve_identity($params->{identity_id}, $caller);
    if (!($identity)) {
        return (undef, $identity_error);
    }

    # Local renewal authority is short-lived, even for challenge-only sessions.
    my $now        = $self->_now;
    my $expires_at = $now + 300;
    if ($params->{action} eq 'session.delegate') {
        for my $artifact (@{$params->{artifacts}}) {
            next if ref($artifact) ne 'HASH' || ref($artifact->{params}) ne 'HASH';
            my %tags = _first_tag_values($artifact->{params}{tags});
            next if !defined($tags{expires_at}) || ref($tags{expires_at}) || $tags{expires_at} !~ /\A[0-9]+\z/mxs;
            if ($tags{expires_at} <= $now) {
                return (undef, ['protocol.invalid_params', 'delegation expiry must be in the future']);
            }
            if ($tags{expires_at} < $expires_at) {
                $expires_at = 0 + $tags{expires_at};
            }
        }
    }
    return (
        {
            expires_at => $expires_at,
            identity   => $identity,
            program_id => $params->{program_id},
            service    => $params->{service},
            scope      => $params->{scope},
            action     => $params->{action},
            artifacts  => $params->{artifacts},
            challenge  => $params->{challenge},
        },
        undef
    );
}

sub _validate_authorize_params {
    my ($params) = @_;
    for my $check ([program_id => 'program_id is required'], [scope => 'scope is required'],) {
        if (!(_non_empty_string($params->{$check->[0]}))) {
            return ['protocol.invalid_params', $check->[1]];
        }
    }
    if (!(ref($params->{service}) eq 'HASH')) {
        return ['protocol.invalid_params', 'service must be an object'];
    }
    if (!(ref($params->{service}{locators}) eq 'ARRAY' && @{$params->{service}{locators}})) {
        return ['protocol.invalid_params', 'service.locators must be a non-empty array'];
    }
    if (any { !_non_empty_string($_) || /[\x00-\x20\x7f]/mxs } @{$params->{service}{locators}}) {
        return ['protocol.invalid_params', 'service.locators must contain valid non-empty locators'];
    }
    if (exists($params->{service}{service_identity})
        && !_normalize_service_identity($params->{service}{service_identity})) {
        return ['protocol.invalid_params', 'service.service_identity must be a valid descriptor'];
    }
    if (!(_supported_authorize_action($params->{action}))) {
        return ['auth.unsupported_action', "unsupported action: $params->{action}"];
    }
    if (!(ref($params->{artifacts}) eq 'ARRAY' && @{$params->{artifacts}})) {
        return ['protocol.invalid_params', 'artifacts must be a non-empty array'];
    }
    return;
}

sub _optional_session_parameter_error {
    my ($params) = @_;
    for my $field (qw(challenge bridge_context)) {
        return "$field must be an object" if exists($params->{$field}) && ref($params->{$field}) ne 'HASH';
    }
    return 'interactive must be a boolean' if exists($params->{interactive}) && !JSON::is_bool($params->{interactive});
    return 'identity_id must be a non-empty string'
        if exists($params->{identity_id}) && !_non_empty_string($params->{identity_id});
    return;
}

sub _non_empty_string {
    my ($value) = @_;
    return
           defined($value)
        && !ref($value)
        && (B::svref_2object(\$value)->FLAGS & B::SVp_POK())
        && length($value) ? 1 : 0;
}

sub _non_empty_scalar {
    my ($value) = @_;
    return defined $value && !ref($value) && length($value) ? 1 : 0;
}

sub _supported_authorize_action {
    my ($action) = @_;
    return
           defined $action
        && !ref($action)
        && ($action eq 'session.authenticate' || $action eq 'session.delegate') ? 1 : 0;
}

sub _authorize_allowed {
    my ($self, $context) = @_;
    if (
        $self->_policy_matches(
            identity_id => $context->{identity}{identity_id},
            program_id  => $context->{program_id},
            service     => $context->{service},
            scope       => $context->{scope},
            action      => $context->{action},
        )
    ) {
        return 1;
    }

    # The agent exposes no approval UI, and a request cannot vouch for its own
    # approval: a client-supplied "interactive" flag is not evidence that a user
    # consented. Absent a matching policy, fail closed unless the operator has
    # explicitly opted this agent into unattended auto-approval.
    return $self->{allow_unattended_autoapprove} ? 1 : 0;
}

sub _authorize_artifacts {
    my ($self, $context) = @_;
    my @returned;
    for my $artifact (@{$context->{artifacts}}) {
        my ($built, $artifact_error) = $self->_build_artifact(
            identity  => $context->{identity},
            action    => $context->{action},
            scope     => $context->{scope},
            challenge => $context->{challenge},
            artifact  => $artifact,
        );
        if (!($built)) {
            return (undef, $artifact_error);
        }
        push @returned, $built;
    }
    return (\@returned, undef);
}

sub _persist_authorized_session {
    my ($self, $context, $service_pin_state) = @_;

    # A restart with gaps in saved sessions must not reassign a revoked handle.
    my $id = 'sess-' . unpack('H*', random_bytes(16));
    return (undef, ['auth.internal_failure', 'Unable to allocate a unique session handle'])
        if exists $self->{sessions}{$id};

    return $self->_persist_mutation(
        sub {
            if ($service_pin_state eq 'first_contact') {
                $self->_pin_service_identity($context->{service});
            }
            $self->{sessions}{$id} = {
                session_handle  => {id => $id},
                identity_id     => $context->{identity}{identity_id},
                identity_pubkey => _identity_pubkey($context->{identity}),
                program_id      => $context->{program_id},
                service         => _clone_hash($context->{service}),
                scope           => $context->{scope},
                action          => $context->{action},
                renewable       => 1,
                expires_at      => $context->{expires_at},
                artifacts       => [map { _clone_hash($_) } @{$context->{artifacts}}],
            };
            return {id => $id};
        }
    );
}

sub _authorize_response {
    my (%args) = @_;
    return {
        identity_id       => $args{identity_id},
        service_pin_state => $args{service_pin_state},
        artifacts         => $args{artifacts},
        session_handle    => $args{session_handle},
    };
}

sub _dispatch_renew {
    my ($self, $request, $caller) = @_;
    my $params = $request->{params};

    if (!(ref($params) eq 'HASH')) {
        CORE::die {code => 'protocol.invalid_params', message => 'params must be an object'};
    }

    my $session_handle = _session_handle_id($params->{session_handle});
    if (!(defined $session_handle)) {
        CORE::die {code => 'protocol.invalid_params', message => 'session_handle.id is required'};
    }

    my $session = $self->{sessions}{$session_handle}
        or CORE::die {code => 'protocol.invalid_params', message => 'unknown session_handle'};

    _require_session_owner($session, $caller);
    my $now = $self->_now;
    if (   !_non_empty_scalar($session->{expires_at})
        || $session->{expires_at} !~ /\A[0-9]+\z/mxs
        || $now >= $session->{expires_at}) {
        CORE::die {code => 'auth.policy_denied', message => 'session has expired'};
    }
    if (!($session->{renewable})) {
        CORE::die {code => 'auth.policy_denied', message => 'session is not renewable'};
    }
    if (!_non_empty_string($session->{identity_id})) {
        CORE::die {code => 'auth.policy_denied', message => 'session has no bound identity'};
    }

    my ($identity, $identity_error) =
        $self->_resolve_identity($session->{identity_id}, $caller);
    if (!($identity)) {
        CORE::die {code => $identity_error->[0], message => $identity_error->[1]};
    }
    if (!_bound_to_identity($session, $identity)) {
        CORE::die {code => 'auth.policy_denied', message => 'session is not bound to the current identity key'};
    }

    my ($service_pin_state, $service_error) =
        $self->_service_pin_state($session->{service});
    if (!(defined $service_pin_state)) {
        CORE::die {code => $service_error->[0], message => $service_error->[1]};
    }

    my $approved = $self->_policy_matches(
        identity_id => $session->{identity_id},
        program_id  => $session->{program_id},
        service     => $session->{service},
        scope       => $session->{scope},
        action      => $session->{action},
    );

    if (!$approved) {
        CORE::die {code => 'auth.policy_denied', message => 'session no longer matches current policy'};
    }

    my @returned;
    for my $artifact (@{$session->{artifacts} || []}) {
        my ($built, $artifact_error) = $self->_build_artifact(
            identity  => $identity,
            action    => $session->{action},
            scope     => $session->{scope},
            challenge => $params->{challenge},
            artifact  => $artifact,
            renewal   => 1,
        );
        if (!($built)) {
            CORE::die {code => $artifact_error->[0], message => $artifact_error->[1]};
        }
        push @returned, $built;
    }

    return {
        identity_id       => $session->{identity_id},
        service_pin_state => $service_pin_state,
        artifacts         => \@returned,
        session_handle    => _clone_hash($session->{session_handle}),
    };
}

sub _dispatch_revoke {
    my ($self, $request, $caller) = @_;
    my $params = $request->{params};

    if (!(ref($params) eq 'HASH')) {
        CORE::die {code => 'protocol.invalid_params', message => 'params must be an object'};
    }

    my $session_handle = _session_handle_id($params->{session_handle});
    if (!(defined $session_handle)) {
        CORE::die {code => 'protocol.invalid_params', message => 'session_handle.id is required'};
    }

    if (my $session = $self->{sessions}{$session_handle}) {
        _require_session_owner($session, $caller);
    }

    my ($revoked, $persist_error) = $self->_persist_mutation(
        sub {
            delete $self->{sessions}{$session_handle};
            return 1;
        }
    );
    if (!($revoked)) {
        CORE::die {code => $persist_error->[0], message => $persist_error->[1]};
    }

    return {};
}

sub _require_session_owner {
    my ($session, $caller) = @_;
    if (!$caller->{admin} && !_program_owns_session($session, $caller)) {
        CORE::die {code => 'auth.policy_denied', message => 'session belongs to another program'};
    }
    return;
}

sub _now {
    my ($self) = @_;
    my $now = $self->{clock}->();
    if (!defined($now) || ref($now) || $now !~ /\A[0-9]+\z/mxs) {
        CORE::die {code => 'auth.internal_failure', message => 'current time is unavailable'};
    }
    return 0 + $now;
}

sub _resolve_identity {
    my ($self, $identity_id, $caller) = @_;

    if (defined $identity_id && !ref($identity_id) && length($identity_id)) {
        my $identity = $self->{identities}{$identity_id};
        _identity_available($identity, $caller)
            or return (undef, ['auth.unknown_identity', "unknown identity_id: $identity_id"]);
        return ($identity, undef);
    }

    my @available = grep { _identity_available($self->{identities}{$_}, $caller) } @{$self->{identity_order}};
    if (@available != 1) {
        return (undef, ['auth.identity_required', 'identity_id is required']);
    }

    my $default_id = $available[0];
    return ($self->{identities}{$default_id}, undef);
}

sub _policy_matches {
    my ($self, %args) = @_;

    for my $policy (@{$self->{policies}}) {
        if (!(_policy_base_matches($policy, \%args))) {
            next;
        }
        next if !_bound_to_identity($policy, $self->{identities}{$args{identity_id}});
        if (_policy_service_matches($policy, $args{service})) {
            return 1;
        }
    }

    return 0;
}

sub _policy_base_matches {
    my ($policy, $args) = @_;
    for my $field (qw(identity_id program_id scope action)) {
        if (!(($policy->{$field} // q{}) eq ($args->{$field} // q{}))) {
            return 0;
        }
    }
    return 1;
}

sub _policy_service_matches {
    my ($policy, $service) = @_;
    my $policy_identity  = $policy->{service_identity};
    my $request_identity = $service->{service_identity};

    if (ref($request_identity) eq 'HASH') {
        return _service_identity_matches($policy_identity, $request_identity);
    }
    if (ref($policy_identity) eq 'HASH') {
        return 0;
    }
    return _sorted_list($policy->{locators}) eq _sorted_list($service->{locators}) ? 1 : 0;
}

sub _service_identity_matches {
    my ($policy_identity, $request_identity) = @_;
    if (!(ref($policy_identity) eq 'HASH')) {
        return 0;
    }
    for my $field (qw(scheme value)) {
        if (!(($policy_identity->{$field} || q{}) eq ($request_identity->{$field} || q{}))) {
            return 0;
        }
    }
    return 1;
}

sub _next_policy_id {
    my ($self) = @_;
    my $policy_id = 'policy-' . $self->{next_policy_id}++;
    return $policy_id;
}

sub _note_policy_id {
    my ($self, $policy_id) = @_;
    if (!(defined $policy_id)) {
        return;
    }
    my ($policy_number) = $policy_id =~ /\Apolicy-(\d+)\z/mxs;
    if (!(defined $policy_number)) {
        return;
    }

    my $next = $policy_number + 1;
    if ($next > $self->{next_policy_id}) {
        $self->{next_policy_id} = $next;
    }
    return;
}

sub _policy_descriptor {
    my ($policy) = @_;
    my %descriptor = (
        policy_id   => $policy->{policy_id},
        identity_id => $policy->{identity_id},
        program_id  => $policy->{program_id},
        scope       => $policy->{scope},
        action      => $policy->{action},
    );
    if (ref($policy->{locators}) eq 'ARRAY') {
        $descriptor{locators} = _clone_hash($policy->{locators});
    }
    if (ref($policy->{service_identity}) eq 'HASH') {
        $descriptor{service_identity} =
            _clone_hash($policy->{service_identity});
    }
    return \%descriptor;
}

sub _session_descriptor {
    my ($session) = @_;
    my %descriptor = (
        session_handle => _clone_hash($session->{session_handle}),
        identity_id    => $session->{identity_id},
        program_id     => $session->{program_id},
        service        => _clone_hash($session->{service}),
        scope          => $session->{scope},
        action         => $session->{action},
        renewable      => $session->{renewable} ? JSON::true : JSON::false,
    );
    if (defined $session->{expires_at} && !ref($session->{expires_at})) {
        $descriptor{expires_at} = 0 + $session->{expires_at};
    }
    return \%descriptor;
}

sub _normalize_policy_input {
    my ($policy) = @_;
    if (!(ref($policy) eq 'HASH')) {
        return;
    }

    my $fields = _required_policy_fields($policy);
    if (!($fields)) {
        return;
    }

    return if exists($policy->{service}) && ref($policy->{service}) ne 'HASH';
    my $service = _policy_service_input($policy);
    return if exists($service->{service_identity}) && !_normalize_service_identity($service->{service_identity});
    return
        if exists($service->{locators})
        && (ref($service->{locators}) ne 'ARRAY'
        || any { !_non_empty_string($_) || /[\x00-\x20\x7f]/mxs } @{$service->{locators}});
    my ($locators, $service_identity) = _normalized_policy_service($service);

    if (!(@{$locators} || $service_identity)) {
        return;
    }

    my %stored = (%{$fields},);
    if (@{$locators}) {
        $stored{locators} = $locators;
    }
    if ($service_identity) {
        $stored{service_identity} = $service_identity;
    }

    return \%stored;
}

sub _required_policy_fields {
    my ($policy) = @_;
    my %fields;
    for my $field (qw(identity_id program_id scope action)) {
        my $value = $policy->{$field};
        if (!_non_empty_string($value)) {
            return;
        }
        $fields{$field} = $value;
    }
    return \%fields;
}

sub _policy_service_input {
    my ($policy) = @_;
    if (ref($policy->{service}) eq 'HASH') {
        return $policy->{service};
    }
    return {
        _policy_locator_arg($policy),
        (exists($policy->{locators})         ? (locators         => $policy->{locators})         : ()),
        (exists($policy->{service_identity}) ? (service_identity => $policy->{service_identity}) : ()),
    };
}

sub _policy_locator_arg {
    my ($policy) = @_;
    if (defined($policy->{locator}) && !ref($policy->{locator}) && length($policy->{locator})) {
        return (locators => [$policy->{locator}]);
    }
    return;
}

sub _normalized_policy_service {
    my ($service) = @_;
    my @locators =
        ref($service->{locators}) eq 'ARRAY'
        ? grep { defined && !ref && length } @{$service->{locators}}
        : ();
    my $service_identity = _normalize_service_identity($service->{service_identity});
    return (\@locators, $service_identity);
}

sub _normalize_service_identity {
    my ($service_identity) = @_;
    if (!(ref($service_identity) eq 'HASH')) {
        return;
    }

    my $scheme = $service_identity->{scheme};
    my $value  = $service_identity->{value};
    if (!_non_empty_string($scheme)) {
        return;
    }
    if (!_non_empty_string($value)) {
        return;
    }

    my %normalized = (
        scheme => $scheme,
        value  => $value,
    );
    if (   defined $service_identity->{display}
        && !ref($service_identity->{display})
        && length($service_identity->{display})) {
        $normalized{display} = $service_identity->{display};
    }

    return \%normalized;
}

sub _policy_id_value {
    my ($policy_id) = @_;
    if (!(defined $policy_id && !ref($policy_id) && length($policy_id))) {
        return;
    }
    return $policy_id;
}

sub _persist_mutation {
    my ($self, $mutator) = @_;
    my $snapshot = $self->_mutable_state_snapshot;
    my $result   = $mutator->();
    my $writer   = $self->{state_writer};

    if (ref($writer) eq 'CODE') {
        my $ok = eval { $writer->($self->_persistent_state) };
        if ($EVAL_ERROR || !$ok) {
            $self->_restore_mutable_state_snapshot($snapshot);
            return (undef, ['auth.internal_failure', 'Unable to persist authentication state']);
        }
    }

    return ($result, undef);
}

sub _mutable_state_snapshot {
    my ($self) = @_;
    return {
        policies       => _clone_hash($self->{policies}),
        service_pins   => _clone_hash($self->{service_pins}),
        sessions       => _clone_hash($self->{sessions}),
        next_policy_id => $self->{next_policy_id},
    };
}

sub _restore_mutable_state_snapshot {
    my ($self, $snapshot) = @_;
    $self->{policies}       = _clone_hash($snapshot->{policies})     || [];
    $self->{service_pins}   = _clone_hash($snapshot->{service_pins}) || {};
    $self->{sessions}       = _clone_hash($snapshot->{sessions})     || {};
    $self->{next_policy_id} = $snapshot->{next_policy_id};
    return 1;
}

sub _persistent_state {
    my ($self) = @_;
    return {
        policies     => [map { _clone_hash($_) } @{$self->{policies}}],
        service_pins => _clone_hash($self->{service_pins}),
        sessions     => [
            map { _clone_hash($self->{sessions}{$_}) }
            sort keys %{$self->{sessions}}
        ],
    };
}

sub _service_pin_state {
    my ($self, $service) = @_;
    my $identity = $service->{service_identity};

    if (!(ref($identity) eq 'HASH')) {
        if (any { exists $self->{service_pins}{$_} } @{$service->{locators} || []}) {
            return (undef, ['auth.service_identity_mismatch', 'pinned service identity is missing']);
        }
        return ('provisional', undef);
    }

    for my $locator (@{$service->{locators} || []}) {
        my $pinned = $self->{service_pins}{$locator};
        if (!(ref($pinned) eq 'HASH')) {
            next;
        }
        if (
            !(
                   (($pinned->{scheme} || q{}) eq ($identity->{scheme} || q{}))
                && (($pinned->{value} || q{}) eq ($identity->{value} || q{}))
            )
        ) {
            return (undef,
                ['auth.service_identity_mismatch', 'presented service identity does not match pinned service identity']
            );
        }
    }

    for my $locator (@{$service->{locators} || []}) {
        if (ref($self->{service_pins}{$locator}) eq 'HASH') {
            return ('known', undef);
        }
    }

    return ('first_contact', undef);
}

sub _pin_service_identity {
    my ($self, $service) = @_;
    if (!(ref($service->{service_identity}) eq 'HASH')) {
        return;
    }

    for my $locator (@{$service->{locators} || []}) {
        if (!(defined $locator && !ref($locator) && length($locator))) {
            next;
        }
        $self->{service_pins}{$locator} =
            _clone_hash($service->{service_identity});
    }
    return;
}

sub _build_artifact {
    my ($self,   %args)           = @_;
    my ($params, $artifact_error) = _artifact_params($args{artifact});
    if (!($params)) {
        return (undef, $artifact_error);
    }
    my ($key, $backend_error) = _identity_signing_key($args{identity});
    if (!(defined $key)) {
        return (undef, [$backend_error->{code}, $backend_error->{message}]);
    }

    my ($event, $event_error) = _event_for_action(
        key        => $key,
        created_at => $self->_now,
        action     => $args{action},
        scope      => $args{scope},
        challenge  => $args{challenge},
        params     => $params,
        renewal    => $args{renewal},
    );
    if (!($event)) {
        return (undef, $event_error);
    }

    if (ref($event) eq 'HASH' && !$event->{valid} && $event->{reason}) {
        return (undef, ['auth.internal_failure', $event->{reason}]);
    }

    return (
        {
            type   => 'nostr.event',
            format => 'nostr.event',
            value  => $event,
        },
        undef
    );
}

sub _artifact_params {
    my ($artifact) = @_;
    if (!(ref($artifact) eq 'HASH')) {
        return (undef, ['protocol.invalid_params', 'artifact must be an object']);
    }
    my $type = $artifact->{type} || q{};
    if (!($type eq 'nostr.event')) {
        return (undef, ['auth.unsupported_artifact', "unsupported artifact type: $type"]);
    }
    if (!(ref($artifact->{params}) eq 'HASH')) {
        return (undef, ['protocol.invalid_params', 'artifact params must be an object']);
    }
    my $params = $artifact->{params};
    my $valid  = eval {
        Overnet::Core::Nostr::Event->assert_wire_types(
            {
                id         => q{},
                pubkey     => q{},
                sig        => q{},
                content    => q{},
                created_at => 0,
                kind       => $params->{kind},
                tags       => $params->{tags},
            }
        );
        1;
    };
    return (undef,   ['protocol.invalid_params', 'artifact kind and tags must have Nostr wire types']) if !$valid;
    return ($params, undef);
}

sub _event_for_action {
    my (%args) = @_;
    if (($args{action} || q{}) eq 'session.authenticate') {
        return _auth_event_for_artifact(%args);
    }
    if (($args{action} || q{}) eq 'session.delegate') {
        return _delegation_event_for_artifact(%args);
    }
    return (undef, ['auth.unsupported_action', "unsupported action: $args{action}"]);
}

sub _auth_event_for_artifact {
    my (%args) = @_;
    my $error = _validate_auth_artifact(%args);
    if ($error) {
        return (undef, $error);
    }
    return (
        Overnet::Authority::Delegation->create_auth_event(
            key        => $args{key},
            challenge  => $args{challenge}{value},
            scope      => $args{scope},
            created_at => $args{created_at},
        ),
        undef
    );
}

sub _validate_auth_artifact {
    my (%args) = @_;
    if (!(_has_challenge_value($args{challenge}))) {
        return ['protocol.invalid_params', 'challenge.value is required for session.authenticate'];
    }
    if (!(defined($args{params}{kind}) && $args{params}{kind} == 22_242)) {
        return ['protocol.invalid_params', 'session.authenticate requires kind 22242 nostr.event artifact'];
    }
    my %tags = _first_tag_values($args{params}{tags});
    return _validate_auth_tags(\%tags, $args{scope}, $args{challenge}{value}, $args{renewal});
}

sub _has_challenge_value {
    my ($challenge) = @_;
    return ref($challenge) eq 'HASH' && _non_empty_string($challenge->{value});
}

sub _validate_auth_tags {
    my ($tags, $scope, $challenge, $renewal) = @_;
    if (!(defined($tags->{relay}) && $tags->{relay} eq $scope)) {
        return ['protocol.invalid_params', 'auth event relay tag must match the requested scope'];
    }

    # On renewal the saved template contains the previous challenge. Sign the new one.
    if (!_non_empty_string($tags->{challenge}) || (!$renewal && $tags->{challenge} ne $challenge)) {
        return ['protocol.invalid_params', 'auth event challenge tag must match the requested challenge'];
    }
    return;
}

sub _delegation_event_for_artifact {
    my (%args) = @_;
    my ($tags, $error) = _validated_delegation_tags(%args);
    if (!($tags)) {
        return (undef, $error);
    }
    if ($tags->{expires_at} <= $args{created_at}) {
        return (undef, ['protocol.invalid_params', 'delegation expiry must be in the future']);
    }
    return (
        Overnet::Authority::Delegation->create_delegation_grant_event(
            key             => $args{key},
            relay_url       => $tags->{relay},
            scope           => $args{scope},
            delegate_pubkey => $tags->{delegate},
            session_id      => $tags->{session},
            expires_at      => $tags->{expires_at},
            created_at      => $args{created_at},
            (defined($tags->{nick}) ? (nick => $tags->{nick}) : ()),
        ),
        undef
    );
}

sub _validated_delegation_tags {
    my (%args) = @_;
    if (
        !(
            defined($args{params}{kind})
            && $args{params}{kind} == Overnet::Authority::Delegation::delegation_grant_kind()
        )
    ) {
        return (undef, ['protocol.invalid_params', 'session.delegate requires kind 14142 nostr.event artifact']);
    }
    my %tags  = _first_tag_values($args{params}{tags});
    my $error = _validate_delegation_tags(\%tags, $args{scope});
    return $error ? (undef, $error) : (\%tags, undef);
}

sub _validate_delegation_tags {
    my ($tags, $scope) = @_;
    for my $check (
        [relay => sub { defined $tags->{relay} && length $tags->{relay} } => 'delegation event relay tag is required'],
        [
            server => sub { defined($tags->{server}) && $tags->{server} eq $scope } =>
                'delegation event server tag must match the requested scope'
        ],
        [
            delegate => sub { defined($tags->{delegate}) && $tags->{delegate} =~ /\A[0-9a-f]{64}\z/mxs } =>
                'delegation event delegate tag is required'
        ],
        [
            session => sub { defined($tags->{session}) && length($tags->{session}) } =>
                'delegation event session tag is required'
        ],
        [
            expires_at => sub { defined($tags->{expires_at}) && $tags->{expires_at} =~ /\A\d+\z/mxs } =>
                'delegation event expires_at tag is required'
        ],
    ) {
        if (!($check->[1]->())) {
            return ['protocol.invalid_params', $check->[2]];
        }
    }
    return;
}

sub _identity_signing_key {
    my ($identity) = @_;
    my ($backend, $backend_error) = _identity_backend($identity);
    if (!($backend)) {
        return (undef, $backend_error);
    }
    my ($key, $error);
    my $ok = eval {
        ($key, $error) = $backend->load_signing_key(
            identity       => $identity,
            backend_config => $identity->{backend_config},
        );
        my $public = $identity->{public_identity};
        $key
            && !$error
            && ref($public) eq 'HASH'
            && ($public->{scheme} || q{}) eq 'nostr.pubkey'
            && defined($public->{value})
            && $public->{value} eq $key->pubkey_hex;
    };
    return (
        undef,
        {
            code    => 'auth.backend_unavailable',
            message => 'Unable to use the selected signing identity'
        }
    ) if !$ok;
    return ($key, undef);
}

sub _session_handle_id {
    my ($handle) = @_;
    if (!(ref($handle) eq 'HASH')) {
        return;
    }
    if (!(defined($handle->{id}) && !ref($handle->{id}) && length($handle->{id}))) {
        return;
    }
    return $handle->{id};
}

sub _first_tag_values {
    my ($tags) = @_;
    my %values;

    return %values if ref($tags) ne 'ARRAY';
    for my $tag (@{$tags}) {
        if (!(ref($tag) eq 'ARRAY' && @{$tag} >= 1)) {
            next;
        }
        if (exists $values{$tag->[0]}) {
            next;
        }
        $values{$tag->[0]} = $tag->[1];
    }

    return %values;
}

sub _clone_hash {
    my ($value) = @_;

    if (ref($value) eq 'HASH') {
        return {
            map { $_ => _clone_hash($value->{$_}) }
                keys %{$value}
        };
    }

    if (ref($value) eq 'ARRAY') {
        return [map { _clone_hash($_) } @{$value}];
    }

    return $value;
}

sub _sorted_list {
    my ($values) = @_;
    if (!(ref($values) eq 'ARRAY')) {
        return q{};
    }
    return join "\0", sort @{$values};
}

sub _identity_backend {
    my ($identity) = @_;

    if (blessed($identity->{backend})
        && $identity->{backend}->can('load_signing_key')) {
        return ($identity->{backend}, undef);
    }

    my $backend_type = $identity->{backend_type};
    if (!(defined $backend_type && !ref($backend_type) && length($backend_type))) {
        $backend_type = 'direct_secret';
    }

    my %backend_classes = (
        direct_secret => 'Overnet::Auth::Backend::DirectSecret',
        pass          => 'Overnet::Auth::Backend::Pass',
    );

    my $class = $backend_classes{$backend_type};
    if (!(defined $class)) {
        return (
            undef,
            {
                code    => 'auth.backend_unavailable',
                message => "unsupported backend_type: $backend_type",
            }
        );
    }

    eval {
        (my $path = "$class.pm") =~ s{::}{/}gmxs;
        require $path;
        1;
    }
        or return (
        undef,
        {
            code    => 'auth.backend_unavailable',
            message => "$EVAL_ERROR",
        }
        );

    return ($class->new, undef);
}

sub _error_response {
    my ($self, $id, $code, $message) = @_;
    return {
        type  => 'response',
        id    => $id,
        ok    => JSON::false,
        error => {
            code    => $code,
            message => $message,
        },
    };
}

1;

=head1 NAME

Overnet::Auth::Agent - Overnet Perl module

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  use Overnet::Auth::Agent;

=head1 DESCRIPTION

This module is part of the Overnet Perl implementation.

=head1 SUBROUTINES/METHODS

=head2 new

Public API entry point.

=head2 bus

Public API entry point.

=head2 dispatch

C<dispatch($request, caller =E<gt> {program_id =E<gt> $id, admin =E<gt> $bool})>
accepts caller context only from the trusted embedding host. Unverified
callers can discover agent capabilities and receive an empty identity list.
Each identity's optional C<allowed_program_ids> controls which verified
programs may discover or use it. Administration requires C<admin>. Other
callers can list only their own sessions for available identities.

The host must establish these facts independently of the request. The default
native socket daemon has no platform program-identity resolver and therefore
cannot sign or administer policy until one is provided by its trusted host.
Local renewal handles expire after at most five minutes and never outlive a
requested delegation. A stored approval or session must match the configured
public key as well as the local identity ID. Renewals also require an expiry.

=head1 DIAGNOSTICS

This module reports errors through normal Perl exceptions or structured return values.

=head1 CONFIGURATION AND ENVIRONMENT

No module-specific environment configuration is required.

=head1 DEPENDENCIES

See the distribution metadata for runtime dependencies.

=head1 INCOMPATIBILITIES

No known incompatibilities are documented.

=head1 BUGS AND LIMITATIONS

No known bugs are documented.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
