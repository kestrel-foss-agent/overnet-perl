package Overnet::Authority::Delegation;

use strictures 2;
use Carp        qw(croak);
use Time::HiRes qw(time);
use Overnet::Core::Nostr;

our $VERSION = '0.001';

sub delegation_grant_kind { return 14_142; }

sub create_auth_event {
    my ($class, %args) = @_;
    my $key       = _require_key($args{key});
    my $challenge = $args{challenge};
    my $scope     = $args{scope};
    my $created_at =
        exists $args{created_at} ? $args{created_at} : int(time());

    if (!(defined $challenge && !ref($challenge) && length($challenge))) {
        return _invalid('challenge is required');
    }
    if (!(defined $scope && !ref($scope) && length($scope))) {
        return _invalid('scope is required');
    }
    if (!_valid_time($created_at)) {
        return _invalid('created_at is required');
    }

    return $key->create_event_hash(
        kind       => 22_242,
        created_at => $created_at + 0,
        content    => q{},
        tags       => [['relay', $scope], ['challenge', $challenge],],
    );
}

sub verify_auth_event {
    my ($class, %args) = @_;
    my $challenge  = $args{challenge};
    my $scope      = $args{scope};
    my $event_hash = $args{event};

    if (!(defined $challenge && !ref($challenge) && length($challenge))) {
        return _invalid('challenge is required');
    }
    if (!(defined $scope && !ref($scope) && length($scope))) {
        return _invalid('scope is required');
    }

    my ($event, $event_error) = _coerce_signed_event($event_hash);
    if (!($event)) {
        return _invalid($event_error);
    }

    if (!($event->kind == 22_242)) {
        return _invalid('auth event requires kind 22242');
    }

    my %tags = _first_tag_values($event->tags);
    if (!(defined $tags{challenge} && $tags{challenge} eq $challenge)) {
        return _invalid('auth event challenge does not match');
    }
    if (!(defined $tags{relay} && $tags{relay} eq $scope)) {
        return _invalid('auth event relay scope does not match');
    }

    return {
        valid    => 1,
        pubkey   => $event->pubkey,
        event_id => $event->id,
        event    => $event->to_hash,
    };
}

sub create_delegation_grant_event {
    my ($class, %args) = @_;
    my $key             = _require_key($args{key});
    my $relay_url       = $args{relay_url};
    my $scope           = $args{scope};
    my $delegate_pubkey = $args{delegate_pubkey};
    my $session_id      = $args{session_id};
    my $expires_at      = $args{expires_at};
    my $nick            = $args{nick};
    my $created_at =
        exists $args{created_at} ? $args{created_at} : int(time());

    my $error = _validate_grant_creation(
        relay_url       => $relay_url,
        scope           => $scope,
        delegate_pubkey => $delegate_pubkey,
        session_id      => $session_id,
        expires_at      => $expires_at,
        created_at      => $created_at,
        nick            => $nick,
    );

    if (defined $error) {
        return _invalid($error);
    }

    return _invalid('kind must be 14142') if exists $args{kind} && !_is_grant_kind($args{kind});

    return $key->create_event_hash(
        kind       => delegation_grant_kind(),
        created_at => $created_at + 0,
        content    => q{},
        tags       => [
            ['relay',      $relay_url],
            ['server',     $scope],
            ['delegate',   $delegate_pubkey],
            ['session',    $session_id],
            ['expires_at', "$expires_at"],
            (defined $nick ? (['nick', $nick]) : ()),
        ],
    );
}

sub verify_delegation_grant {
    my ($class, %args) = @_;
    my $authority_pubkey = $args{authority_pubkey};
    my $relay_url        = $args{relay_url};
    my $scope            = $args{scope};
    my $delegate_pubkey  = $args{delegate_pubkey};
    my $session_id       = $args{session_id};
    my $expires_at       = $args{expires_at};
    my $event_hash       = $args{event};

    my $error = _validate_grant_verification(
        authority_pubkey => $authority_pubkey,
        relay_url        => $relay_url,
        scope            => $scope,
        delegate_pubkey  => $delegate_pubkey,
        session_id       => $session_id,
        expires_at       => $expires_at,
    );

    if (defined $error) {
        return _invalid($error);
    }

    my ($event, $event_error) = _coerce_signed_event($event_hash);
    if (!($event)) {
        return _invalid($event_error);
    }

    return _invalid('delegation event uses the wrong event kind')
        if exists $args{kind} && !_is_grant_kind($args{kind});

    $error = _verify_grant_event(
        event            => $event,
        authority_pubkey => $authority_pubkey,
        relay_url        => $relay_url,
        scope            => $scope,
        delegate_pubkey  => $delegate_pubkey,
        session_id       => $session_id,
        expires_at       => $expires_at,
    );
    if (defined $error) {
        return _invalid($error);
    }

    my $now = exists $args{now} ? $args{now} : int(time());
    if (!_valid_time($now) || $now >= $expires_at || $event->created_at >= $expires_at) {
        return _invalid('delegation grant has expired');
    }

    my $activation;
    if (exists $args{assignment_id}) {
        return _invalid('invalid hosting assignment') if _validate_hex_pubkey('assignment_id', $args{assignment_id});
        $activation = {assignment_id => $args{assignment_id}, grant_id => $event->id};
    }
    return {
        valid    => 1,
        pubkey   => $event->pubkey,
        event_id => $event->id,
        event    => $event->to_hash,
        ($activation ? (activation => $activation) : ()),
    };
}

sub verify_delegated_action_grant {
    my ($class, %args) = @_;
    my $grant = $args{grant};
    if (!$grant) {
        return _invalid('delegation grant is required');
    }
    my $verified = eval { $grant->validate; 1 };
    return _invalid('delegation grant signature is invalid') if !$verified;
    if (!_matches_grant_kind($grant, \%args)) {
        return _invalid('delegation grant uses the wrong event kind');
    }
    if ($grant->pubkey ne $args{actor_pubkey}) {
        return _invalid('delegation grant is not signed by the effective actor');
    }

    my %tags = _first_tag_values($grant->tags);
    if (!(defined $tags{delegate} && !ref($tags{delegate}) && $tags{delegate} eq $args{event}->pubkey)) {
        return _invalid('delegation grant does not delegate to the event signer');
    }
    if (!(defined $tags{relay} && !ref($tags{relay}) && $tags{relay} eq $args{relay_url})) {
        return _invalid('delegation grant is bound to a different relay');
    }
    for my $required_tag (qw(server session)) {
        if (!(defined $tags{$required_tag} && !ref($tags{$required_tag}) && length($tags{$required_tag}))) {
            return _invalid('delegation grant is missing required tags');
        }
    }
    my $expires_at = $tags{expires_at};
    if (
        !(
               defined $expires_at
            && !ref($expires_at)
            && $expires_at =~ /\A[0-9]+\z/mxs
            && $args{event}->created_at < $expires_at
        )
    ) {
        return _invalid('delegation grant has expired');
    }

    my $error = _admission_error($expires_at, %args);
    return $error if $error;
    return {valid => 1, pubkey => $args{actor_pubkey}};
}

sub _admission_error {
    my ($expires_at, %args) = @_;
    my $now = exists $args{now} ? $args{now} : int(time());
    return _invalid('current time is unavailable') if !_valid_time($now);
    my $receipt = $args{trusted_acceptance};
    my $named =
           exists $args{assignment_id}
        || exists $args{activation}
        || (ref($receipt) eq 'HASH' && exists $receipt->{assignment_id});
    if ($named) {
        return _invalid('invalid hosting assignment') if _validate_hex_pubkey('assignment_id', $args{assignment_id});
        if (!$args{historical}) {
            my $activation = $args{activation};
            return _invalid('grant is not active for this hosting assignment')
                if ref($activation) ne 'HASH'
                || ($activation->{assignment_id} // q{}) ne $args{assignment_id}
                || ($activation->{grant_id}      // q{}) ne $args{grant}->id;
            return _invalid('delegation grant has expired') if $now >= $expires_at;
            return;
        }
        return _invalid('missing original hosting assignment evidence')
            if ref($receipt) ne 'HASH' || ($receipt->{assignment_id} // q{}) ne $args{assignment_id};
    }
    return if !$args{historical} && $now < $expires_at;
    return _invalid('delegation grant has expired')
        if !_accepted_before_expiry($receipt, $args{event}->id, $now, $expires_at);
    return;
}

sub _accepted_before_expiry {
    my ($receipt, $event_id, $now, $expires_at) = @_;
    return
           ref($receipt) eq 'HASH'
        && ($receipt->{event_id} // q{}) eq $event_id
        && _valid_time($receipt->{accepted_at})
        && $receipt->{accepted_at} < $expires_at
        && $receipt->{accepted_at} <= $now;
}

sub _valid_time {
    my ($value) = @_;
    return defined($value) && !ref($value) && $value =~ /\A[0-9]+\z/mxs;
}

sub _validate_grant_creation {
    my (%args) = @_;
    return
           _validate_grant_common(%args)
        || _validate_created_at($args{created_at})
        || _validate_optional_nick($args{nick});
}

sub _validate_grant_verification {
    my (%args) = @_;
    return _validate_hex_pubkey(authority_pubkey => $args{authority_pubkey})
        || _validate_grant_common(%args);
}

sub _validate_grant_common {
    my (%args) = @_;
    for my $check (
        [non_empty_string => relay_url       => $args{relay_url}],
        [non_empty_string => scope           => $args{scope}],
        [hex_pubkey       => delegate_pubkey => $args{delegate_pubkey}],
        [non_empty_string => session_id      => $args{session_id}],
        [digits           => expires_at      => $args{expires_at}],
    ) {
        my ($type, $name, $value) = @{$check};
        my $error = _validate_grant_field($type, $name, $value);
        if (defined $error) {
            return $error;
        }
    }
    return;
}

sub _validate_grant_field {
    my ($type, $name, $value) = @_;
    if ($type eq 'non_empty_string') {
        return _validate_non_empty_string($name, $value);
    }
    if ($type eq 'hex_pubkey') {
        return _validate_hex_pubkey($name, $value);
    }
    if ($type eq 'digits') {
        return _validate_digits($name, $value);
    }
    croak "Unknown delegation grant field validator: $type\n";
}

sub _validate_non_empty_string {
    my ($name, $value) = @_;
    return defined $value && !ref($value) && length($value) ? undef : "$name is required";
}

sub _validate_hex_pubkey {
    my ($name, $value) = @_;
    return defined $value && !ref($value) && $value =~ /\A[0-9a-f]{64}\z/mxs ? undef : "$name is required";
}

sub _validate_digits {
    my ($name, $value) = @_;
    return defined $value && !ref($value) && $value =~ /\A[0-9]+\z/mxs ? undef : "$name is required";
}

sub _matches_grant_kind {
    my ($grant, $args) = @_;
    return $grant->kind == delegation_grant_kind()
        && (!exists $args->{grant_kind} || _is_grant_kind($args->{grant_kind}));
}

sub _is_grant_kind {
    my ($kind) = @_;
    return defined $kind && !ref($kind) && $kind eq delegation_grant_kind();
}

sub _validate_created_at {
    my ($created_at) = @_;
    return _valid_time($created_at) ? undef : 'created_at is required';
}

sub _validate_optional_nick {
    my ($nick) = @_;
    return !(defined $nick && (ref($nick) || !length($nick))) ? undef : 'nick must be a non-empty string';
}

sub _verify_grant_event {
    my (%args) = @_;
    return _verify_grant_identity(%args) || _verify_grant_tags(%args);
}

sub _verify_grant_identity {
    my (%args) = @_;
    my $event = $args{event};
    if (!($event->kind == delegation_grant_kind())) {
        return 'delegation event uses the wrong event kind';
    }
    if (!($event->pubkey eq $args{authority_pubkey})) {
        return 'delegation event pubkey does not match the authenticated user';
    }
    return;
}

sub _verify_grant_tags {
    my (%args) = @_;
    my %tags = _first_tag_values($args{event}->tags);
    for my $check (
        [relay    => $args{relay_url}       => 'delegation event relay does not match'],
        [server   => $args{scope}           => 'delegation event server scope does not match'],
        [delegate => $args{delegate_pubkey} => 'delegation event delegate pubkey does not match'],
        [session  => $args{session_id}      => 'delegation event session does not match'],
    ) {
        my ($tag, $expected, $error) = @{$check};
        if (!(defined $tags{$tag} && $tags{$tag} eq $expected)) {
            return $error;
        }
    }
    return _verify_expiration_tag($tags{expires_at}, $args{expires_at});
}

sub _verify_expiration_tag {
    my ($tag_value, $expires_at) = @_;
    if (!(defined $tag_value && $tag_value =~ /\A[0-9]+\z/mxs && $tag_value == $expires_at)) {
        return 'delegation event expiration does not match';
    }
    return;
}

sub _coerce_signed_event {
    my ($event_hash) = @_;
    if (!(ref($event_hash) eq 'HASH')) {
        return (undef, 'event must be an object');
    }

    my $event = Overnet::Core::Nostr->event_from_wire($event_hash);
    if (!($event && eval { $event->validate; 1 })) {
        return (undef, 'event must be a valid signed Nostr event');
    }

    return ($event, undef);
}

sub _first_tag_values {
    my ($tags) = @_;
    my %values;

    for my $tag (@{$tags || []}) {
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

sub _invalid {
    my ($reason) = @_;
    return {
        valid  => 0,
        reason => $reason,
    };
}

sub _require_key {
    my ($key) = @_;
    if (ref($key) && ref($key) eq 'Overnet::Core::Nostr::Key') {
        return $key;
    }
    croak "key must be an Overnet::Core::Nostr::Key instance\n";
}

1;

=head1 NAME

Overnet::Authority::Delegation - Overnet Perl module

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  use Overnet::Authority::Delegation;

=head1 DESCRIPTION

This module is part of the Overnet Perl implementation.

=head1 SUBROUTINES/METHODS

=head2 create_auth_event

Public API entry point.

=head2 verify_auth_event

Public API entry point.

=head2 delegation_grant_kind

The fixed Overnet delegation grant event kind, 14142.

=head2 create_delegation_grant_event

Creates a signed delegation grant of kind 14142. The legacy C<kind> argument
is optional and must match the protocol kind if supplied.

=head2 verify_delegation_grant

Verify the signed grant against the service's authenticated session. The
legacy C<kind> argument is optional and must match the protocol kind. For a
named object, supply the C<assignment_id> from the verified route used when
issuing the fresh session identifier. Retain the returned C<activation> only
in trusted state for that session and object. Never create an activation
from a received or restored grant alone.

=head2 verify_delegated_action_grant

Checks the binding between an accepted grant and a delegated action, returning
C<valid> with the effective C<pubkey>, or C<valid =E<gt> 0> and C<reason>.
Arguments are C<grant>, C<event>, C<actor_pubkey>, and C<relay_url>. The
grant must be kind 14142. The legacy C<grant_kind> argument is optional and
must match the protocol kind if supplied.

C<grant> and C<event> must be signature-validated event objects exposing
C<kind>, C<pubkey>, C<tags>, C<id> and C<created_at>. The grant signature is
rechecked. The caller retains action validation, grant
lookup, retention, and application permissions. Expiry excludes the boundary,
and live verification checks the receiver clock (optional trusted C<now>).
Historical verification after expiry requires C<trusted_acceptance> containing
this exact C<event_id> and an C<accepted_at> before expiry. Such evidence must
come from local admission history, never request content. Callers suppress
side effects when an already accepted ID is replayed.

For a named object supply the current C<assignment_id> and trusted session
C<activation>. To verify history set C<historical> and use the original
assignment and URL with a matching C<assignment_id> in C<trusted_acceptance>.
Historical verification requires that exact receipt even before grant expiry.
It never activates a grant or permits a new write.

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
