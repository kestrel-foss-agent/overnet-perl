package Overnet::Authority::HostedChannel::Relay;

use strictures 2;

use Carp         qw(croak);
use Exporter     qw(import);
use Scalar::Util qw(blessed weaken);

our $VERSION   = '0.001';
our @EXPORT_OK = qw(build_authoritative_relay);

use Net::Nostr::Group;
use Net::Nostr::Filter;
use Net::Nostr::Deletion;
use Overnet::Authority::HostedChannel::Transport;
use Overnet::Relay::Store;
use Overnet::Authority::Delegation;
use Overnet::Authority::HostedChannel ();

my %AUTHORITATIVE_CONTROL_KIND = map { $_ => 1 } (9_000, 9_001, 9_002, 9_009, 9_021, 9_022);
my %GROUP_SNAPSHOT_KIND        = map { $_ => 1 } (39_000, 39_001, 39_002, 39_003);
my %GROUP_EVENT_KIND           = map { $_ => 1 } (39_000, 39_001, 39_002, 9_000, 9_001, 9_002, 9_009, 9_021, 9_022);

sub _validate_options {
    my (%args) = @_;

    if (!(defined $args{relay_url} && !ref($args{relay_url}) && length($args{relay_url}))) {
        croak 'relay_url is required';
    }
    if (!(defined $args{grant_kind} && !ref($args{grant_kind}) && $args{grant_kind} =~ /\A[1-9]\d*\z/mxs)) {
        croak 'grant_kind must be a positive integer';
    }
    if (defined $args{store_file} && (ref($args{store_file}) || $args{store_file} eq q{})) {
        croak 'store_file must be a non-empty string';
    }
    my $snapshot_signers = _snapshot_signer_set($args{snapshot_pubkeys});
    if (exists $args{naming}) {
        croak 'naming requires one snapshot identity and trusted resolve and activation_for callbacks'
            if ref($args{naming}) ne 'HASH'
            || keys(%{$snapshot_signers}) != 1
            || ref($args{naming}{resolve}) ne 'CODE'
            || ref($args{naming}{activation_for}) ne 'CODE';
    }

    if (defined $args{max_content_events}
        && (ref($args{max_content_events}) || $args{max_content_events} !~ /\A[1-9]\d*\z/mxs)) {
        croak 'max_content_events must be a positive integer';
    }

    return $snapshot_signers;
}

sub build_authoritative_relay {
    my (%args) = @_;
    my $snapshot_signers = _validate_options(%args);
    my $relay;
    my $clock      = $args{clock} || sub {time};
    my %relay_args = (
        relay_url          => $args{relay_url},
        max_message_length => 65_536,
        on_event           => sub {
            my ($event) = @_;
            my %admission = (
                relay            => $relay,
                relay_url        => $args{relay_url},
                grant_kind       => 0 + $args{grant_kind},
                snapshot_signers => $snapshot_signers,
                now              => $relay->{authority_admission_time} // $clock->(),
                event            => $event,
            );
            if ($args{naming} && ($GROUP_EVENT_KIND{$event->kind} || $GROUP_SNAPSHOT_KIND{$event->kind})) {
                my @decision = eval { _authorize_named_event(%admission, naming => $args{naming}) };
                return @decision if @decision;
                return _reject('unavailable: named authorization failed');
            }
            if ($relay->store->isa('Overnet::Relay::Store::SQLite')) {
                my @decision = eval { _authorize_event(%admission) };
                return @decision if @decision;
                return _reject('unavailable: authority authorization failed');
            }
            return _authorize_event(%admission);
        },
    );

    if ($args{store}) {
        $relay_args{store} = $args{store};
    } else {
        $relay_args{store} = Overnet::Relay::Store->configured(
            backend    => $args{store_backend},
            database   => $args{database},
            store_file => $args{store_file},
        );
    }

    my $retained_content = _retained_content($relay_args{store}, \%args);
    $relay                         = Overnet::Authority::HostedChannel::Transport->new(%relay_args);
    $relay->{authority_grant_kind} = 0 + $args{grant_kind};
    $relay->{authority_clock}      = $clock;
    if ($relay_args{store}->can('retain_content')) {
        $relay->{authority_max_content_events} = $args{max_content_events};
    } else {
        $relay->{authority_on_stored} = sub {
            my ($event) = @_;
            _retain_content(
                relay              => $relay,
                retained_content   => $retained_content,
                max_content_events => $args{max_content_events},
                grant_kind         => $args{grant_kind},
                event              => $event
            );
        };
    }
    my $result = $relay;
    weaken($relay);
    return $result;
}

sub _retained_content {
    my ($store, $args) = @_;
    croak 'authority stores cannot use blanket eviction'
        if $store->can('max_events') && defined $store->max_events;
    croak 'named admission requires a store with acceptance evidence'
        if $args->{naming} && !$store->can('acceptance_for');
    if ($store->can('configure_content_retention')) {
        croak 'named authority history requires named admission' if !$args->{naming} && $store->has_named_receipts;
        $store->configure_content_retention($args->{max_content_events},
            sub { is_authoritative_kind($_[0]->kind, $args->{grant_kind}) });
        return;
    }
    my @content;
    for my $event (reverse @{$store->all_events || []}) {
        if (!is_authoritative_kind($event->kind, $args->{grant_kind})) {
            if (defined $args->{max_content_events}) { push @content, $event->id; }
        } elsif (!$args->{naming} && $store->can('acceptance_for')) {
            my $receipt = $store->acceptance_for($event->id);
            croak 'named authority history requires named admission' if $receipt && defined $receipt->{assignment_id};
        }
    }
    return \@content;
}

sub _snapshot_signer_set {
    my ($snapshot_pubkeys) = @_;
    if (!defined $snapshot_pubkeys) {
        return {};
    }
    if (ref($snapshot_pubkeys) ne 'ARRAY') {
        croak 'snapshot_pubkeys must be an array of 64-char lowercase hex pubkeys';
    }
    for my $pubkey (@{$snapshot_pubkeys}) {
        if (!_valid_pubkey($pubkey)) {
            croak 'snapshot_pubkeys must be an array of 64-char lowercase hex pubkeys';
        }
    }

    return {map { $_ => 1 } @{$snapshot_pubkeys}};
}

sub _authorize_named_event {
    my (%args) = @_;
    my $event  = $args{event};
    my %tags   = _first_tag_values($event->tags);
    my $group  = $tags{$GROUP_SNAPSHOT_KIND{$event->kind} ? 'd' : 'h'};
    return _reject('invalid: named event needs a group') if !defined $group || !length $group;
    my $route = $args{naming}{resolve}->($group);
    return _reject('unavailable: no current hosting assignment')
        if !_current_route($route, $group, \%args);

    my $id    = $route->{assignment_id};
    my $relay = $args{relay};

    # Check retained evidence once per assignment and restart. Only the
    # admission path can add authority records while this store is online.
    my $verified = $relay->{verified_assignment}{$group};
    if (!$verified || $verified->{id} ne $id) {
        return _reject('unavailable: missing or invalid named group history')
            if !_verified_history($route, $group, \%args);
        $relay->{verified_assignment}{$group} = {
            id      => $id,
            signers => {map { $_ => $route->{assignments}{$_}{pubkey} } keys %{$route->{assignments}}},
        };
    }
    my %binding = (
        bootstrap_pubkey => $route->{profile_data}{bootstrap_pubkey},
        grant_context    => {assignment_id => $id},
    );
    if ($GROUP_SNAPSHOT_KIND{$event->kind} && $args{snapshot_signers}{$event->pubkey}) {
        my $state =
            _derive_group_state(relay => $relay, group_id => $group, snapshot_signers => $args{snapshot_signers});
        return _reject('unauthorized: snapshot cannot bootstrap a named group') if !keys %{$state->{members}};
    } elsif (_valid_pubkey($tags{overnet_authority})) {
        $binding{grant_context}{activation} = $args{naming}{activation_for}->($group, $tags{overnet_authority});
    }
    my ($accepted, $reason) = _authorize_event(%args, %binding);
    return _reject($reason) if !$accepted;
    return _finish_named_admission($relay, $args{now}, $route, $binding{grant_context}{activation});
}

sub _finish_named_admission {
    my ($relay, $started, $route, $activation) = @_;

    # Lookup and recovery can outlast a proof or session. Timestamp the
    # decision after those checks, before committing any side effects.
    my $now = $relay->{authority_clock}->();
    return _reject('unavailable: hosting proof or clock no longer valid')
        if !defined $now || ref $now || $now !~ /\A[0-9]+\z/mxs || $now < $started || $now >= $route->{usable_until};
    if ($now > $started && $activation) {
        my $grant    = $relay->store->get_by_id($activation->{grant_id});
        my %verified = _first_tag_values($grant->tags);
        return _reject('unauthorized: delegation grant has expired') if $now >= $verified{expires_at};
    }
    return (1, q{}, $route->{assignment_id}, $now);
}

sub _current_route {
    my ($route, $group, $args) = @_;
    return 0 if ref($route) ne 'HASH' || !$route->{valid} || ($route->{outcome} // q{}) ne 'resolved';
    return 0
        if !_valid_pubkey($route->{assignment_id})
        || ($route->{usable_until} // q{}) !~ /\A[0-9]+\z/mxs
        || $args->{now} >= $route->{usable_until};
    my $authority = $route->{assignments}{$route->{assignment_id}};
    return
           ($route->{profile_data}{group_id} // q{}) eq $group
        && _valid_pubkey($route->{profile_data}{bootstrap_pubkey})
        && ($authority->{relay_url} // q{}) eq $args->{relay_url}
        && $args->{snapshot_signers}{$authority->{pubkey}};
}

sub _verified_history {
    my ($route, $group, $args) = @_;
    my $store = $args->{relay}->store;
    my $prior = 0;
    for my $event (_group_event_candidates($store, $group)) {
        my $snapshot = $GROUP_SNAPSHOT_KIND{$event->kind};
        next if !$snapshot && !$AUTHORITATIVE_CONTROL_KIND{$event->kind};
        my %tags = _first_tag_values($event->tags);
        next if ($tags{$snapshot ? 'd' : 'h'} // q{}) ne $group;
        my $receipt = $store->acceptance_for($event->id);
        return 0 if !$receipt || !defined $receipt->{assignment_id} || $receipt->{accepted_at} > $args->{now};
        my $original = $route->{assignments}{$receipt->{assignment_id}} or return 0;
        $event->validate;

        if ($receipt->{assignment_id} ne $route->{assignment_id}) {
            $prior = 1;
        }
        next     if $snapshot && $event->pubkey eq $original->{pubkey};
        return 0 if $snapshot && $event->kind != 39_000;
        my $context = _delegated_context(
            %{$args},
            event         => $event,
            group_id      => $group,
            relay_url     => $original->{relay_url},
            grant_context =>
                {historical => 1, assignment_id => $receipt->{assignment_id}, trusted_acceptance => $receipt},
        );
        return 0 if $context->{rejection} || defined _verify_delegation_grant($context);
    }
    return $prior || keys(%{$route->{assignments}}) == 1;
}

sub _authorize_event {
    my (%args) = @_;

    if ($args{event}->kind == 5) {
        my $request = Net::Nostr::Deletion->from_event($args{event});
        for my $id (@{$request->event_ids}) {
            my $target = $args{relay}->store->get_by_id($id);
            return _reject('unauthorized: cannot delete authority history')
                if $target && is_authoritative_kind($target->kind, $args{grant_kind});
        }
        for my $address (@{$request->addresses}) {
            my ($kind) = $address =~ /\A([0-9]+):/mxs;
            return _reject('unauthorized: cannot delete authority history')
                if defined $kind && is_authoritative_kind($kind, $args{grant_kind});
        }
        return _accept();
    }
    if ($GROUP_SNAPSHOT_KIND{$args{event}->kind}) {
        return _authorize_snapshot_event(%args);
    }

    my $context = _authorization_context(%args);

    if (!$context->{control_event}) {
        return _accept();
    }
    if (defined $context->{rejection}) {
        return _reject($context->{rejection});
    }

    my $grant_rejection = _verify_delegation_grant($context);
    if (defined $grant_rejection) {
        return _reject($grant_rejection);
    }

    my $state = _derive_group_state(
        relay            => $context->{relay},
        group_id         => $context->{group_id},
        snapshot_signers => $context->{snapshot_signers},
    );

    if ($state->{tombstoned}) {
        return _authorize_tombstoned_event($context, $state);
    }
    if ($context->{bootstrap_pubkey} && !keys %{$state->{members}}) {
        return _reject('unauthorized: named group requires its initial operator')
            if $context->{actor_pubkey} ne $context->{bootstrap_pubkey}
            || !_is_initial_operator_grant($context, $state);
    }
    if ($context->{kind} == 9_021) {
        return _authorize_join_request(
            event => $context->{event},
            actor => $context->{actor_pubkey},
            state => $state,
        );
    }
    if ($context->{kind} == 9_022) {
        return _authorize_leave_request($context, $state);
    }
    if (_is_initial_operator_grant($context, $state)) {
        return _accept();
    }

    return _authorize_operator_action($context, $state);
}

sub _authorize_snapshot_event {
    my (%args) = @_;
    my $event = $args{event};

    if ($args{snapshot_signers}{$event->pubkey}) {
        return _accept();
    }
    if ($event->kind != 39_000) {
        return _reject('unauthorized: group snapshots require an authoritative snapshot identity');
    }

    my %tags     = _first_tag_values($event->tags);
    my $group_id = $tags{d};
    if (!(defined $group_id && !ref($group_id) && length($group_id))) {
        return _reject('invalid: authoritative group metadata events require one d tag');
    }

    my $context = _delegated_context(%args, group_id => $group_id);
    if (defined $context->{rejection}) {
        return _reject($context->{rejection});
    }
    my $grant_rejection = _verify_delegation_grant($context);
    if (defined $grant_rejection) {
        return _reject($grant_rejection);
    }

    my $state = _derive_group_state(
        relay            => $context->{relay},
        group_id         => $context->{group_id},
        snapshot_signers => $context->{snapshot_signers},
    );

    if ($state->{tombstoned}) {
        return _reject('unauthorized: group is tombstoned');
    }
    if (!keys %{$state->{members}}) {
        return _reject('unauthorized: named metadata requires its initial operator')
            if $context->{bootstrap_pubkey} && $context->{actor_pubkey} ne $context->{bootstrap_pubkey};

        # The empty-group creation bootstrap establishes a channel's identity; it must
        # not apply lockout or destructive metadata. Tombstone, closed, and ban are
        # operator actions on an established channel: a tombstone on an unclaimed group
        # can never be reversed (no retained operator, section 11.4), and closed/ban
        # state would be silently inherited by whoever legitimately claims the channel.
        # Refuse them here; the channel's own operator applies them once it exists.
        my %metadata = _metadata_from_tags($event->tags);
        if ($metadata{tombstoned}) {
            return _reject('unauthorized: an unclaimed group cannot be tombstoned before it has an operator');
        }
        if ($metadata{closed} || @{$metadata{ban_masks}}) {
            return _reject('unauthorized: an unclaimed group cannot be closed or banned before it has an operator');
        }
        return _accept();
    }

    return _authorize_operator_action($context, $state);
}

sub _authorization_context {
    my (%args) = @_;
    my $event  = $args{event};
    my $kind   = $event->kind;

    if (!$AUTHORITATIVE_CONTROL_KIND{$kind}) {
        return {control_event => 0};
    }

    my %tags     = _first_tag_values($event->tags);
    my $group_id = $tags{h};
    if (!(defined $group_id && !ref($group_id) && length($group_id))) {
        return _rejected_context('invalid: authoritative NIP-29 control events require one h tag');
    }

    return _delegated_context(%args, group_id => $group_id);
}

sub _delegated_context {
    my (%args) = @_;
    my $event  = $args{event};
    my %tags   = _first_tag_values($event->tags);

    my $actor_pubkey = $tags{overnet_actor};
    if (!_valid_pubkey($actor_pubkey)) {
        return _rejected_context('unauthorized: missing overnet_actor tag');
    }

    my $authority_id = $tags{overnet_authority};
    if (!_valid_pubkey($authority_id)) {
        return _rejected_context('unauthorized: missing overnet_authority tag');
    }

    if ($event->pubkey eq $actor_pubkey) {
        return _rejected_context('unauthorized: authority signer must differ from the effective actor');
    }

    if (  !defined($tags{overnet_sequence})
        || ref($tags{overnet_sequence})
        || $tags{overnet_sequence} !~ /\A[1-9][0-9]*\z/mxs) {
        return _rejected_context('invalid: delegated control requires a positive overnet_sequence');
    }

    return {
        control_event    => 1,
        relay            => $args{relay},
        relay_url        => $args{relay_url},
        grant_kind       => $args{grant_kind},
        snapshot_signers => $args{snapshot_signers},
        bootstrap_pubkey => $args{bootstrap_pubkey},
        grant_context    => $args{grant_context},
        now              => $args{now},
        event            => $event,
        kind             => $event->kind,
        group_id         => $args{group_id},
        actor_pubkey     => $actor_pubkey,
        authority_id     => $authority_id,
    };
}

# True for any event authorization reads, and so for any event that must never
# be evicted: the group events state is derived from, the snapshots, and the
# delegation grants control events are resolved against.
sub is_authoritative_kind {
    my ($kind, $grant_kind) = @_;
    return 1 if $GROUP_EVENT_KIND{$kind};
    return 1 if $GROUP_SNAPSHOT_KIND{$kind};
    return 1 if defined $grant_kind && $kind == $grant_kind;
    return 0;
}

# Bound how much non-authoritative traffic the relay keeps.
#
# An authority relay retained everything it ever accepted: a two-hour soak saw
# resident memory rise from 49MB to 124MB, linearly, with no plateau. Unbounded,
# the process grows until it is killed.
#
# Only content is evicted. Evicting an event authorization reads would silently
# destroy derived group state -- membership, operator rights, or the group's
# existence -- turning ordinary chat volume into an authority outage, which is
# precisely what tombstone-squat attacks try to manufacture. So the eviction
# queue only ever receives kinds is_authoritative_kind rejects, and eviction
# can therefore never change any authorization decision.
#
# The queue holds ids, not events, and evicts by id, so it stays O(1) per event
# and never walks the store.
sub _retain_content {
    my (%args) = @_;
    my $max = $args{max_content_events};
    return 0 if !defined $max;
    return 0 if is_authoritative_kind($args{event}->kind, $args{grant_kind});

    my $retained = $args{retained_content};
    push @{$retained}, $args{event}->id;

    # Retention runs only after successful admission and storage. Rejected and
    # duplicate publications must not evict accepted history.
    while (@{$retained} > $max) {
        my $evicted = shift @{$retained};
        if ($args{relay} && $args{relay}->store) {
            $args{relay}->store->delete_by_id($evicted);
        }
    }

    return 1;
}

sub _verify_delegation_grant {
    my ($context) = @_;
    my $grant = $context->{relay}->store->get_by_id($context->{authority_id});
    if (!$grant) {
        return 'unauthorized: delegation grant is not known to this relay';
    }
    my $validation = Overnet::Authority::Delegation->verify_delegated_action_grant(
        grant        => $grant,
        event        => $context->{event},
        actor_pubkey => $context->{actor_pubkey},
        relay_url    => $context->{relay_url},
        grant_kind   => $context->{grant_kind},
        now          => $context->{now},
        %{$context->{grant_context} || {}},
    );
    if (!$validation->{valid}) {
        return 'unauthorized: ' . $validation->{reason};
    }

    return;
}

sub _rejected_context {
    my ($reason) = @_;
    return {
        control_event => 1,
        rejection     => $reason,
    };
}

sub _accept {
    return (1, q{});
}

sub _reject {
    my ($reason) = @_;
    return (0, $reason);
}

sub _authorize_tombstoned_event {
    my ($context, $state) = @_;
    if ($context->{kind} == 9_002) {
        my %metadata = _metadata_from_tags($context->{event}->tags);
        if (!$metadata{tombstoned}) {
            if (_actor_has_operator_role($state, $context->{actor_pubkey})) {
                return _accept();
            }
            return _reject('unauthorized: actor is not a retained channel operator');
        }
    }

    return _reject('unauthorized: group is tombstoned');
}

sub _authorize_leave_request {
    my ($context, $state) = @_;
    if (
        $state->{members}{$context->{actor_pubkey}}
        || _actor_membership_state(
            relay            => $context->{relay},
            group_id         => $context->{group_id},
            snapshot_signers => $context->{snapshot_signers},
            actor            => $context->{actor_pubkey},
        )
    ) {
        return _accept();
    }

    return _reject('unauthorized: actor is not a group member');
}

sub _is_initial_operator_grant {
    my ($context, $state) = @_;
    if ($context->{kind} != 9_000) {
        return 0;
    }
    if (keys %{$state->{members} || {}}) {
        return 0;
    }

    my ($target_pubkey, $roles) = _target_and_roles_from_put_user($context->{event}->tags);
    return
           defined $target_pubkey
        && $target_pubkey eq $context->{actor_pubkey}
        && _has_role($roles, 'irc.operator');
}

sub _authorize_operator_action {
    my ($context, $state) = @_;
    if (_actor_has_operator_role($state, $context->{actor_pubkey})) {
        return _accept();
    }

    return _reject('unauthorized: actor is not a channel operator');
}

sub _actor_has_operator_role {
    my ($state, $actor_pubkey) = @_;
    my $member = $state->{members}{$actor_pubkey};
    return $member && _has_role($member->{roles}, 'irc.operator') ? 1 : 0;
}

sub _has_role {
    my ($roles, $role) = @_;
    for my $candidate (@{$roles || []}) {
        if ($candidate eq $role) {
            return 1;
        }
    }

    return 0;
}

sub _authorize_join_request {
    my (%args) = @_;
    my $event  = $args{event};
    my $actor  = $args{actor};
    my $state  = $args{state};

    if ($state->{members}{$actor}) {
        return _accept();
    }

    my %tags       = _first_tag_values($event->tags);
    my $actor_mask = $tags{overnet_irc_mask};
    my $has_bans   = @{$state->{ban_masks} || []}                                    ? 1 : 0;
    my $valid_mask = defined $actor_mask && !ref($actor_mask) && length($actor_mask) ? 1 : 0;
    if ($has_bans && !$valid_mask) {
        return _reject('unauthorized: join request must assert an IRC mask while bans are active');
    }
    if (_irc_mask_is_banned($state->{ban_masks}, $actor_mask)) {
        return _reject('unauthorized: actor is banned from the group');
    }

    if (!$state->{closed}) {
        return _accept();
    }

    my $code = $tags{code};
    if (!(defined $code && length($code))) {
        return _reject('unauthorized: closed groups require an invite code');
    }
    if (!exists $state->{invites}{$code}) {
        return _reject('unauthorized: invite code is not active');
    }

    my $invite = $state->{invites}{$code};
    if (defined $invite->{target_pubkey} && $invite->{target_pubkey} ne $actor) {
        return _reject('unauthorized: invite code targets a different pubkey');
    }

    return _accept();
}

sub _derive_group_state {
    my (%args) = @_;
    my $state = _new_group_state();

    for my $event (_group_events($args{relay}, $args{group_id}, $args{snapshot_signers})) {
        _apply_group_state_event($state, $event);
    }

    return {
        closed     => $state->{closed},
        ban_masks  => [@{$state->{ban_masks}}],
        members    => $state->{members},
        invites    => $state->{invites},
        tombstoned => $state->{tombstoned} ? 1 : 0,
    };
}

sub _new_group_state {
    return {
        closed     => 0,
        ban_masks  => [],
        members    => {},
        invites    => {},
        tombstoned => 0,
    };
}

sub _apply_group_state_event {
    my ($state, $event) = @_;
    my $kind = $event->kind;

    if ($kind == 39_000 || $kind == 9_002) {
        return _apply_group_metadata_event($state, $event);
    }
    if ($kind == 39_001) {
        return _apply_operator_snapshot_event($state, $event);
    }
    if ($kind == 39_002) {
        return _apply_member_snapshot_event($state, $event);
    }
    if ($kind == 9_000) {
        return _apply_put_user_event($state, $event);
    }
    if ($kind == 9_001) {
        return _apply_remove_user_event($state, $event);
    }
    if ($kind == 9_009) {
        return _apply_invite_event($state, $event);
    }
    if ($kind == 9_021) {
        return _apply_join_event($state, $event);
    }
    if ($kind == 9_022) {
        return _apply_leave_event($state, $event);
    }

    return 1;
}

sub _apply_group_metadata_event {
    my ($state, $event) = @_;
    my %metadata = _metadata_from_tags($event->tags);
    $state->{closed} = $metadata{closed} ? 1 : 0;

    # uncoverable branch true reason: _metadata_from_tags always returns an array reference for ban_masks
    $state->{ban_masks}  = [@{$metadata{ban_masks} || []}];
    $state->{tombstoned} = $metadata{tombstoned} ? 1 : 0;
    if ($state->{tombstoned}) {
        $state->{invites} = {};
    }

    return 1;
}

sub _apply_operator_snapshot_event {
    my ($state, $event) = @_;

    # uncoverable branch true reason: Net::Nostr::Event tags always default to an array reference
    for my $tag (@{$event->tags || []}) {
        my ($pubkey, $roles) = _member_tag_pubkey_and_roles($tag);
        if (!defined $pubkey) {
            next;
        }
        $state->{members}{$pubkey} = {
            pubkey => $pubkey,
            roles  => $roles,
        };
    }

    return 1;
}

sub _apply_member_snapshot_event {
    my ($state, $event) = @_;

    # uncoverable branch true reason: Net::Nostr::Event tags always default to an array reference
    for my $tag (@{$event->tags || []}) {
        my ($pubkey) = _member_tag_pubkey_and_roles($tag);
        if (!defined $pubkey) {
            next;
        }
        if (!exists $state->{members}{$pubkey}) {
            $state->{members}{$pubkey} = {
                pubkey => $pubkey,
                roles  => [],
            };
        }
    }

    return 1;
}

sub _apply_put_user_event {
    my ($state,         $event) = @_;
    my ($target_pubkey, $roles) = _target_and_roles_from_put_user($event->tags);
    if (defined $target_pubkey) {
        $state->{members}{$target_pubkey} = {
            pubkey => $target_pubkey,
            roles  => $roles,
        };
    }

    return 1;
}

sub _apply_remove_user_event {
    my ($state, $event) = @_;
    my $target_pubkey = _target_pubkey_from_tags($event->tags);
    if (defined $target_pubkey) {
        delete $state->{members}{$target_pubkey};
    }

    return 1;
}

sub _apply_invite_event {
    my ($state, $event)         = @_;
    my ($code,  $target_pubkey) = _invite_from_tags($event->tags);
    if (defined $code) {
        $state->{invites}{$code} = {
            code => $code,
            (defined $target_pubkey ? (target_pubkey => $target_pubkey) : ()),
        };
    }

    return 1;
}

sub _apply_join_event {
    my ($state, $event) = @_;
    my %tags   = _first_tag_values($event->tags);
    my $joiner = $tags{overnet_actor};
    if (!_valid_pubkey($joiner)) {
        return 1;
    }
    if (!$state->{closed}) {
        _add_default_member($state, $joiner);
        return 1;
    }

    my $code = $tags{code};
    if (!(defined $code && exists $state->{invites}{$code})) {
        return 1;
    }

    my $invite = $state->{invites}{$code};
    if (defined $invite->{target_pubkey} && $invite->{target_pubkey} ne $joiner) {
        return 1;
    }

    _add_default_member($state, $joiner);
    delete $state->{invites}{$code};
    return 1;
}

sub _apply_leave_event {
    my ($state, $event) = @_;
    my %tags   = _first_tag_values($event->tags);
    my $leaver = $tags{overnet_actor};
    if (_valid_pubkey($leaver)) {
        delete $state->{members}{$leaver};
    }

    return 1;
}

sub _add_default_member {
    my ($state, $pubkey) = @_;
    if (!exists $state->{members}{$pubkey}) {
        $state->{members}{$pubkey} = {
            pubkey => $pubkey,
            roles  => [],
        };
    }

    return 1;
}

sub _member_tag_pubkey_and_roles {
    my ($tag) = @_;
    if (!(ref($tag) eq 'ARRAY' && @{$tag} >= 1 && ($tag->[0] || q{}) eq 'p')) {
        return;
    }
    if (!_valid_pubkey($tag->[1])) {
        return;
    }

    return ($tag->[1], [@{$tag}[2 .. $#{$tag}]]);
}

sub _actor_membership_state {
    my (%args) = @_;
    if (!_valid_pubkey($args{actor})) {
        return 0;
    }

    my $state = {
        actor      => $args{actor},
        closed     => 0,
        member     => 0,
        invites    => {},
        tombstoned => 0,
    };

    for my $event (_group_events($args{relay}, $args{group_id}, $args{snapshot_signers})) {
        _apply_actor_membership_event($state, $event);
    }

    if ($state->{tombstoned}) {
        return 0;
    }
    return $state->{member};
}

sub _apply_actor_membership_event {
    my ($state, $event) = @_;
    my $kind = $event->kind;

    if ($kind == 39_000 || $kind == 9_002) {
        return _apply_actor_metadata_event($state, $event);
    }
    if ($kind == 39_002) {
        return _apply_actor_snapshot_event($state, $event);
    }
    if ($kind == 9_009) {
        return _apply_actor_invite_event($state, $event);
    }
    if ($kind == 9_000) {
        return _apply_actor_put_user_event($state, $event);
    }
    if ($kind == 9_001) {
        return _apply_actor_remove_user_event($state, $event);
    }
    if ($kind == 9_021) {
        return _apply_actor_join_event($state, $event);
    }
    if ($kind == 9_022) {
        return _apply_actor_leave_event($state, $event);
    }

    return 1;
}

sub _apply_actor_metadata_event {
    my ($state, $event) = @_;
    my %metadata = _metadata_from_tags($event->tags);
    $state->{closed}     = $metadata{closed}     ? 1 : 0;
    $state->{tombstoned} = $metadata{tombstoned} ? 1 : 0;
    if ($state->{tombstoned}) {
        $state->{invites} = {};
    }

    return 1;
}

sub _apply_actor_snapshot_event {
    my ($state, $event) = @_;
    my $member_info = Net::Nostr::Group->members_from_event($event);

    # uncoverable branch true reason: Net::Nostr::Group always returns an array reference for members
    my %snapshot = map { $_ => 1 } @{$member_info->{members} || []};
    $state->{member} = $snapshot{$state->{actor}} ? 1 : 0;
    return 1;
}

sub _apply_actor_invite_event {
    my ($state, $event)         = @_;
    my ($code,  $target_pubkey) = _invite_from_tags($event->tags);
    if (defined $code) {
        $state->{invites}{$code} = {(defined $target_pubkey ? (target_pubkey => $target_pubkey) : ()),};
    }

    return 1;
}

sub _apply_actor_put_user_event {
    my ($state, $event) = @_;
    my ($target_pubkey) = _target_and_roles_from_put_user($event->tags);
    if (defined $target_pubkey && $target_pubkey eq $state->{actor}) {
        $state->{member} = 1;
    }

    return 1;
}

sub _apply_actor_remove_user_event {
    my ($state, $event) = @_;
    my $target_pubkey = _target_pubkey_from_tags($event->tags);
    if (defined $target_pubkey && $target_pubkey eq $state->{actor}) {
        $state->{member} = 0;
    }

    return 1;
}

sub _apply_actor_join_event {
    my ($state, $event) = @_;
    my %tags = _first_tag_values($event->tags);
    if (!(defined $tags{overnet_actor} && $tags{overnet_actor} eq $state->{actor})) {
        return 1;
    }
    if (!$state->{closed}) {
        $state->{member} = 1;
        return 1;
    }

    my $code = $tags{code};
    if (!(defined $code && exists $state->{invites}{$code})) {
        return 1;
    }

    my $invite = $state->{invites}{$code};
    if (defined $invite->{target_pubkey} && $invite->{target_pubkey} ne $state->{actor}) {
        return 1;
    }

    $state->{member} = 1;
    delete $state->{invites}{$code};
    return 1;
}

sub _apply_actor_leave_event {
    my ($state, $event) = @_;
    my %tags = _first_tag_values($event->tags);
    if (defined $tags{overnet_actor} && $tags{overnet_actor} eq $state->{actor}) {
        $state->{member} = 0;
    }

    return 1;
}

sub _group_events {
    my ($relay, $group_id, $snapshot_signers) = @_;
    my $verified = ($relay->{verified_assignment} || {})->{$group_id};
    my (@events, %snapshot_ids);

    for my $event (_group_event_candidates($relay->store, $group_id)) {
        my $signers = $snapshot_signers;
        if ($verified && $GROUP_SNAPSHOT_KIND{$event->kind}) {

            # A delegated signer in one assignment may be a snapshot signer
            # in another. Preserve the original classification during replay.
            my $receipt = $relay->store->acceptance_for($event->id);
            next if !$receipt || !defined $receipt->{assignment_id};
            my $key = $verified->{signers}{$receipt->{assignment_id}} or next;
            $signers = {$key => 1};
        }
        next if !_event_belongs_to_group($event, $group_id, $signers);
        push @events, $event;
        if ($event->kind == 39_000 && ($signers || {})->{$event->pubkey}) {
            $snapshot_ids{$event->id} = 1;
        }
    }

    return @{Overnet::Authority::HostedChannel::ordered_events(\@events, snapshot_ids => \%snapshot_ids)};
}

# The events worth asking _event_belongs_to_group about for this group.
#
# Walking every stored event made the cost of authorizing a single control event
# grow with the relay's entire history, not with the group's: a two-hour soak saw
# per-event latency climb from 37ms to over a second, tracking total store size
# (R^2 = 0.97), while throughput fell 85%. Group membership only ever depends on
# the group's own events, so the whole history never needed walking.
#
# The narrowing is safe because _event_belongs_to_group can only accept an event
# whose FIRST `h` (control kinds) or `d` (snapshot kinds) value is the group id,
# and the store's tag index holds every event carrying that tag at any position.
# The candidate set is therefore a superset of what can be accepted, and the
# predicate below is unchanged -- so an event the full scan would have accepted
# cannot be missed, and one it would have rejected still is. In particular the
# `h`/`d` binding stays with the predicate: this must never pre-filter by the
# other kind's tag, or an event authorized against one group could be folded
# into another group's derived state.
#
# Stores that keep no tag index -- including the bare doubles the derivation
# tests use -- still get the full scan.
sub _group_event_candidates {
    my ($store, $group_id) = @_;

    if (blessed($store) && $store->isa('Overnet::Relay::Store::SQLite')) {
        my %candidate_kinds = (%GROUP_EVENT_KIND, %GROUP_SNAPSHOT_KIND);
        my @candidates;
        my %seen;
        for my $binding_tag (qw(h d)) {
            my $next = $store->history_cursor(
                Net::Nostr::Filter->new(
                    kinds           => [sort { $a <=> $b } keys %candidate_kinds],
                    "#$binding_tag" => [$group_id],
                )
            );
            while (my $event = $next->()) {
                if (!$seen{$event->id}++) { push @candidates, $event; }
            }
        }
        return @candidates;
    }
    my $indexed =
           blessed($store)
        && $store->isa('Net::Nostr::RelayStore')
        && ref($store->{_by_tag}) eq 'HASH';
    if (!$indexed) {
        return @{$store->all_events || []};
    }

    my @candidates;
    my %seen;
    for my $binding_tag (qw(h d)) {
        my $bucket = $store->{_by_tag}{"$binding_tag:$group_id"};
        next if ref $bucket ne 'HASH';
        for my $id (keys %{$bucket}) {
            next if $seen{$id}++;
            push @candidates, $bucket->{$id};
        }
    }

    return @candidates;
}

sub _event_belongs_to_group {
    my ($event, $group_id, $snapshot_signers) = @_;
    if (!$GROUP_EVENT_KIND{$event->kind}) {
        return 0;
    }
    if ($GROUP_SNAPSHOT_KIND{$event->kind} && !($snapshot_signers || {})->{$event->pubkey}) {
        if ($event->kind != 39_000) {
            return 0;
        }
        if (!_event_has_delegation_shape($event)) {
            return 0;
        }
    }

    # Bind the event to a group by the SAME tag its authorization used: snapshot
    # events (39xxx) are authorized and addressed by their `d` tag, control events
    # (9xxx) by their `h` tag. Matching the other tag too would let an event
    # authorized against one group (say an empty group an attacker bootstraps for
    # free) be folded into a different, established group's derived state, escaping
    # that group's authorization entirely.
    my %tags        = _first_tag_values($event->tags);
    my $binding_tag = $GROUP_SNAPSHOT_KIND{$event->kind} ? 'd' : 'h';
    return defined $tags{$binding_tag} && $tags{$binding_tag} eq $group_id ? 1 : 0;
}

sub _event_has_delegation_shape {
    my ($event) = @_;
    my %tags = _first_tag_values($event->tags);
    return
           _valid_pubkey($tags{overnet_actor})
        && _valid_pubkey($tags{overnet_authority})
        && $event->pubkey ne $tags{overnet_actor} ? 1 : 0;
}

sub _metadata_from_tags {
    my ($tags) = @_;
    my %metadata = (
        closed     => 0,
        ban_masks  => [],
        tombstoned => 0,
    );

    for my $tag (@{$tags || []}) {
        if (!(ref($tag) eq 'ARRAY' && @{$tag} >= 1)) {
            next;
        }
        my $tag_name = $tag->[0] || q{};
        if ($tag_name eq 'closed') {
            $metadata{closed} = 1;
        }
        if ($tag_name eq 'open') {
            $metadata{closed} = 0;
        }
        if ($tag_name eq 'status' && @{$tag} >= 2 && ($tag->[1] || q{}) eq 'tombstoned') {
            $metadata{tombstoned} = 1;
        }
        if ($tag_name eq 'ban' && @{$tag} >= 2) {
            push @{$metadata{ban_masks}}, $tag->[1];
        }
    }

    $metadata{ban_masks} = _unique_non_empty_strings($metadata{ban_masks});
    return %metadata;
}

sub _unique_non_empty_strings {
    my ($values) = @_;
    my %seen;
    my @unique;
    for my $value (@{$values || []}) {
        if (!(defined $value && !ref($value) && length($value))) {
            next;
        }
        if ($seen{$value}++) {
            next;
        }
        push @unique, $value;
    }

    return [sort @unique];
}

sub _irc_mask_is_banned {
    my ($ban_masks, $actor_mask) = @_;
    if (!(defined $actor_mask && !ref($actor_mask) && length($actor_mask))) {
        return 0;
    }

    for my $ban_mask (@{$ban_masks || []}) {
        if (!(defined $ban_mask && !ref($ban_mask) && length($ban_mask))) {
            next;
        }
        if (
            Overnet::Authority::HostedChannel::irc_mask_matches(
                mask  => $ban_mask,
                value => $actor_mask,
            )
        ) {
            return 1;
        }
    }

    return 0;
}

sub _target_and_roles_from_put_user {
    my ($tags) = @_;

    for my $tag (@{$tags || []}) {
        if (!(ref($tag) eq 'ARRAY' && @{$tag} >= 1 && ($tag->[0] || q{}) eq 'p')) {
            next;
        }
        my $pubkey = $tag->[1];
        if (!_valid_pubkey($pubkey)) {
            next;
        }
        return ($pubkey, [@{$tag}[2 .. $#{$tag}]]);
    }

    return (undef, []);
}

sub _target_pubkey_from_tags {
    my ($tags) = @_;

    for my $tag (@{$tags || []}) {
        if (!(ref($tag) eq 'ARRAY' && @{$tag} >= 1 && ($tag->[0] || q{}) eq 'p')) {
            next;
        }
        return $tag->[1];
    }

    return;
}

sub _invite_from_tags {
    my ($tags) = @_;
    my $code;
    my $target_pubkey;

    for my $tag (@{$tags || []}) {
        if (!(ref($tag) eq 'ARRAY' && @{$tag} >= 1)) {
            next;
        }
        my $tag_name = $tag->[0] || q{};
        if (!defined($code) && $tag_name eq 'code') {
            $code = $tag->[1];
        }
        if (!defined($target_pubkey) && $tag_name eq 'p') {
            $target_pubkey = $tag->[1];
        }
    }

    return ($code, $target_pubkey);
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

sub _valid_pubkey {
    my ($pubkey) = @_;
    return defined $pubkey && !ref($pubkey) && $pubkey =~ /\A[0-9a-f]{64}\z/mxs ? 1 : 0;
}

1;

=head1 NAME

Overnet::Authority::HostedChannel::Relay - Authoritative hosted-channel relay builder

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  my $relay = build_authoritative_relay(
    relay_url        => 'ws://127.0.0.1:7777',
    grant_kind       => 14142,
    snapshot_pubkeys => ['0f' x 32],
  );

=head1 DESCRIPTION

Builds a relay with NIP-29 hosted-channel authorization rules for Overnet IRC
authority operation.

Control events (kinds 9000, 9001, 9002, 9009, 9021, and 9022) are accepted
only when their C<overnet_authority> tag resolves to a delegation grant event
stored at this relay that has the configured grant kind, is signed by the
event's C<overnet_actor> pubkey, delegates to the event's signing pubkey, is
bound to this relay's URL, carries C<server> and C<session> tags, and is
unexpired at both the control event's C<created_at> and the relay's current
time for a new write.

Group snapshot events of kinds 39001, 39002, and 39003 are accepted, and
folded into derived authoritative group state, only when signed by one of the
configured C<snapshot_pubkeys>. Kind 39000 group metadata is additionally
accepted as a delegated authoritative write under the same grant verification
as control events, when the effective actor is a current channel operator or
the bound group has no durable members yet (the hosted-channel creation
bootstrap); delegated 39000 events are rejected for tombstoned groups. When
no snapshot identity is configured, snapshot-kind events without a verified
delegation are rejected.

The C<overnet_irc_mask> tag on a C<9021> join request is asserted by the
publisher, so relay-side C<+b> mask-ban enforcement is best-effort: this relay
cannot observe the joining client's real IRC mask. To close the trivial
evasion of simply omitting the mask, a join request to a group that has any
active ban mask is rejected unless it carries a well-formed non-empty
C<overnet_irc_mask>. The authoritative, non-evadable exclusion mechanism
remains C<9001> pubkey removal on a C<closed> channel.

=head1 SUBROUTINES/METHODS

=head2 is_authoritative_kind

Returns whether the kind belongs to hosted-channel authority history.

=head2 build_authoritative_relay

Creates a relay configured with hosted-channel authorization hooks. Accepts
C<relay_url>, C<grant_kind>, optional C<store> or C<store_file>, and optional
C<snapshot_pubkeys> (an array reference of 64-character lowercase hex pubkeys
allowed to sign authoritative group snapshots).

Set C<max_content_events> to a positive integer to evict older ordinary
content after a publication exceeds that limit. The default keeps all
content. Either way, grants, controls and snapshots are retained separately.
Use a store without automatic eviction.

For a dedicated named authority, set exactly one snapshot key and pass
C<naming> with trusted C<resolve> and C<activation_for> callbacks. The first
receives a group ID and supplies the current result from
L<Overnet::Core::Naming::Verifier> only for a provisioned group whose final
history and access rules the host has verified. The second receives the group
ID and grant ID and looks up live session state from
L<Overnet::Authority::Delegation>. Never use a client claim or a stored
grant as an activation. Reuse of proof or grant past expiry is denied.

The host must maintain its clock bound, own the store exclusively and verify
complete recovery before serving it. Stop the relay before importing history.
On first write per assignment or restart the relay rechecks retained group
events against the original assignments. The local receipts do not prove
completeness. A named store cannot be reopened as a static authority.

=head1 DIAGNOSTICS

Invalid constructor arguments are reported with C<croak>. Unauthorized events
return Nostr relay rejection reasons.

=head1 CONFIGURATION AND ENVIRONMENT

The caller supplies the relay URL, grant kind, and optional store.

=head1 DEPENDENCIES

Requires L<Net::Nostr::Group>, L<Net::Nostr::Relay>, and Overnet relay modules.

=head1 INCOMPATIBILITIES

None known.

=head1 BUGS AND LIMITATIONS

Report issues at L<https://github.com/overnet-project/overnet-perl/issues>.

=head1 AUTHOR

Nicholas B. Hubbard C<< <nicholashubbard@posteo.net> >>

=head1 LICENSE AND COPYRIGHT

This software is distributed under the GNU General Public License, version 3.

=cut
