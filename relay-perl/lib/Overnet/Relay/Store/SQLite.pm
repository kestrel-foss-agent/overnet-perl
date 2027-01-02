package Overnet::Relay::Store::SQLite;

use strictures 2;
use Moo;
use Carp       qw(croak);
use English    qw(-no_match_vars);
use File::Temp ();
use Net::Nostr::Filter;
use Net::Nostr::RelayStore::SQLite 0.001000;
use Overnet::Relay::Store ();

our $VERSION = '0.001';

has events => (is => 'ro', reader => '_events');

no Moo;

sub BUILDARGS {
    my ($class, @args) = @_;
    my %args = _constructor_args_hash(@args);
    if (!defined $args{database} || ref($args{database}) || !length($args{database})) {
        croak 'database is required';
    }
    if (keys(%args) != 1) {
        croak 'unexpected SQLite store option';
    }
    croak 'SQLite database requires a persistent filename' if $args{database} eq ':memory:';
    my $old_mask = umask 0077;
    my $events   = eval { Net::Nostr::RelayStore::SQLite->new(database => $args{database}) };
    my $error    = $EVAL_ERROR;
    umask $old_mask;
    croak $error if !$events;

    # The relay runs DBI synchronously on its event loop. A locked database
    # should fail a publication promptly rather than pause the relay for 30s.
    $events->dbh->sqlite_busy_timeout(100);
    $events->deploy_schema;
    return {events => $events};
}

sub _constructor_args_hash {
    my (@args) = @_;
    return %{$args[0]} if @args == 1 && ref($args[0]) eq 'HASH';
    return @args       if @args % 2 == 0;
    croak 'constructor arguments must be a hash or hash reference';
}

sub BUILD {
    my ($self) = @_;
    $self->_deploy_schema;
    return;
}

sub _db {
    my ($self) = @_;
    croak 'SQLite storage is unavailable; reopen the relay' if $self->{unavailable};
    return $self->{events}->dbh;
}

sub _event_store {
    my ($self) = @_;
    $self->_db;
    return $self->{events};
}

sub _deploy_schema {
    my ($self) = @_;
    my $db = $self->_db;
    $self->with_transaction(
        sub {
            if (!$db->selectrow_array(q{SELECT 1 FROM sqlite_master WHERE name = 'overnet_schema'})) {
                croak 'SQLite storage already contains events without Overnet evidence schema'
                    if $self->event_count;
                $db->do('CREATE TABLE overnet_schema (version INTEGER NOT NULL)');
                $db->do('INSERT INTO overnet_schema (version) VALUES (1)');
                $db->do(
                    join q{ },
                    'CREATE TABLE overnet_acceptance (event_id TEXT NOT NULL PRIMARY KEY,',
                    q{accepted_at INTEGER NOT NULL CHECK(typeof(accepted_at) = 'integer'), assignment_id TEXT)}
                );
                $db->do(
'CREATE INDEX overnet_named_acceptance ON overnet_acceptance (assignment_id) WHERE assignment_id IS NOT NULL'
                );
                $db->do(
                    join q{ },
                    'CREATE TABLE overnet_discarded_state (object_key TEXT NOT NULL PRIMARY KEY,',
                    'id TEXT NOT NULL, created_at INTEGER NOT NULL)'
                );
                $db->do('CREATE TABLE overnet_discarded_removal (event_id TEXT NOT NULL PRIMARY KEY)');
                $db->do(
                    'CREATE TABLE overnet_content_order (position INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE)');
            }
            my $versions = $db->selectcol_arrayref('SELECT version FROM overnet_schema');
            if (!(@{$versions} == 1 && $versions->[0] eq '1')) { croak 'unsupported Overnet SQLite schema version'; }
            $db->do('SELECT event_id, accepted_at, assignment_id FROM overnet_acceptance LIMIT 0');
            $db->do('SELECT object_key, id, created_at FROM overnet_discarded_state LIMIT 0');
            $db->do('SELECT event_id FROM overnet_discarded_removal LIMIT 0');
            $db->do('SELECT position, event_id FROM overnet_content_order LIMIT 0');
            return 1;
        }
    );
    return;
}

sub with_transaction {
    my ($self, $code) = @_;
    if (ref($code) ne 'CODE') { croak 'transaction callback must be a code reference'; }
    croak 'nested transactions are not supported' if $self->{writing};
    my $db = $self->_db;
    local $self->{writing} = 1;        ## no critic (Variables::ProhibitLocalVars) -- Restore transaction scope on exceptions.
    local $self->{failed}  = undef;    ## no critic (Variables::ProhibitLocalVars) -- Poison the transaction on a caught write error.
    my $completed = 0;
    my $want      = wantarray;
    my ($result, @result);
    my $ok = eval {
        $self->{events}->with_transaction(
            sub {
                if    (!defined $want) { $code->(); }
                elsif ($want)          { @result = $code->(); }
                else                   { $result = $code->(); }
                croak $self->{failed} if defined $self->{failed};
                $completed = 1;
                return;
            }
        );
        1;
    };
    if (!$ok) {
        my $error = $EVAL_ERROR;

        # If the callback completed but commit failed, do not assume the
        # database rolled back. An uncertain outcome requires reopening.
        if ($completed || !$db->{Active} || !$db->{AutoCommit} || !$db->sqlite_get_autocommit) {
            $self->{unavailable} = 1;
        }
        croak $error;
    }
    return $want ? @result : $result;
}

sub _write {
    my ($self, $code) = @_;
    return scalar $self->with_transaction($code) if !$self->{writing};
    my $result;
    if (!eval { $result = $code->(); 1 }) {
        $self->{failed} = $EVAL_ERROR;
        croak $self->{failed};
    }
    return $result;
}

sub event_count      { my ($self) = @_; return $self->_event_store->event_count; }
sub get_by_id        { my ($self, @args) = @_; return $self->_event_store->get_by_id(@args); }
sub find_replaceable { my ($self, @args) = @_; return $self->_event_store->find_replaceable(@args); }
sub find_addressable { my ($self, @args) = @_; return $self->_event_store->find_addressable(@args); }
sub query            { my ($self, @args) = @_; return $self->_event_store->query(@args); }
sub query_cursor     { my ($self, @args) = @_; return $self->_event_store->query_cursor(@args); }
sub history_cursor   { my ($self, @args) = @_; return $self->_event_store->history_cursor(@args); }
sub count            { my ($self, @args) = @_; return $self->_event_store->count(@args); }
sub all_events       { my ($self) = @_; return $self->_event_store->all_events; }

sub store {
    my ($self, $event, $accepted_at, $assignment_id) = @_;
    Overnet::Relay::Store::check_acceptance($self, $accepted_at, $assignment_id);
    return $self->_write(
        sub {
            return 0 if !$self->_event_store->store($event);
            if (defined $accepted_at) {
                my $rows = $self->_db->do(
                    'INSERT INTO overnet_acceptance (event_id, accepted_at, assignment_id) VALUES (?, ?, ?)',
                    undef, $event->id, $accepted_at, $assignment_id);
                croak 'acceptance receipt insert failed' if $rows != 1;
            }
            return 1;
        }
    );
}

sub acceptance_for {
    my ($self, $id) = @_;
    my $receipt = $self->_db->selectrow_hashref(
        'SELECT event_id, accepted_at, assignment_id FROM overnet_acceptance WHERE event_id = ?',
        undef, $id);
    if ($receipt && !defined $receipt->{assignment_id}) { delete $receipt->{assignment_id}; }
    return $receipt;
}

sub has_named_receipts {
    my ($self) = @_;
    return $self->_db->selectrow_array('SELECT 1 FROM overnet_acceptance WHERE assignment_id IS NOT NULL LIMIT 1')
        ? 1
        : 0;
}

sub object_key {
    my ($self, @parts) = @_;
    return Overnet::Relay::Store::object_key($self, @parts);
}

sub discarded_state {
    my ($self, @parts) = @_;
    return $self->_db->selectrow_hashref('SELECT id, created_at FROM overnet_discarded_state WHERE object_key = ?',
        undef, $self->object_key(@parts));
}

sub discarded_removal {
    my ($self, $id) = @_;
    return $self->_db->selectrow_array('SELECT 1 FROM overnet_discarded_removal WHERE event_id = ?', undef, $id);
}

sub delete_by_id {
    my ($self, $id) = @_;
    return $self->_write(
        sub {
            my $event = $self->_event_store->delete_by_id($id) or return;
            my $db    = $self->_db;
            $db->do('DELETE FROM overnet_acceptance WHERE event_id = ?',    undef, $id);
            $db->do('DELETE FROM overnet_content_order WHERE event_id = ?', undef, $id);
            my %tags = map { @{$_} >= 2 ? ($_->[0] => $_->[1]) : () } @{$event->tags};
            if ($event->kind == 37_800) {
                my $key = $self->object_key($tags{overnet_ot}, $tags{overnet_oid}, $event->pubkey);
                $db->do(
                    join(q{ },
                        'INSERT INTO overnet_discarded_state (object_key, id, created_at) VALUES (?, ?, ?)',
                        'ON CONFLICT(object_key) DO UPDATE SET id = excluded.id, created_at = excluded.created_at',
                        'WHERE excluded.created_at > overnet_discarded_state.created_at',
'OR (excluded.created_at = overnet_discarded_state.created_at AND excluded.id < overnet_discarded_state.id)'
                    ),
                    undef, $key, $id,
                    $event->created_at
                );
            } elsif ($event->kind == 7801 && defined $tags{e}) {
                $db->do('INSERT INTO overnet_discarded_removal (event_id) VALUES (?) ON CONFLICT DO NOTHING',
                    undef, $tags{e});
            }
            return $event;
        }
    );
}

sub replace_event {
    my ($self, $old_id, $event, $accepted_at) = @_;
    Overnet::Relay::Store::check_acceptance($self, $accepted_at);
    return $self->_write(
        sub {
            return 0 if !defined $old_id || ref $old_id || $self->get_by_id($event->id);
            my $old = $self->get_by_id($old_id);
            return 0 if !$old || $old->kind != $event->kind || $old->pubkey ne $event->pubkey;
            if ($event->is_addressable) {
                return 0 if $old->d_tag ne $event->d_tag;
            } elsif (!$event->is_replaceable) {
                return 0;
            }
            $self->delete_by_id($old_id)       or croak 'replacement delete failed';
            $self->store($event, $accepted_at) or croak 'replacement insert failed';
            return 1;
        }
    );
}

sub delete_matching {
    my ($self, $pubkey, $ids, $addresses, $before) = @_;
    return $self->_write(
        sub {
            my $count = 0;
            for my $id (@{$ids}) {
                my $event = $self->get_by_id($id);
                next if !$event || $event->pubkey ne $pubkey || $event->kind == 5;
                $self->delete_by_id($id) or croak 'event deletion failed';
                $count++;
            }
            for my $address (@{$addresses}) {
                next if !defined $address || ref($address);
                my ($kind, $d) = $address =~ /\A(0|[1-9][0-9]{0,4}):\Q$pubkey\E:(.*)\z/mxs;
                next if !defined $kind;
                next if $kind > 65_535;
                my $next = $self->history_cursor(
                    Net::Nostr::Filter->new(
                        authors => [$pubkey],
                        kinds   => [$kind],
                        until   => $before,
                        (length($d) ? ('#d' => [$d]) : ())
                    )
                );
                my @matched;
                while (my $event = $next->()) {
                    next if !$event->is_replaceable && !$event->is_addressable;
                    next if ($event->is_addressable ? $event->d_tag : q{}) ne $d;
                    push @matched, $event->id;
                }
                undef $next;
                for my $id (@matched) {
                    $self->delete_by_id($id) or croak 'coordinate deletion failed';
                    $count++;
                }
            }
            return $count;
        }
    );
}

# Reconstruct the opt-in retention queue using the existing restart order,
# without loading all retained events into memory.
sub configure_content_retention {
    my ($self, $max, $is_authoritative) = @_;
    return $self->_write(
        sub {
            my $db = $self->_db;
            $db->do('DELETE FROM overnet_content_order');
            return 1 if !defined $max;

            # The upstream cursor deliberately detects even writes to unrelated
            # tables on its connection. Spool only ordinary IDs, then rebuild
            # the order after the scan finishes, without an unbounded Perl array.
            my $spool = File::Temp->new(TMPDIR => 1);
            my $next  = $self->history_cursor(Net::Nostr::Filter->new);
            while (my $event = $next->()) {
                next if $is_authoritative->($event);
                print {$spool} $event->id, "\n" or croak 'cannot spool retained content';
            }
            undef $next;
            seek $spool, 0, 0 or croak 'cannot rewind retained content';
            my $position = 0;
            while (my $id = <$spool>) {
                chomp $id;
                $db->do('INSERT INTO overnet_content_order (position, event_id) VALUES (?, ?)',
                    undef, --$position, $id);
            }
            close $spool or croak 'cannot close retained content spool';
            return 1;
        }
    );
}

sub retain_content {
    my ($self, $event, $max) = @_;
    return 1 if !defined $max;
    return $self->_write(
        sub {
            my $db = $self->_db;
            $db->do('INSERT INTO overnet_content_order (event_id) VALUES (?)', undef, $event->id);
            my $evicted = $db->selectcol_arrayref(
                'SELECT event_id FROM overnet_content_order ORDER BY position DESC LIMIT -1 OFFSET ?',
                undef, $max);
            for my $id (@{$evicted}) {
                $self->delete_by_id($id) or croak 'content retention deletion failed';
            }
            return 1;
        }
    );
}

sub clear {
    my ($self) = @_;
    return $self->_write(
        sub {
            $self->_event_store->clear or croak 'event clear failed';
            my $db = $self->_db;
            for my $table (
                qw(overnet_acceptance overnet_discarded_state overnet_discarded_removal overnet_content_order)) {
                $db->do("DELETE FROM $table");
            }
            return 1;
        }
    );
}

1;

=head1 NAME

Overnet::Relay::Store::SQLite - Durable SQLite event and admission storage

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  my $store = Overnet::Relay::Store::SQLite->new(database => 'relay.sqlite');

=head1 DESCRIPTION

Composes Net::Nostr's SQLite event store with local Overnet-owned evidence
tables on the same connection. All related writes share one transaction.
No implicit event eviction or legacy log migration is performed.

=head1 SUBROUTINES/METHODS

=head2 new

Opens the database, deploys both schemas and sets a bounded writer busy wait.

=head2 BUILDARGS

Validates constructor options and opens the owned event store.

=head2 BUILD

Deploys Overnet evidence schema.

=head2 with_transaction

Executes a synchronous callback in one transaction. Exceptions roll back;
a normal false return commits. Nested transactions are not supported.

=head2 store

Inserts an exact event and optional admission evidence.

=head2 acceptance_for

Returns preserved local admission evidence for the event.

=head2 has_named_receipts

Reports whether the store contains named admission evidence.

=head2 delete_by_id

Deletes the event and receipt while recording relevant discard evidence.

=head2 replace_event

Replaces an explicit version atomically, preserving discarded-state evidence.

=head2 delete_matching

Deletes matching event IDs and retained coordinate versions.

=head2 discarded_state

Returns the newest discarded state marker.

=head2 discarded_removal

Reports whether removal evidence was discarded.

=head2 object_key

Encodes an exact object tuple.

=head2 configure_content_retention

Rebuilds the optional ordinary-content retention order from retained history.

=head2 retain_content

Tracks a retained ordinary-content event and evicts excess older content atomically.

=head2 clear

Clears events and Overnet evidence without affecting unrelated tables.

=head2 event_count

Returns the number of retained events.

=head2 get_by_id

Looks up an exact retained event.

=head2 find_replaceable

Looks up the latest replaceable event.

=head2 find_addressable

Looks up the latest addressable event.

=head2 query

Returns matching publicly queryable events.

=head2 query_cursor

Returns a bounded cursor excluding expired events.

=head2 history_cursor

Returns a bounded cursor over retained history, including expired events.

=head2 count

Counts publicly queryable matches.

=head2 all_events

Returns all retained events; prefer bounded cursors for large stores.

=head1 DIAGNOSTICS

Database exceptions propagate to the caller. An uncertain transaction outcome
makes the store unavailable until reopened.

=head1 CONFIGURATION AND ENVIRONMENT

Requires a writable SQLite database path and DBI driver.

=head1 DEPENDENCIES

Net::Nostr::RelayStore::SQLite and Overnet::Relay::Store.

=head1 INCOMPATIBILITIES

The SQLite database is not the legacy append log.

=head1 BUGS AND LIMITATIONS

One synchronous writer; the busy wait is limited to 100 milliseconds.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the repository LICENSE file.

=cut
