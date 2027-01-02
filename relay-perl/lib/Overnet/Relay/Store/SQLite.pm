package Overnet::Relay::Store::SQLite;

use strictures 2;
use Moo;
use Carp    qw(croak);
use English qw(-no_match_vars);
use Net::Nostr::RelayStore::SQLite 0.001000;
extends 'Overnet::Relay::Store::SQL';

our $VERSION = '0.001';

no Moo;

sub BUILDARGS {
    my ($class, @args) = @_;
    my %args = $class->_constructor_args_hash(@args);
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

sub _storage_name { return 'SQLite'; }

sub _schema_exists {
    my ($self, $db) = @_;
    return $db->selectrow_array(q{SELECT 1 FROM sqlite_master WHERE name = 'overnet_schema'});
}

sub _schema_types {
    return (q{INTEGER NOT NULL CHECK(typeof(accepted_at) = 'integer')}, 'INTEGER PRIMARY KEY', 'TEXT', 'INTEGER');
}

sub _transaction_idle {
    my ($self, $db) = @_;
    return $db->{Active} && $db->{AutoCommit} && $db->sqlite_get_autocommit;
}

sub _retention_offset_sql {
    return 'SELECT event_id FROM overnet_content_order ORDER BY position DESC LIMIT -1 OFFSET ?';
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

See L<Overnet::Relay::Store::SQL> for the shared storage methods.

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
