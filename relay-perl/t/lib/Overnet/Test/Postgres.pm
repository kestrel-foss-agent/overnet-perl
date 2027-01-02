package Overnet::Test::Postgres;

use strictures 2;
use Carp     qw(croak);
use DBI      ();
use English  qw(-no_match_vars);
use Exporter qw(import);

our @EXPORT_OK = qw(with_schema);

my $serial = 0;

sub with_schema {
    my ($code) = @_;
    my $dsn    = $ENV{OVERNET_TEST_POSTGRES_DSN} or croak 'test PostgreSQL DSN is required';
    my $db     = DBI->connect($dsn, undef, undef, {RaiseError => 1, PrintError => 0});
    my $schema = join '_', 'overnet_test', $PROCESS_ID, ++$serial;
    $db->do('CREATE SCHEMA ' . $db->quote_identifier($schema));
    my $ok = eval {
        local $ENV{PGOPTIONS} = "-c search_path=$schema";
        $code->($dsn);
        1;
    };
    my $error = $EVAL_ERROR;
    $db->do('SET client_min_messages TO WARNING');
    $db->do('DROP SCHEMA ' . $db->quote_identifier($schema) . ' CASCADE');
    $db->disconnect;
    die $error if !$ok;
    return;
}

1;
