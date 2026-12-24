#!/usr/bin/perl

use strictures 2;
use Carp       qw(croak);
use English    qw(-no_match_vars);
use File::Path qw(make_path);
use File::Spec;
use File::Temp   qw(tempfile);
use FindBin      qw($RealBin);
use Getopt::Long qw(GetOptions);
use JSON         ();
use Overnet::Auth::Config;

my ($config_file, $extension_manifest, $manifest_dir, $help);
GetOptions(
    'config-file=s'        => \$config_file,
    'extension-manifest=s' => \$extension_manifest,
    'manifest-dir=s'       => \$manifest_dir,
    'help'                 => \$help,
) or croak _usage();

if ($help) {
    print {*STDOUT} _usage() or croak "Write usage failed: $OS_ERROR";
    exit 0;
}
croak _usage()                                        if !defined($config_file)        || !length($config_file);
croak _usage()                                        if !defined($extension_manifest) || !length($extension_manifest);
croak 'Firefox registration currently supports Linux' if $OSNAME ne 'linux';
$config_file = File::Spec->rel2abs($config_file);
my $endpoint = Overnet::Auth::Config->load_file(path => $config_file)->endpoint;
croak 'Auth-agent config must contain daemon.endpoint' if !defined($endpoint) || ref($endpoint) || !length($endpoint);
$endpoint = File::Spec->rel2abs($endpoint);
$manifest_dir //= File::Spec->catdir($ENV{HOME}, '.mozilla', 'native-messaging-hosts');
$manifest_dir = File::Spec->rel2abs($manifest_dir);

my $host = File::Spec->catfile($RealBin, 'overnet-auth-native.pl');
croak "Native host script is missing: $host" if !-f $host || !-x $host;
open my $input, '<:raw', $extension_manifest or croak "Read $extension_manifest failed: $OS_ERROR";
my $source = do { local $INPUT_RECORD_SEPARATOR; <$input> };
close $input or croak "Close manifest failed: $OS_ERROR";
my $extension = JSON->new->utf8->decode($source);
my $id        = $extension->{browser_specific_settings}{gecko}{id};
croak 'Firefox extension ID is missing' if !defined($id) || ref($id) || !length($id);

make_path($manifest_dir, {mode => oct('0700')});
my $launcher = File::Spec->catfile($manifest_dir, 'org.overnet.auth.sh');
my @command  = ($EXECUTABLE_NAME, $host, '--auth-sock', $endpoint, '--config-file', $config_file);
_write_file($launcher, "#!/bin/sh\nexec " . join(q{ }, map { _shell_quote($_) } @command) . ' "$@"' . "\n",
    oct('0700'));
my $registration = File::Spec->catfile($manifest_dir, 'org.overnet.auth.json');
_write_file(
    $registration,
    JSON->new->utf8->canonical->pretty->encode(
        {
            name               => 'org.overnet.auth',
            description        => 'Overnet local authentication agent connector',
            path               => $launcher,
            type               => 'stdio',
            allowed_extensions => [$id],
        }
    ),
    oct('0600')
);
print {*STDOUT} "Registered Firefox connector: $registration\nAgent socket: $endpoint\n"
    or croak "Write install result failed: $OS_ERROR";

sub _shell_quote {
    my ($value) = @_;
    $value =~ s/'/'\\''/gmxs;
    return q{'} . $value . q{'};
}

sub _write_file {
    my ($path, $content, $mode) = @_;
    my ($output, $temporary) = tempfile('.overnet-XXXXXX', DIR => $manifest_dir, UNLINK => 0);
    binmode $output, ':raw' or croak "Set output mode failed: $OS_ERROR";
    print {$output} $content or croak "Write $temporary failed: $OS_ERROR";
    close $output            or croak "Close $temporary failed: $OS_ERROR";
    chmod $mode, $temporary or croak "Set file mode failed: $OS_ERROR";
    rename $temporary, $path or croak "Install $path failed: $OS_ERROR";
    return;
}

sub _usage {
    return <<'USAGE';
Usage: overnet-auth-register-firefox.pl --config-file PATH --extension-manifest PATH [--manifest-dir PATH]

Register the installed native host for the extension identified by its Firefox
manifest. The connector starts the configured auth agent when needed.
USAGE
}
