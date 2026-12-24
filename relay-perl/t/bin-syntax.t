use strictures 2;

use File::Basename qw(basename dirname);
use File::Copy     qw(copy);
use File::Path     qw(make_path);
use File::Spec;
use File::Temp qw(tempdir);
use FindBin;
use Test2::V0;

my @scripts = (
    'bin/overnet-authority-relay.pl', 'bin/overnet-relay-backup.pl',
    'bin/overnet-relay-service.pl',   'bin/overnet-relay-sync.pl',
    'bin/overnet-relay.pl',           'bin/overnet-release-gate.pl',
);

plan tests => scalar @scripts;

# Simulate installed commands with unrelated code beside them. The CLI must
# use the libraries provided by this Perl/test harness, not either neighbour.
my $tmp = tempdir(CLEANUP => 1);
my $bin = "$tmp/prefix/bin";
make_path($bin);
for my $lib ("$tmp/prefix/lib", "$tmp/core-perl/lib") {
    for my $module (qw(Overnet/Relay/Store/File.pm Overnet/Relay/Sync.pm)) {
        my $file = "$lib/$module";
        make_path(dirname($file));
        open my $fh, '>', $file or die "open $file: $!";
        print {$fh} "die 'loaded stale neighbouring source';\n";
        close $fh or die "close $file: $!";
    }
}

for my $script (@scripts) {
    my $path   = File::Spec->catfile($FindBin::Bin, '..', split m{/}mx, $script);
    my $staged = File::Spec->catfile($bin, basename($path));
    copy($path, $staged) or die "copy $path: $!";
    my $ok = system($^X, '-c', $staged) == 0;
    ok $ok, "$script compiles";
}
