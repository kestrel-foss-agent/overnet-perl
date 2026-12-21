use v5.36;

use File::Path qw(make_path);
use File::Temp qw(tempdir);
use FindBin qw($Bin);
use IPC::Open3 qw(open3);
use JSON::PP qw(encode_json);
use POSIX qw(strftime);
use Symbol qw(gensym);
use Test::More;

my $probe = "$Bin/../.github/actions/relay-pr-build/cpan-freshness.pl";
my $root = tempdir(CLEANUP => 1);
my $archive = 'A/AB/ABC/Local-Example-1.00.tar.gz';
my $new_archive = 'A/AB/ABC/Local-Example-1.01.tar.gz';
my $indirect = 'D/DE/DEF/Local-Indirect-2.10.tar.gz';

sub write_file ($file, $text) {
    open my $fh, '>', $file or die "$file: $!";
    print {$fh} $text;
    close $fh or die "$file: $!";
}

sub receipt ($dist, $module, $path) {
    my $directory = "$root/.meta/$dist";
    make_path($directory);
    write_file("$directory/install.json", encode_json({
        name => $dist,
        target => $module,
        pathname => $path,
    }));
}

sub probe ($input, @arguments) {
    my $stderr = gensym;
    my $pid = open3(my $stdin, my $stdout, $stderr, $^X, $probe, @arguments);
    print {$stdin} $input if length $input;
    close $stdin;
    local $/;
    my $out = <$stdout> // q{};
    my $err = <$stderr> // q{};
    waitpid($pid, 0);
    return ($? >> 8, $out . $err);
}

sub package_index ($body, $age = 0, $length = 3) {
    my $time = strftime('%a, %d %b %Y %H:%M:%S GMT', gmtime(time - $age));
    return "Line-Count: $length\nLast-Updated: $time\n\n$body";
}

receipt('Local-Example', 'Local::Example', $archive);
receipt('Local-Indirect', 'Local::Indirect', $indirect);
my ($status, $output) = probe(q{}, 'collect', $root);
is $status, 0, 'captures cpanm-installed direct and transitive archives';
my $receipts = "$root/receipts.json";
write_file($receipts, $output);
my $same = "Local::Example 1.00 $archive\nLocal::Indirect 2.10 $indirect\nOther::Package 1 Z/ZZ/ZZZ/Other-1.tar.gz\n";
($status, $output) = probe(package_index($same), 'check', $receipts);
is $status, 0, 'allows cache reuse when all installed archives are current';

my $new = $same =~ s/\Q1.00 $archive\E/1.01 $new_archive/r;
($status, $output) = probe(package_index($new), 'check', $receipts);
is $status, 1, 'an updated CPAN release forces a fresh install';
like $output, qr/Local::Example.*1[.]00.*1[.]01/, 'logs the old and new release';

my $indirect_changed = $same =~ s/\Q2.10 $indirect\E/2.11 D\/DE\/DEF\/Local-Indirect-2.11.tar.gz/r;
($status, $output) = probe(package_index($indirect_changed), 'check', $receipts);
is $status, 1, 'an updated transitive release also forces a fresh install';
like $output, qr/Local::Indirect selection changed/, 'names the transitive package';

my $unrelated = $same =~ s/Other-1[.]tar/Other-2.tar/r;
($status, $output) = probe(package_index($unrelated), 'check', $receipts);
is $status, 0, 'changes to unrelated distributions do not invalidate the cache';

my $missing = $same =~ s/Local::Indirect/Other::Indirect/r;
($status, $output) = probe(package_index($missing), 'check', $receipts);
ok $status, 'a missing index entry does not permit cache reuse';

($status, $output) = probe(package_index($same, 0, 4), 'check', $receipts);
ok $status, 'a truncated index does not permit cache reuse';
like $output, qr/Incomplete CPAN index/, 'reports an incomplete index';

($status, $output) = probe(package_index($same, 3 * 86_400), 'check', $receipts);
ok $status, 'a stale index does not permit cache reuse';
like $output, qr/CPAN index is not current/, 'reports stale index age';

write_file("$root/.meta/Local-Indirect/install.json", '{}');
($status, $output) = probe(q{}, 'collect', $root);
ok $status, 'unusable cpanm metadata cannot vouch for a cache hit';
done_testing;
