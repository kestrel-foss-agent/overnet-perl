use v5.36;

use File::Path qw(make_path);
use File::Temp qw(tempdir);
use FindBin    qw($Bin);
use IPC::Open3 qw(open3);
use JSON::PP   qw(encode_json);
use Symbol     qw(gensym);
use Test::More;

my $action = "$Bin/../.github/actions/relay-pr-build/action.yml";
open my $yaml, '<', $action or die "$action: $!";
my $source = do { local $/; <$yaml> };
my ($probe) = $source =~ /^( {8}cpan_current\(\) \{\n.*?^ {8}\})$/ms;
ok defined($probe), 'the cache action has an inline jq and cpanm check';

my $root   = tempdir(CLEANUP => 1);
my $parent = 'L/LO/LOCAL/Local-Parent-1.00.tar.gz';
my $leaf   = 'L/LO/LOCAL/Local-Leaf-1.00.tar.gz';

sub write_file ($file, $text) {
    open my $fh, '>', $file or die "$file: $!";
    print {$fh} $text;
    close $fh or die "$file: $!";
}

sub receipt ($dist, $module, $path) {
    my $directory = "$root/.meta/$dist";
    make_path($directory);
    write_file(
        "$directory/install.json",
        encode_json(
            {
                name     => $dist,
                target   => $module,
                pathname => $path,
            }
        )
    );
}

write_file("$root/probe.sh", "set -euo pipefail\ndeps=fixture\n$probe\ncpan_current\n");
write_file("$root/podman",   <<'PODMAN');
#!/bin/bash
set -eu
while [[ "$1" != /bin/bash ]]; do shift; done
shift 2
exec bash "$@"
PODMAN
write_file("$root/perl", <<'PERL');
#!/bin/bash
set -eu
if [[ "$*" == '-V:sitelibexp -V:sitearchexp -V:archname' ]]; then
    printf "sitelibexp='%s/site';\nsitearchexp='%s';\narchname='arch';\n" "$RECEIPTS" "$RECEIPTS"
else
    exec "$TEST_PERL" "$@"
fi
PERL
write_file("$root/cpanm", <<'CPANM');
#!/usr/bin/env perl
use strict;
use warnings;
die "unexpected cpanm arguments: @ARGV" unless "@ARGV" eq
    "--local-lib $ENV{PERL_CPANM_HOME}/local --from https://www.cpan.org/ --info Local::Leaf Local::Parent";
die 'cpanm options were inherited' if length $ENV{PERL_CPANM_OPT};
die 'cpanm cache home was inherited' unless -d $ENV{PERL_CPANM_HOME}
    && !-e "$ENV{PERL_CPANM_HOME}/sources";
exit 1 if $ENV{LOOKUP} eq 'offline';
print "LOCAL/Local-Leaf-", ($ENV{LOOKUP} eq 'leaf-update' ? '1.01' : '1.00'), ".tar.gz\n";
print "LOCAL/Local-Parent-", ($ENV{LOOKUP} eq 'parent-update' ? '1.01' : '1.00'), ".tar.gz\n"
    unless $ENV{LOOKUP} eq 'partial';
exit 1 if $ENV{LOOKUP} eq 'bad-status';
CPANM
chmod oct(755), map {"$root/$_"} qw(cpanm perl podman);

sub lookup ($mode, $receipts = $root) {
    local $ENV{PATH}            = "$root:$ENV{PATH}";
    local $ENV{LOOKUP}          = $mode;
    local $ENV{RECEIPTS}        = $receipts;
    local $ENV{TEST_PERL}       = $^X;
    local $ENV{TMPDIR}          = $root;
    local $ENV{PERL_CPANM_OPT}  = '--notest';
    local $ENV{PERL_CPANM_HOME} = '/does-not-exist';
    my $stderr = gensym;
    my $pid    = open3(my $stdin, my $stdout, $stderr, 'bash', "$root/probe.sh");
    close $stdin;
    local $/;
    my $out = <$stdout> // q{};
    my $err = <$stderr> // q{};
    waitpid($pid, 0);
    return ($? >> 8, $out . $err);
}

receipt('Local-Parent-1.00', 'Local::Parent', $parent);
receipt('Local-Leaf-1.00',   'Local::Leaf',   $leaf);
my ($status, $output) = lookup('unchanged');
is $status, 0, 'a matching cpanm lookup allows cache reuse';
like $output, qr/cpanm confirmed 2 installed CPAN distributions/, 'checks both direct and indirect packages';

for my $case (
    ['parent-update', 'a new direct dependency forces a fresh build'],
    ['leaf-update',   'a new transitive dependency forces a fresh build'],
    ['partial',       'a short cpanm response cannot vouch for a cache hit even if cpanm exits zero'],
    ['bad-status',    'a failed cpanm lookup cannot vouch for even matching output'],
    ['offline',       'an unavailable mirror forces a clean install'],
) {
    ($status, $output) = lookup($case->[0]);
    ok $status, $case->[1];
}

($status, $output) = lookup('unchanged', "$root/empty");
ok $status, 'no receipts means no cache hit';
like $output, qr/No installed cpanm distributions/, 'missing receipts are diagnosed';

my $leaf_receipt = "$root/.meta/Local-Leaf-1.00/install.json";
write_file($leaf_receipt, " \n");
($status, $output) = lookup('unchanged');
ok $status, 'a blank receipt cannot disappear from the inventory';
like $output, qr/Unusable cpanm receipt/, 'empty receipt is diagnosed';

write_file($leaf_receipt, '{}');
($status, $output) = lookup('unchanged');
ok $status, 'unusable cpanm metadata cannot vouch for a cache hit';
like $output, qr/No cpanm module name/, 'bad metadata is diagnosed';

receipt('Local-Leaf-1.00', 'Local::Leaf', 'not-an-archive');
($status, $output) = lookup('unchanged');
ok $status, 'a malformed archive path is rejected';
like $output, qr/No cpanm archive path/, 'bad archive is diagnosed';
done_testing;
