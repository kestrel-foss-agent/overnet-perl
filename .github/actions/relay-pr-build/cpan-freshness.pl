#!/usr/bin/env perl
use v5.36;

use Config qw(%Config);
use JSON::PP qw(decode_json encode_json);
use Time::Piece;

my $mode = shift // q{};
my @paths = @ARGV;
my $module_re = qr/\A[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*\z/a;
my $archive_re = qr{\A[A-Z]/[A-Z]{2}/[A-Z0-9][A-Z0-9_-]*/[A-Za-z0-9][A-Za-z0-9._+~-]*\z};

sub read_json ($file) {
    open my $fh, '<:raw', $file or die "$file: $!\n";
    local $/;
    return decode_json(<$fh>);
}

if ($mode eq 'collect') {
    # cpanm puts receipts below sitelibexp/archname on a system install.
    @paths = ("$Config{sitelibexp}/$Config{archname}", @Config{qw(sitearchexp sitelibexp)})
        unless @paths;
    my %archives;
    for my $root (@paths) {
        for my $file (glob "$root/.meta/*/install.json") {
            my $receipt = read_json($file);
            my ($name, $target, $path) = @{$receipt}{qw(name target pathname)};
            # Prefer the module cpanm resolved, rather than the distribution name.
            $name = $target if defined($target) && !ref($target) && $target =~ $module_re;
            die "Unusable cpanm receipt in $file\n"
                unless defined($name) && $name =~ $module_re && defined($path) && $path =~ $archive_re;
            die "Conflicting cpanm receipts for $name\n"
                if exists $archives{$name} && $archives{$name} ne $path;
            $archives{$name} = $path;
        }
    }
    die "The dependency image has no cpanm receipts\n" unless %archives;
    say encode_json(\%archives);
    exit 0;
}

die "Usage: $0 collect [site-lib ...] | check RECEIPTS < CPAN-INDEX\n"
    unless $mode eq 'check' && @paths == 1;
my $expected = read_json($paths[0]);
die "Invalid dependency receipts\n" unless ref($expected) eq 'HASH' && keys %$expected;

my ($count, $updated, $header_end);
while (<STDIN>) {
    if (/\A\s*\z/) { $header_end = 1; last; }
    $count = $1 if /\ALine-Count:\s+(\d+)\s*\z/;
    $updated = $1 if /\ALast-Updated:\s+(.+?)\s*\z/;
}
die "Incomplete CPAN index header\n" unless $header_end && $count && $updated;
my $age = time - Time::Piece->strptime($updated, '%a, %d %b %Y %T GMT')->epoch;
die "CPAN index is not current ($updated)\n" if $age < -300 || $age > 172_800;

my %current;
my $lines = 0;
while (<STDIN>) {
    ++$lines;
    my ($module, undef, $archive) = split;
    next unless defined($module) && exists $expected->{$module};
    die "Invalid or duplicate CPAN index entry for $module\n"
        unless defined($archive) && $archive =~ $archive_re && !exists $current{$module};
    $current{$module} = $archive;
}
die "Incomplete CPAN index ($lines of $count rows)\n" unless $lines && $lines == $count;

my $changed = 0;
for my $module (sort keys %$expected) {
    my $was = $expected->{$module};
    die "Invalid receipt for $module\n"
        unless $module =~ $module_re && defined($was) && !ref($was) && $was =~ $archive_re;
    my $now = $current{$module} // '(not indexed)';
    next if $now eq $was;
    say "CPAN $module selection changed: $was -> $now";
    ++$changed;
}
exit 1 if $changed;
say "CPAN index matches all ", scalar(keys %$expected), " installed distributions";
