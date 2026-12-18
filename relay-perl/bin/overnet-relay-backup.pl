#!/usr/bin/env perl
use strictures 2;

use File::Basename qw(dirname);
use File::Copy     qw(copy);
use File::Path     qw(make_path);
use File::Temp     qw(tempfile);
use FindBin;
use Getopt::Long   qw(GetOptions);
use IO::Handle    ();
use lib grep { -d $_ } ("$FindBin::Bin/../lib", "$FindBin::Bin/../../core-perl/lib",);

use Overnet::Relay::Store::File;

my %opt;
my $help = 0;

GetOptions(
  'source-store-file=s' => \$opt{source_store_file},
  'backup-file=s'       => \$opt{backup_file},
  'help'                => \$help,
) or die _usage();

if ($help) {
  print _usage();
  exit 0;
}

die "--source-store-file is required\n"
  unless defined $opt{source_store_file}
  && !ref($opt{source_store_file})
  && length($opt{source_store_file});
die "--backup-file is required\n"
  unless defined $opt{backup_file}
  && !ref($opt{backup_file})
  && length($opt{backup_file});
die "--source-store-file does not exist\n"
  unless -f $opt{source_store_file};

my $backup_dir = dirname($opt{backup_file});
make_path($backup_dir, {mode => 0700})
  unless -d $backup_dir;

my $backup_path = $opt{backup_file};
die "--backup-file must name a regular file, not a symbolic link or special file\n"
  if -l $backup_path || (-e $backup_path && !-f $backup_path);
my @source = stat $opt{source_store_file};
die "Can't stat source store: $!\n" unless @source;
my @backup = stat $backup_path;
die "Source and backup must be different files\n"
  if @source && @backup && $source[0] == $backup[0] && $source[1] == $backup[1];

# Keep the previous backup intact until the replacement has been copied and checked.
my ($staged, $staged_path) = tempfile('.overnet-backup-XXXXXX', DIR => $backup_dir, UNLINK => 1);
binmode($staged, ':raw') or die "Can't set binary mode on backup temporary file: $!\n";
my $mode = @backup ? ($backup[2] & 0600) : 0600;
chmod $mode, $staged or die "Can't set permissions for backup $opt{backup_file}: $!\n";
my $copied = copy($opt{source_store_file}, $staged) && $staged->flush && $staged->sync;
my $copy_error = "$!";
my $closed = close $staged;
die "Can't write backup $opt{backup_file}: $copy_error\n" if !$copied;
die "Can't close backup temporary file for $opt{backup_file}: $!\n" if !$closed;

my @after = stat $opt{source_store_file};
die "Source store changed during backup, retry with a quiescent store\n"
  if !@after || -s $staged_path != $source[7]
  || grep { $after[$_] != $source[$_] } (0, 1, 7, 9, 10);
my $snapshot = Overnet::Relay::Store::File->new(path => $staged_path, require_complete => 1);
for my $event (@{$snapshot->all_events}) {
  $event->validate;
}
rename $staged_path, $opt{backup_file}
  or die "Can't replace backup $opt{backup_file}: $!\n";
open my $dir, '<', $backup_dir or die "Can't open backup directory: $!\n";
$dir->sync or die "Can't sync backup directory: $!\n";
close $dir or die "Can't close backup directory: $!\n";

print $opt{backup_file}, "\n";
exit 0;

sub _usage {
  return <<'USAGE';
Usage: overnet-relay-backup.pl [options]

  --source-store-file PATH
  --backup-file PATH  (owner-only file replaced after checking the staged copy)
  --help

Use a trusted private directory. The copy is plaintext and includes local
admission evidence. Pause writes for a consistent recovery point. This tool
does not establish freshness, authorize sharing or move a hosting assignment.
USAGE
}
