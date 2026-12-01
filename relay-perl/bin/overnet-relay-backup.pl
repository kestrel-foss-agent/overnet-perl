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

Overnet::Relay::Store::File->new(path => $opt{source_store_file},);

my $backup_dir = dirname($opt{backup_file});
make_path($backup_dir)
  unless -d $backup_dir;

my $backup_path = $opt{backup_file};
die "--backup-file must name a regular file, not a symbolic link or special file\n"
  if -l $backup_path || (-e $backup_path && !-f $backup_path);
my @source = stat $opt{source_store_file};
my @backup = stat $backup_path;
die "Source and backup must be different files\n"
  if @source && @backup && $source[0] == $backup[0] && $source[1] == $backup[1];

# Keep the previous backup intact until the replacement has been copied and checked.
my ($staged, $staged_path) = tempfile('.overnet-backup-XXXXXX', DIR => $backup_dir, UNLINK => 1);
binmode($staged, ':raw') or die "Can't set binary mode on backup temporary file: $!\n";
my $copied = copy($opt{source_store_file}, $staged) && $staged->flush && $staged->sync;
my $copy_error = "$!";
my $closed = close $staged;
die "Can't write backup $opt{backup_file}: $copy_error\n" if !$copied;
die "Can't close backup temporary file for $opt{backup_file}: $!\n" if !$closed;

Overnet::Relay::Store::File->new(path => $staged_path,);
my $mode = @backup ? ($backup[2] & 0777) : (0666 & ~umask);
chmod $mode, $staged_path or die "Can't set permissions for backup $opt{backup_file}: $!\n";
rename $staged_path, $opt{backup_file}
  or die "Can't replace backup $opt{backup_file}: $!\n";

print $opt{backup_file}, "\n";
exit 0;

sub _usage {
  return <<'USAGE';
Usage: overnet-relay-backup.pl [options]

  --source-store-file PATH
  --backup-file PATH  (regular file; replaced after the staged copy is checked)
  --help
USAGE
}
