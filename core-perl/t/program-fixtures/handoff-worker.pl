use strictures 2;

use IO::Handle ();

my ($version) = @ARGV;
my $count = 0;
STDOUT->autoflush;

while (defined(my $request = <STDIN>)) {
  chomp $request;
  if ($request eq 'ready') {
    print "ready\n";
  } elsif ($request eq 'get') {
    print "$count\n";
  } elsif ($request =~ /\Aset[ ]([0-9]+)\z/xsm) {
    exit 42 if $version eq 'crash';
    $count = 0 + $1;
    print "stored\n";
  } elsif ($request =~ /\Arequest[ ]([0-9]+)\z/xsm) {
    ++$count;
    print "$version:$1:$count\n";
  } else {
    die "invalid fixture request\n";
  }
}
