package Overnet::Program::LiveHandoff::ReleaseSelector;

use strictures 2;
use Carp                  qw(croak);
use Digest::SHA           qw(sha256_hex);
use English               qw(-no_match_vars);
use Errno                 qw(ENOENT);
use Fcntl                 qw(O_RDONLY O_NONBLOCK O_NOFOLLOW S_ISREG);
use Hash::Util::FieldHash qw(fieldhash);
use IPC::Open3            qw(open3);
use Symbol                qw(gensym);

our $VERSION = '0.001';

my $MAX_SCRIPT_BYTES = 32_768;
my %STAGED;
fieldhash(%STAGED);

sub read_request {
  my ($class, $path) = @_;
  croak "absolute release configuration path required\n" if !_local_path($path);
  my $line = _read_bounded($path, 130);
  my ($digest, $request, $deadline_ms, $clock_id) =
    $line =~ /\A([0-9a-f]{64})(?:[ ]([0-9a-f]{32})(?:[ ]([1-9][0-9]{0,14})[ ]([0-9]{1,15}))?)?\n\z/mxs;
  croak "invalid local release selector\n" if !defined $digest;
  return {digest => $digest, request => $request, deadline_ms => $deadline_ms, clock_id => $clock_id};
}

sub clock_id {
  my $time_namespace = readlink '/proc/self/ns/time';
  if (!defined $time_namespace) {
    my $unsupported = $OS_ERROR == ENOENT;
    return $unsupported && defined readlink '/proc/self/ns/pid' ? '0' : undef;
  }
  my ($inode) = $time_namespace =~ /\Atime:\[([1-9][0-9]{0,14})\]\z/mxs;
  return $inode;
}

sub stage {
  my ($class, %args) = @_;
  my $selected = $class->read_request($args{selector});
  return $class->stage_request($selected, $args{releases});
}

sub stage_request {
  my ($class, $selected, $releases) = @_;
  croak "absolute release configuration path required\n" if !_local_path($releases);
  my $digest = $selected->{digest};
  croak "invalid local release digest\n" if !defined $digest || ref $digest || $digest !~ /\A[0-9a-f]{64}\z/mxs;
  my $script = _read_bounded("$releases/$digest.pl", $MAX_SCRIPT_BYTES);
  croak "local release digest mismatch\n"             if sha256_hex($script) ne $digest;
  croak "local release script contains a null byte\n" if index($script, "\0") >= 0;
  my $token = {};
  $STAGED{$token} = {digest => $digest, script => $script};
  return $token;
}

sub digest {
  my ($class, $token) = @_;
  return _staged($token)->{digest};
}

sub launch {
  my ($class, %args) = @_;
  my $selected   = _staged($args{staged});
  my $generation = $args{generation};
  my $libraries  = $args{trusted_libraries} // [];
  croak "invalid local release generation\n"
    if !defined $generation || ref $generation || $generation !~ /\A[1-9][0-9]{0,8}\z/mxs;
  croak "invalid trusted library directories\n" if ref $libraries ne 'ARRAY' || @{$libraries} > 32;
  for my $path (@{$libraries}) {
    croak "absolute trusted library directory required\n" if !_local_path($path);
  }
  croak "absolute Perl executable required\n" if !_local_path($EXECUTABLE_NAME);
  my $errors = gensym;

  # This is a bound Perl script form, not a shell command. The exact verified
  # bytes are argv data and a mutable artifact path is never given to exec.
  # No operator/client Perl startup flags or environment enter the subprocess.
  local %ENV = (LANG => 'C', LC_ALL => 'C');
  my $pid = open3(my $writer, my $reader, $errors, $EXECUTABLE_NAME, (map {"-I$_"} @{$libraries}),
    '-e', $selected->{script}, q{--}, $generation,);
  return {pid => $pid, reader => $reader, writer => $writer, errors => $errors};
}

sub _staged {
  my ($token) = @_;
  croak "invalid staged local release\n" if ref $token ne 'HASH' || !exists $STAGED{$token};
  return $STAGED{$token};
}

sub _local_path {
  my ($path) = @_;
  return defined $path && !ref $path && length($path) <= 4096 && $path =~ /\A\/[^\x00-\x1f]+\z/mxs;
}

sub _read_bounded {
  my ($path, $limit) = @_;
  sysopen(my $handle, $path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
    or croak "could not open local release input\n";
  my @stat = stat $handle;
  croak "local release input must be a protected regular file\n"
    if !@stat || !S_ISREG($stat[2]) || ($stat[2] & 0x12);
  croak "invalid local release input size\n" if !$stat[7] || $stat[7] > $limit;
  my $data = q{};
  while (length($data) <= $limit) {
    my $size = sysread($handle, my $part, $limit + 1 - length($data));
    croak "could not read local release input\n" if !defined $size;
    last                                         if !$size;
    $data .= $part;
  }
  close $handle or croak "could not close local release input\n";
  croak "local release input exceeds limit\n" if length($data) > $limit;
  return $data;
}

1;

__END__

=head1 NAME

Overnet::Program::LiveHandoff::ReleaseSelector - private operator-owned local worker staging

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

    my $staged = Overnet::Program::LiveHandoff::ReleaseSelector->stage(
      selector => '/operator/desired-worker', releases => '/operator/releases',
    );

=head1 DESCRIPTION

Read a single digest line installed atomically by the operator and
load its matching C<E<lt>digestE<gt>.pl> below the configured release path.
A digest proves byte identity, not publisher authorization. The operator
must already trust both the release and its dependencies and make these
paths unwritable to all workers. This module writes nothing to either path.

=head1 SUBROUTINES/METHODS

=head2 read_request

Reads the selected digest and optional request correlation token.

=head2 stage_request

Stages a digest already read from the operator-owned selector.

=head2 clock_id

Identifies the Linux time namespace, or C<0> when Linux has no time namespace support.

=head2 stage

Returns an opaque handle to a bounded, verified in-memory Perl script.
No active worker or known-good metadata is modified.

=head2 digest

Returns the SHA-256 bound to a staged handle.

=head2 launch

Starts a bounded staged script under the configured process's Perl,
with only a host-assigned generation argument and explicit trusted library
directories. Returns dedicated process handles for the embedding.
The caller owns readiness checks, candidate reaping and promotion.

=head1 DIAGNOSTICS

Errors are local and do not include the script contents.

=head1 CONFIGURATION AND ENVIRONMENT

Configure absolute local paths. Pass only trusted absolute library paths.
Child startup deliberately does not inherit Perl flags or the host environment.

=head1 DEPENDENCIES

Core Perl modules and platform support for C<O_NOFOLLOW>.

=head1 INCOMPATIBILITIES

No download, signature verification, dependency installation, arbitrary
executables, argument parsing or shell commands.

=head1 BUGS AND LIMITATIONS

Single scripts are at most 32 KiB. Never put secrets in an artifact, because
the script is passed as interpreter argv data. This is not a worker sandbox:
the operator's service packaging must enforce a read-only worker view and
protect the configured path hierarchy, interpreter and dependencies.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
