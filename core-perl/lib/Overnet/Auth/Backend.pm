package Overnet::Auth::Backend;

use strictures 2;
use Moo;
use Carp qw(croak);

our $VERSION = '0.001';

no Moo;

sub load_signing_key {
    my ($self) = @_;
    croak "load_signing_key must be implemented by " . ref($self) . "\n";
}

1;

=head1 NAME

Overnet::Auth::Backend - Abstract authentication backend

=head1 SYNOPSIS

  package My::Auth::Backend;
  use Moo;
  extends 'Overnet::Auth::Backend';

  # Implement load_signing_key in the subclass.

=head1 DESCRIPTION

Abstract base class for authentication backends. A backend supplies
a signing key for an identity.

=head1 SUBROUTINES/METHODS

=head2 new

Construct a backend object without loading a key. Concrete subclasses
inherit this constructor.

=head3 Arguments

None

=head3 Returns

A backend instance. A base-class instance cannot load signing keys.

=head3 Failures

The base constructor defines no backend-specific failure conditions.
Subclasses may validate their own constructor arguments.

=head2 load_signing_key

Load the signing key for an identity. Concrete subclasses must
implement this method.

=head3 Arguments

The caller supplies named arguments:

=over 4

=item C<identity> (required)

Hash reference describing the selected identity.

=item C<backend_config> (optional)

Hash reference containing backend-specific configuration for the identity.
A concrete backend may require particular entries.

=back

=head3 Returns

In list context, an C<Overnet::Core::Nostr::Key> object and C<undef>
on success. On failure, C<undef> and an error hash reference with
C<code> and C<message> entries.

=head3 Failures

The base implementation throws an exception. An implementation that
cannot load the key returns an error with code C<auth.backend_unavailable>.

=head1 DIAGNOSTICS

This module reports errors through normal Perl exceptions or structured return values.

=head1 CONFIGURATION AND ENVIRONMENT

No module-specific environment configuration is required.

=head1 DEPENDENCIES

See the distribution metadata for runtime dependencies.

=head1 INCOMPATIBILITIES

No known incompatibilities are documented.

=head1 BUGS AND LIMITATIONS

No known bugs are documented.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
