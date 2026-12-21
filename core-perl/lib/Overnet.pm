package Overnet;

use strictures 2;

our $VERSION = '0.001';

1;

=head1 NAME

Overnet - version of the Overnet-Core Perl distribution

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  use Overnet;

=head1 DESCRIPTION

This module declares C<$Overnet::VERSION>, the version used to package
Overnet-Core. Loading it does not load the other Overnet modules.

To see how an application sends an event to a Nostr relay, start with
C<publish_event> in L<Overnet::Core::Nostr>.

=head1 SUBROUTINES/METHODS

No public subroutines or methods are documented for external use.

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
