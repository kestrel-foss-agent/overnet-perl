## no critic (Documentation::RequirePodSections) -- This POD introduces the distribution rather than documenting an API.
package Overnet;

use strictures 2;

our $VERSION = '0.001';

1;

=head1 NAME

Overnet - Perl reference implementation of the Overnet core and program runtime

=head1 DESCRIPTION

Overnet-Core is the Perl reference implementation of the Overnet core and
program runtime. This page is a starting point for reading the implementation.
Loading C<Overnet> does not load the modules below; load the ones you need
directly.

=head1 WHERE TO START

=over 4

=item L<Overnet::Core::Nostr>

Start with C<publish_event> and C<query_events> to follow how Overnet sends
events to Nostr relays and retrieves them.

=item L<Overnet::Program::Runtime>

Start here to see how Overnet programs use runtime services such as
adapter sessions, storage, subscriptions, and timers.

=back

=head1 VERSION

C<$Overnet::VERSION> supplies the distribution version at packaging time.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
