package Overnet::Relay::Transport;

use strictures 2;
use parent 'Net::Nostr::Relay';

use Net::Nostr::Message;
use Overnet::Relay::Connection;

our $VERSION = '0.001';

# Check the original frame before the Nostr parser can discard duplicate
# keys or coerce values. Admission and storage stay with the event handler.
sub _on_connection {
    my ($self, $connection, $peer_host) = @_;
    return $self->SUPER::_on_connection(
        Overnet::Relay::Connection->new(
            connection         => $connection,
            max_message_length => $self->max_message_length,
        ),
        $peer_host
    );
}

sub _send_publish_result {
    my ($self, $connection, $result) = @_;
    $connection->send(
        Net::Nostr::Message->new(
            type     => 'OK',
            event_id => $result->{event_id},
            accepted => $result->{accepted} ? 1 : 0,
            message  => $result->{message},
        )->serialize
    );
    return;
}

1;

=head1 NAME

Overnet::Relay::Transport - Shared WebSocket boundary for Overnet relays

=head1 VERSION

Version 0.001.

=head1 SYNOPSIS

  # Internal base of the generic and hosted-channel handlers.

=head1 DESCRIPTION

Wraps new connections in L<Overnet::Relay::Connection> and sends the
publication result chosen by the event handler. The handlers retain their
own validation, duplicate checks, persistence and broadcast decisions.

=head1 SUBROUTINES/METHODS

No additional public methods. Use L<Overnet::Relay> or the hosted-channel
builder to select an admission policy.

=head1 DIAGNOSTICS

Frames that fail the original size, JSON or event wire-type checks
receive a C<NOTICE> before dispatch. Protocol errors detected later
can produce other responses, such as C<CLOSED> for an invalid request.

=head1 CONFIGURATION AND ENVIRONMENT

Uses the relay's configured C<max_message_length>.

=head1 DEPENDENCIES

Net::Nostr::Relay, Net::Nostr::Message and Overnet::Relay::Connection.

=head1 INCOMPATIBILITIES

None known.

=head1 BUGS AND LIMITATIONS

Sharing this transport does not make the handlers' stores interchangeable.

=head1 AUTHOR

Overnet Project.

=head1 LICENSE AND COPYRIGHT

See the project license.

=cut
