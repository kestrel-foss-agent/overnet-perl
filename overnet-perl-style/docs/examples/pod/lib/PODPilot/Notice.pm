package PODPilot::Notice;
use v5.40;

sub title ($text) {
  die "title must not be empty\n" if !length $text;
  return "Notice: $text";
}

1;

=head1 NAME

PODPilot::Notice - Give a notice a printable title

=head1 SYNOPSIS

    my $label = PODPilot::Notice::title('Workshop');

=head1 DESCRIPTION

This small fixture turns a piece of text into a label. It does not store a
notice or send one to a relay.

=head1 SUBROUTINES/METHODS

=head2 title

Use this when you want the display label for a notice.

=head3 Args

=over 4

=item C<$text> (required)

Pass the text you want to use as the title.

=back

=head3 Returns

Returns the text with C<Notice: > in front. It does not change the original.

=head3 Failures

An empty title raises an error instead of producing a blank label.

=head3 Give a notice a title

=for overnet-example workshop-title

    use PODPilot::Notice ();
    print PODPilot::Notice::title('Workshop'), "\n";

=cut
