use strictures 2;
use Test2::V0;
use Cwd qw(abs_path);
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use FindBin;
use IPC::Open3 qw(open3);
use JSON::PP qw(encode_json decode_json);
use Symbol qw(gensym);

my $root = abs_path("$FindBin::Bin/..");
my $template = "$root/docs/examples/pod";
my $tool = "$root/tools/check-pod";

sub slurp {
  my ($file) = @_;
  open my $fh, '<:raw', $file or die "open $file: $!";
  local $/;
  return scalar <$fh>;
}

sub write_file {
  my ($file, $contents) = @_;
  open my $fh, '>:raw', $file or die "open $file: $!";
  print {$fh} $contents or die "write $file: $!";
  close $fh or die "close $file: $!";
}

# Exercise the same CLI used by consumers. Each case has its own copied module
# and external expectation; never edit production docs or require a real relay.
sub check_case {
  my ($name, $mutate, $failure, $inspect_failure) = @_;
  subtest $name => sub {
    my $dir = tempdir(CLEANUP => 1);
    make_path("$dir/lib/PODPilot");
    my $module = slurp("$template/lib/PODPilot/Notice.pm");
    my $config = decode_json(slurp("$template/notice.json"));
    $mutate->(\$module, $config, $dir);
    write_file("$dir/lib/PODPilot/Notice.pm", $module);
    write_file("$dir/page.json", encode_json($config));
    my $err = gensym;
    my $pid = open3(undef, my $out, $err, $^X, $tool, "$dir/page.json");
    my $output = do { local $/; <$out> // '' };
    my $error = do { local $/; <$err> // '' };
    waitpid $pid, 0;
    my $status = $?;
    if ($failure) {
      isnt $status, 0, 'the CLI fails';
      like $error, $failure, 'diagnoses the cause';
      if ($inspect_failure) {
        $inspect_failure->($error, $output);
      }
    }
    else {
      is $status, 0, "the CLI passes: $error";
      like $output, qr/ok: PODPilot::Notice/, 'identifies the verified page';
      for my $id (sort keys %{ $config->{examples} // {} }) {
        like $output, qr/^ok: PODPilot::Notice example \Q$id\E$/m, "shows that $id ran";
      }
    }
    ok !-e "$dir/loaded-during-parse", 'invalid POD was not loaded during parsing';
  };
}

check_case 'visible example and external expectation', sub {}, undef;
check_case 'renaming the human heading does not change the runnable example', sub {
  ${$_[0]} =~ s/Give a notice a title/Label the workshop announcement/;
}, undef;
check_case 'example source is not changed before execution', sub {
  # The example prints its own file, including an actual tab byte.
  # Expanding tabs or injecting a wrapper produces different stdout.
  my $code = "    open my \$src, '<:raw', \$0 or die \$!;\n"
    . '    print do { local $/; <$src> }; # tab:' . "\t" . "end\n";
  ${$_[0]} =~ s/    use PODPilot::Notice \(\);.*?(?=\n=cut)/$code/s;
  $_[1]{examples}{'workshop-title'}{stdout} = $code;
}, undef;
subtest 'pod2text shows heading and code, not marker or ID' => sub {
  open my $pod, '-|', 'pod2text', "$template/lib/PODPilot/Notice.pm" or die "pod2text: $!";
  my $rendered = do { local $/; <$pod> // '' };
  ok close($pod), 'pod2text exited successfully';
  like $rendered, qr/Give a notice a title/, 'heading is written for readers';
  like $rendered, qr/print PODPilot::Notice::title/, 'only visible example code is shown';
  unlike $rendered, qr/workshop-title|overnet-example/, 'marker and ID are not rendered';
};
my $new_pod = <<'POD';
=head2 new

Create a notice fixture.

=head3 Args

None

=head3 Returns

A notice object.

=head3 Failures

No fixture-specific errors.

POD

check_case 'declared public constructor must have POD even when Moo generates it', sub {
  my ($code, $config) = @_;
  $$code =~ s/use v5[.]40;/use v5.40;\nuse Moo;/;
  $config->{public_constructor} = JSON::PP::true;
}, qr/missing method heading for 'new'/;
check_case 'documented generated Moo constructor is a public entry', sub {
  my ($code, $config) = @_;
  $$code =~ s/use v5[.]40;/use v5.40;\nuse Moo;/;
  $$code =~ s/=cut/$new_pod=cut/;
  $$code =~ s/    print PODPilot/    my \$object = PODPilot::Notice->new;\n    die "not a notice" if !\$object->isa("PODPilot::Notice");\n    print PODPilot/;
  $config->{public_constructor} = JSON::PP::true;
}, undef;
check_case 'documented public constructor must resolve to an implementation', sub {
  my ($code, $config) = @_;
  $$code =~ s/=cut/$new_pod=cut/;
  $config->{public_constructor} = JSON::PP::true;
}, qr/has no method 'new'/;
check_case 'a factory-only class can leave a generated constructor undocumented', sub {
  my ($code, $config) = @_;
  my $factory_pod = $new_pod =~ s/=head2 new/=head2 make/r;
  $$code =~ s/use v5[.]40;/use v5.40;\nuse Moo;\n\nsub make { return __PACKAGE__->new; }/;
  $$code =~ s/=cut/$factory_pod=cut/;
  $$code =~ s/    print PODPilot/    my \$object = PODPilot::Notice->make;\n    die "not a notice" if !\$object->isa("PODPilot::Notice");\n    print PODPilot/;
  push @{ $config->{methods} }, 'make';
}, undef;
check_case 'public constructor declaration is not duplicated in methods', sub {
  $_[1]{public_constructor} = JSON::PP::true;
  push @{ $_[1]{methods} }, 'new';
}, qr/use public_constructor instead of listing 'new'/;
check_case 'constructor declaration is a JSON boolean, not prose', sub {
  $_[1]{public_constructor} = 'yes';
}, qr/public_constructor must be a JSON boolean/;

check_case 'Args can combine a Perl variable and a plain named option', sub {
  ${$_[0]} =~ s/=back/=item C<max-length> (optional)\n\nLimit the length of the label.\n\n=back/;
}, undef;
check_case 'old Arguments heading is rejected', sub {
  ${$_[0]} =~ s/=head3 Args/=head3 Arguments/;
}, qr/uses the reserved 'Args' heading/;
check_case 'Args does not accept freeform prose', sub {
  ${$_[0]} =~ s/=over 4.*?=back/Pass the title text./s;
}, qr/Args needs either 'None' or one list/;
check_case 'None cannot be combined with an argument list', sub {
  ${$_[0]} =~ s/=over 4/None\n\n=over 4/;
}, qr/Args needs either 'None' or one list/;
check_case 'an argument needs a required or optional label', sub {
  ${$_[0]} =~ s/ \(required\)//;
}, qr/use '=item C<argument> \(required\)' or '\(optional\)'/;
check_case 'unknown argument label is rejected', sub {
  ${$_[0]} =~ s/\(required\)/(sometimes)/;
}, qr/use '=item C<argument> \(required\)' or '\(optional\)'/;
check_case 'each argument needs its own explanation', sub {
  ${$_[0]} =~ s/Pass the text you want to use as the title\.\n\n//;
}, qr/explain argument '\$text'/;
check_case 'repeated argument names are rejected even with changed spelling', sub {
  ${$_[0]} =~ s/=back/=item C<text> (optional)\n\nA duplicate description.\n\n=back/;
}, qr/duplicate argument 'text'/;

check_case 'heading absent from inventory', sub {
  ${$_[0]} =~ s/=head2 title/=head2 wrong/;
}, qr/not in methods/;
check_case 'heading and inventory agree about a nonexistent method', sub {
  ${$_[0]} =~ s/=head2 title/=head2 wrong/;
  $_[1]{methods} = ['wrong'];
}, qr/has no method 'wrong'/;
check_case 'a real underscore-prefixed helper cannot be listed as public', sub {
  my ($code, $config) = @_;
  $$code =~ s/^1;/sub _internal { return 1; }\n\n1;/m;
  $$code =~ s/=head2 title/=head2 _internal/;
  $config->{methods} = ['_internal'];
}, qr/private method '_internal' cannot be in the public API inventory/;
check_case 'an underscore-prefixed API heading is rejected on its own', sub {
  my ($code) = @_;
  $$code =~ s/^1;/sub _internal { return 1; }\n\n1;/m;
  $$code =~ s/=head2 title/=head2 _internal/;
}, qr/private method '_internal' cannot be documented as public/;
check_case 'missing required page section fails before loading module', sub {
  my ($code, undef, $dir) = @_;
  $$code =~ s/=head1 SYNOPSIS/=head1 USAGE/;
  $$code =~ s/use v5[.]40;/use v5.40; BEGIN { open my \$f, '>', '$dir\/loaded-during-parse' or die \$!; }/;
}, qr/expected section SYNOPSIS/;
check_case 'wrong section order', sub {
  ${$_[0]} =~ s/=head1 NAME/=head1 NOW/;
}, qr/expected section NAME/;
check_case 'missing failure behavior', sub {
  ${$_[0]} =~ s/=head3 Failures.*?(?==head3 Give a notice a title)//s;
}, qr/requires Args, Returns, Failures/;
check_case 'placeholder is not a purpose', sub {
  ${$_[0]} =~ s/Use this when[^\n]+/Public API entry point./;
}, qr/placeholder/;
check_case 'missing block', sub {
  ${$_[0]} =~ s/    use PODPilot::Notice \(\);.*?(?==cut)//s;
}, qr/no following visible code block/;
check_case 'malformed marker', sub {
  ${$_[0]} =~ s/=for overnet-example workshop-title/=for overnet-example BAD ID/;
}, qr/expected '=for overnet-example id'/;
check_case 'marker cannot contain extra source lines', sub {
  ${$_[0]} =~ s/=for overnet-example workshop-title/=for overnet-example workshop-title\n    print "not visible";/;
}, qr/expected '=for overnet-example id'/;
check_case 'duplicate marker', sub {
  my ($start) = ${$_[0]} =~ /(=for overnet-example.*?)(?==cut)/s;
  ${$_[0]} =~ s/=cut/=head3 Another example\n\n$start=cut/;
}, qr/duplicate example 'workshop-title'/;
check_case 'marker outside a method', sub {
  ${$_[0]} =~ s/=head1 SYNOPSIS/=head1 SYNOPSIS\n\n=for overnet-example outside/;
}, qr/marker must be inside an API method/;
check_case 'another formatter directive cannot separate a marker and block', sub {
  ${$_[0]} =~ s/(=for overnet-example workshop-title)/$1\n\n=for comment not executable/;
}, qr/must immediately precede a visible code block/;
check_case 'a begin/end pair is not a supported marker', sub {
  ${$_[0]} =~ s/=for overnet-example workshop-title/=begin overnet-example\n\nworkshop-title\n\n=end overnet-example/;
}, qr/expected '=for overnet-example id'/;
check_case 'ordinary prose in marked code', sub {
  ${$_[0]} =~ s/    use PODPilot::Notice \(\);/Not Perl\n/;
}, qr/must immediately precede a visible code block/;
check_case 'wrong output reports the location and both results', sub {
  $_[1]{examples}{'workshop-title'}{stdout} = "Notice: Meeting\n";
}, qr/stdout mismatch at byte 9\n  expected: "Notice: Meeting\\n"\n  actual:   "Notice: Workshop\\n"/;
check_case 'stdout excerpts escape controls and are bounded', sub {
  my ($code, $config) = @_;
  my $example = '    print "A" x 200, pack("C*", 27, 0, 9, 34, 92), "A" x 200;' . "\n\n";
  $$code =~ s/    use PODPilot::Notice \(\);.*?(?==cut)/$example/s;
  $config->{examples}{'workshop-title'}{stdout} = ('A' x 200) . ("\n" x 200);
}, qr/stdout mismatch at byte 201/, sub {
  my ($error) = @_;
  like $error, qr/expected: \.\.\."A{12}\\n/, 'shows the expected bytes near the difference';
  like $error, qr/actual:   \.\.\."A{12}\\x1b\\x00\\t/, 'shows the actual bytes near the difference';
  unlike $error, qr/[\e\0\t]/, 'contains no raw control characters from the example';
  cmp_ok length($error), '<', 500, 'does not dump the full output';
};
check_case 'stdout can differ only by a missing suffix', sub {
  $_[1]{examples}{'workshop-title'}{stdout} = "Notice: Workshop\n!";
}, qr/stdout mismatch at byte 18\n  expected: \.\.\."e: Workshop\\n!"\n  actual:   \.\.\."e: Workshop\\n"/;
check_case 'missing expectation', sub {
  $_[1]{examples} = {};
}, qr/missing external expectation/;
check_case 'expected example removed from page', sub {
  ${$_[0]} =~ s/=for overnet-example workshop-title\n\n//;
}, qr/no marked example/;
check_case 'optional example really can be absent', sub {
  ${$_[0]} =~ s/=head3 Give a notice a title.*?(?==cut)//s;
  delete $_[1]{examples};
}, undef;
check_case 'timed-out example is not a green result', sub {
  ${$_[0]} =~ s/    print PODPilot/    sleep 10;\n    print PODPilot/;
  $_[1]{timeout} = 1;
}, qr/timed out/;
check_case 'example with nonzero exit is not a green result', sub {
  ${$_[0]} =~ s/    print PODPilot/    exit 2;\n    print PODPilot/;
}, qr/example 'workshop-title'.*failed/;
check_case 'ordinary indented blocks are never executed', sub {
  ${$_[0]} =~ s/    my \$label = [^\n]+/    die "not a runnable example";/;
  ${$_[0]} =~ s/=cut/=head3 Example: not runnable\n\n    die "do not run this either";\n\n=cut/;
}, undef;
check_case 'landing page requires no invented methods or synopsis', sub {
  ${$_[0]} =~ s/=head1 SYNOPSIS.*?(?==head1 DESCRIPTION)//s;
  ${$_[0]} =~ s/=head1 SUBROUTINES\/METHODS.*?(?==cut)/=head1 WHERE TO START\n\nRead the notice tutorial.\n\n/s;
  $_[1]{profile} = 'landing';
  delete @{$_[1]}{qw(methods examples)};
}, undef;
done_testing;
