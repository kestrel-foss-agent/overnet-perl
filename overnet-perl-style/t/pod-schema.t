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
  my ($name, $mutate, $failure) = @_;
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
    }
    else {
      is $status, 0, "the CLI passes: $error";
      like $output, qr/ok: PODPilot::Notice/, 'identifies the verified page';
    }
    ok !-e "$dir/loaded-during-parse", 'invalid POD was not loaded during parsing';
  };
}

check_case 'visible example and external expectation', sub {}, undef;
check_case 'heading absent from inventory', sub {
  ${$_[0]} =~ s/=head2 title/=head2 wrong/;
}, qr/not in methods/;
check_case 'heading and inventory agree about a nonexistent method', sub {
  ${$_[0]} =~ s/=head2 title/=head2 wrong/;
  $_[1]{methods} = ['wrong'];
}, qr/has no method 'wrong'/;
check_case 'missing required page section fails before loading module', sub {
  my ($code, undef, $dir) = @_;
  $$code =~ s/=head1 SYNOPSIS/=head1 USAGE/;
  $$code =~ s/use v5[.]40;/use v5.40; BEGIN { open my \$f, '>', '$dir\/loaded-during-parse' or die \$!; }/;
}, qr/expected section SYNOPSIS/;
check_case 'wrong section order', sub {
  ${$_[0]} =~ s/=head1 NAME/=head1 NOW/;
}, qr/expected section NAME/;
check_case 'missing failure behavior', sub {
  ${$_[0]} =~ s/=head3 Failures.*?(?==head3 Example)//s;
}, qr/requires Arguments, Returns, Failures/;
check_case 'placeholder is not a purpose', sub {
  ${$_[0]} =~ s/Use this when[^\n]+/Public API entry point./;
}, qr/placeholder/;
check_case 'missing block', sub {
  ${$_[0]} =~ s/    use PODPilot::Notice \(\);.*?(?==cut)//s;
}, qr/empty example/;
check_case 'malformed marker', sub {
  ${$_[0]} =~ s/Example: workshop-title/Example: /;
}, qr/Example: id/;
check_case 'ordinary prose in marked code', sub {
  ${$_[0]} =~ s/    use PODPilot::Notice \(\);/Not Perl\n/;
}, qr/visible code block/;
check_case 'wrong output', sub {
  $_[1]{examples}{'workshop-title'}{stdout} = "Wrong result\n";
}, qr/stdout mismatch/;
check_case 'missing expectation', sub {
  $_[1]{examples} = {};
}, qr/missing external expectation/;
check_case 'expected example removed from page', sub {
  ${$_[0]} =~ s/=head3 Example: workshop-title/=head3 Other details/;
}, qr/no marked example/;
check_case 'optional example really can be absent', sub {
  ${$_[0]} =~ s/=head3 Example: workshop-title.*?(?==cut)//s;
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
}, undef;
check_case 'landing page requires no invented methods or synopsis', sub {
  ${$_[0]} =~ s/=head1 SYNOPSIS.*?(?==head1 DESCRIPTION)//s;
  ${$_[0]} =~ s/=head1 SUBROUTINES\/METHODS.*?(?==cut)/=head1 WHERE TO START\n\nRead the notice tutorial.\n\n/s;
  $_[1]{profile} = 'landing';
  delete @{$_[1]}{qw(methods examples)};
}, undef;
done_testing;
