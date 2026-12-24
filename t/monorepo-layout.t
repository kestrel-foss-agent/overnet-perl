use 5.040;
use strict;
use warnings;

use File::Spec;
use FindBin;
use Test::More;

my $root = File::Spec->catdir($FindBin::Bin, File::Spec->updir);

my @components = qw(
    core-perl
    relay-perl
    adapter-irc-perl
    adapter-postfix-perl
    overnet-perl-style
);

for my $component (@components) {
    my $component_root = File::Spec->catdir($root, $component);
    ok -d $component_root,                                     "$component is present";
    ok -f File::Spec->catfile($component_root, 'Makefile.PL'), "$component remains an independent Perl distribution";
    ok !-d File::Spec->catdir($component_root, '.github', 'workflows'),
        "$component does not retain inactive nested workflows";
}

my $dovecot = File::Spec->catdir($root, 'adapter-dovecot');
ok -f File::Spec->catfile($dovecot,  'Makefile'),    'Dovecot remains an independent native component';
ok !-e File::Spec->catfile($dovecot, 'Makefile.PL'), 'Dovecot does not impose a CPAN package on the native plugin';
ok !-d File::Spec->catdir($dovecot, '.github', 'workflows'), 'Dovecot workflow is owned by the monorepo root';

for my $workflow (
    qw(
    adapter-dovecot-test.yml
    adapter-irc-mutation.yml
    adapter-irc-test.yml
    adapter-postfix-test.yml
    core-mutation.yml
    core-test.yml
    monorepo-test.yml
    relay-container.yml
    relay-mutation.yml
    relay-test.yml
    style-mutation.yml
    style-test.yml
    )
) {
    ok -f File::Spec->catfile($root, '.github', 'workflows', $workflow), "$workflow is active at the monorepo root";
}

for my $workflow (
    qw(
    adapter-irc-mutation.yml
    adapter-irc-test.yml
    adapter-postfix-test.yml
    core-mutation.yml
    core-test.yml
    relay-mutation.yml
    relay-test.yml
    )
) {
    my $content                 = _slurp(File::Spec->catfile($root, '.github', 'workflows', $workflow));
    my $dependency_steps        = () = $content =~ /name:\s+Install\s+dependencies/gmx;
    my $coherent_nostr_installs = () = $content =~ m{
    sh\s+[.]?/core-perl/maint/install-net-nostr[.]sh\s+--local-lib\s+~/perl5\s+--notest
  }gmx;
    is $coherent_nostr_installs, $dependency_steps,
        "$workflow refreshes every split Net::Nostr distribution in each dependency step";
}

for my $workflow (qw(burner-mutation.yml burner-test.yml)) {
    ok !-e File::Spec->catfile($root, '.github', 'workflows', $workflow),
        "$workflow remains owned by the standalone Burner repository";
}

my $gitignore = _slurp(File::Spec->catfile($root, '.gitignore'));
like $gitignore, qr{^/\.plx/$}mx, 'machine-local plx state is excluded from the monorepo';
like $gitignore, qr{^/spec$}mx,   'the machine-local specification checkout or symlink is excluded from the monorepo';
like $gitignore, qr{^/overnet-burner/$}mx, 'the standalone Burner checkout is excluded from the monorepo';

my $readme = _slurp(File::Spec->catfile($root, 'README.md'));
unlike $readme, qr{overnet-perl/tree/main/overnet-burner}mx,
    'the monorepo README does not claim Burner as a monorepo distribution';
unlike $readme, qr{\bAGENTS[.]md\b}mx, 'the monorepo README does not reference removed AGENTS.md files';

done_testing;

sub _slurp {
    my ($path) = @_;
    open my $fh, '<', $path
        or die "unable to open $path: $!";
    local $/ = undef;
    return <$fh>;
}
