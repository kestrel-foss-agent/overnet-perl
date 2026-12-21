use strict;
use warnings;

use FindBin qw($Bin);
use Test::More;

sub slurp {
    my ($relative) = @_;
    open my $fh, '<', "$Bin/../$relative" or die "$relative: $!";
    local $/;
    return <$fh>;
}

my $relay = slurp('.github/workflows/relay-container.yml');
my ($verify) = $relay =~ /(^  build-and-smoke:\n.*?)(?=^  publish:)/ms;
my ($publish) = $relay =~ /(^  publish:\n.*?)(?=^  sbom:)/ms;
like $verify, qr/^    cache-mode: read$/m, 'verification cannot save caches';
like $verify, qr/if: github[.]event_name == 'pull_request'\s+uses: [.]\/[.]github\/actions\/relay-pr-build\s+with:\s+mode: read/m,
    'only the pull request verification step reads the shared image';
like $publish, qr/^    cache-mode: none$/m, 'publish job has no cache access';
like $publish, qr/podman build --no-cache/, 'a new published relay is built fresh';
unlike $publish, qr/relay-pr-build|actions\/cache|RELAY_DEPS_BASE|RELAY_TOOLCHAIN_BASE/,
    'publish steps cannot use the shared dependency image';

like $publish, qr/podman pull "\$repository\@\$existing_digest"/,
    'recovery still pulls the already published immutable digest';
like $publish, qr/[.]commit-image[.]outputs[.]exists != 'true'/,
    'the fresh build is conditional on no existing commit image';

my $seed = slurp('.github/workflows/relay-dependency-cache.yml');
like $seed, qr/github[.]repository == 'overnet-project\/overnet-perl' && github[.]ref == 'refs\/heads\/main'/,
    'only the upstream trusted default branch can seed the shared image';
unlike $seed, qr/pull_request|workflow_dispatch|registry|quay-publish|secrets[.]/, 'seed workflow has no untrusted or publish path';

my $action = slurp('.github/actions/relay-pr-build/action.yml');
like $action, qr/if: inputs[.]mode == 'seed' && steps[.]dependencies[.]outputs[.]source == 'fresh' && steps[.]cache[.]outputs[.]cache-hit != 'true'/,
    'only the trusted seed can save a new exact key';
unlike $action, qr/restore-keys:/, 'there is no less exact cache fallback';
like $action, qr/\[\[ "\$EXACT_HIT" == true && -s "\$archive" \]\]/,
    'a candidate needs an exact hit before it can be loaded';
like $action, qr/== "\$DIGEST"/, 'loaded archive must match the input fingerprint';
done_testing;
