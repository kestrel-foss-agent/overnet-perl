# Write POD examples that run in CI

The checker runs the exact Perl code readers see in each marked example and
compares its output with the expected result stored outside the POD. That catches
examples that stop working as the code changes. Write the page for people: a
passing check can't tell you whether the explanation is clear or the rest is true.
Runnable examples don't replace the test suite: keep regressions and edge cases
in ordinary `.t` files.

**API page:** start with `=head1 NAME`, `SYNOPSIS`, `DESCRIPTION`, and
`SUBROUTINES/METHODS`, in that order. Use `=head2 method_name` for each
method. Give its purpose in plain language, then explain `=head3 Arguments`,
`Returns`, and `Failures`, in that order. An API entry must resolve to a real
subroutine or method, and its name cannot start with `_`.

**Landing page:** start with `NAME` and `DESCRIPTION`. Point readers to
what they should read next. No methods or runnable examples.

A `VERSION` section is optional on landing pages and prohibited on API pages.

## Mark a runnable example

Examples are optional. Under a method, give the example a readable heading.
Put the marker on its own line, then a blank line and one indented Perl block:

    =head3 Give a notice a title

    =for overnet-example workshop-title

        use PODPilot::Notice ();
        print PODPilot::Notice::title('Workshop'), "\n";

The marker is hidden in rendered POD. Give each example a unique ID that starts
with a lowercase letter and uses lowercase letters, digits, or hyphens.
The [complete example](examples/pod/lib/PODPilot/Notice.pm) pairs with a
[JSON manifest](examples/pod/notice.json) that selects the profile and module,
lists the API methods, and gives each marked ID its expected `stdout`.
Keep expectations and test setup out of the POD.

## Run the check

From the Perl Style directory on Linux with Perl 5.40+ and GNU coreutils:

    perl tools/check-pod docs/examples/pod/notice.json

Only the chosen page is checked. Each marked example must print exactly the
nonempty expected output, including line endings, and exit zero without stderr.
Missing or invalid markers, mismatches, and timeouts fail the check.

The [CI action](../configs/github-actions/check-pod/action.yml) is opt-in.
Run only trusted code on an unprivileged, disposable runner with read-only
permissions, no secrets, and no saved checkout credentials. It is not a sandbox.
