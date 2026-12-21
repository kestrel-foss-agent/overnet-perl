# Write a POD page a developer can use

Start with one task. What would someone try first? What information do they
have, what should they expect back, and what can still go wrong? A green check
does not answer those questions for the reader. Ask a developer new to the
module to try the task from the rendered page before expanding the pilot.

[Read the example page](examples/pod/lib/PODPilot/Notice.pm) next to its
[external checks](examples/pod/notice.json). To try it from the Perl Style
directory using Perl 5.40+ and GNU coreutils on Linux:

    perl tools/check-pod docs/examples/pod/notice.json

It prints the example ID it ran and exits nonzero if a check fails. Nothing
is scanned by default. Run once per manifest you choose to adopt.

## Choose the right shape

- **API page:** start with `=head1 NAME`, `SYNOPSIS`, `DESCRIPTION`, and
  `SUBROUTINES/METHODS` in that order. Under the last heading, use
  `=head2 method_name`. Start with a plain-language purpose, followed by
  `=head3 Arguments`, `Returns`, and `Failures`, each with an explanation.
  Say “takes no arguments” when that's true. Add optional method notes or
  additional top-level sections after the required ones. Explain guarantees
  precisely: acceptance by a relay, for example, does not prove delivery.
- **Landing page:** start with `NAME` and `DESCRIPTION`. Add useful navigation,
  not made-up methods or an empty synopsis. A landing page never executes
  its illustrations.

The external JSON manifest selects one module and profile. `lib` is its
library directory relative to the manifest, defaulting to `lib`. For API
pages, list the public method names you chose to document in `methods`. They
must match the method headings exactly and resolve on the loaded Perl
package. Inherited methods and generated accessors must be listed explicitly,
just like named subs. We do not infer that every internal sub is public. A
checked page covers its inventory, not all the public API of the distribution.

## When a code example is worth running

An illustration is just text unless you mark it. Use a heading that tells the
reader what they'll do. Under the method, put `=for overnet-example some-id`
on its own line, then a blank line and **one visible indented Perl block**:

    =head3 Give a notice a title

    =for overnet-example some-id

        use PODPilot::Notice ();
        print PODPilot::Notice::title('Workshop'), "\n";

The marker is data for the checker and is not shown in rendered POD. The ID
starts with a lowercase letter and uses lowercase letters, digits or hyphens.
Use it once per page; you can change the visible heading without changing the
ID. Put the known input (here, `'Workshop'`) in the example itself.
Write it as a short complete program: include any imports a reader needs.
Other examples, including the synopsis, are not executed.

In the manifest, give the ID a result, for example
`"examples": {"some-id": {"stdout": "Notice: Workshop\n"}}`. The text between
the quotes is what Perl should print, including the final newline. In this
first version that must be a nonempty output; a skipped or missing example
must not turn green merely by exiting zero. There are **no hidden example
bodies, setup directives, or test assertions in the POD**. Keep more complex
fixtures, failure tests and assertions in ordinary tests outside the page.

The checker first reads the page with Pod::Simple without loading the module.
Only after all headings, IDs and expectations agree does it load the selected
module in a child to check the inventory. It runs each marked verbatim block
as Perl in its own process, without prepended assertions or a copied example.
It requires exact stdout, empty stderr, and a zero exit. Misspelled inventory
entries, missing expectations, empty blocks, wrong output, and timeouts fail.
The default deadline per process is five seconds; set `timeout` in the
manifest to a whole number from 1 to 60. Keep outputs under 64 KiB per stream.

## CI ownership and trust

The reusable [check-pod action](../configs/github-actions/check-pod/action.yml)
uses the very same CLI. Its only input is the path to the caller's **reviewed
manifest**. Install the selected module's ordinary dependencies before calling
it. Use an ephemeral Linux runner with GNU timeout, minimal read-only
permissions, no secrets, and checkout with `persist-credentials: false`.
Never run this on privileged pull-request events or feed it third-party pages
retrieved at runtime. Example code and module initialization have the same
privileges as ordinary test code. A temporary working directory and timeout
are not a security sandbox; all subprocesses in this check share that directory.

Only the synthetic fixture is enabled in Perl Style CI. Do not add this
action to the default sync template. Adoption in Core Nostr and other
projects is a separate, deliberate opt-in. Shared policy belongs here;
real descriptions, inventories and disposable service fixtures belong with
the code they document. Even a fully passing suite checks only the examples
and claims actually exercised, not every sentence or how well it teaches.
