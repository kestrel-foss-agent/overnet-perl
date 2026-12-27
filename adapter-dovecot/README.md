# Overnet Dovecot adapter

A standalone native read-only storage plugin for **Dovecot CE 2.4.5**
on Linux/glibc. Dovecot owns IMAP and MIME parsing. The embedding supplies
mailbox contents and stable identifiers through a trusted local executable.
The plugin does not depend on Overnet Core, Email Server, Perl, or CPAN. Python 3
is used by the standalone test client and fixture only.

The plugin and IPC implementation were extracted from the
[Email Server read-only lab](https://github.com/overnet-project/email-server/tree/1137bb4c4445d60bd28941c0a721cacf4ef4b66a/lab/readonly-imap).
Email Server's Store helper, account authorization, and database-backed fixtures
remain there. This directory neither installs nor starts a daemon, serves a
network listener, or configures authentication. Do not expose the test process.

## Build and test

Build with a C compiler, make, pkg-config, OpenSSL and zlib development headers,
curl, and GNU tar and coreutils. The bootstrap downloads the official Dovecot
release, checks its pinned SHA-256, and installs only under the supplied empty
directory. Alternatively supply an existing matching build prefix. Runtime and
headers must both come from the same Dovecot build: the plugin uses a private
ABI, not a supported cross-version plugin interface.

```sh
./bootstrap-dovecot.sh /tmp/overnet-dovecot-245
make check DOVECOT_PREFIX=/tmp/overnet-dovecot-245/runtime
```

This builds `build/lib20_overnet_readonly_plugin.so` and exercises it with the
actual Dovecot IMAP executable over local pipes. The synthetic fixture checks
UIDVALIDITY, UIDNEXT, exact message bytes, nested MIME section and partial
literal reads, and that reads do not mark a message seen. Nothing is written
to an operator mailbox. It also checks that ordinary SELECT and BODY[] remain
read-only, that an IDLE client receives new-mail EXISTS before DONE, that
Maildir-only accounts remain writable, and that a mixed namespace is refused.
It also checks that a mailbox reset cannot return the replacement message to
an old session, and that rejecting APPEND or REPLACE leaves the next IMAP
command readable.
The native helper lifecycle test covers inherited limits and reaping.
Real Store and authenticated client integration are
separate consumer checks.

## Helper contract

The platform configuring Dovecot supplies absolute, trusted paths in
`OVERNET_IMAP_HELPER` and `OVERNET_IMAP_CONFIG`. The adapter execs the helper with
the config path as its only argument; no shell or client-supplied mailbox
selector is used. The config is opaque to the adapter. One helper process
receives one request on stdin and writes one response to stdout:

- `SNAPSHOT\n` returns `OK <uidvalidity> <uidnext> <count>\n` followed by exactly
  `count` lines of `<uid> <received_at>\n`. UIDs are positive, strictly increasing,
  and below UIDNEXT; timestamps are Unix seconds. The same UID must continue
  to name the same immutable message for the lifetime of UIDVALIDITY.
- `FETCH <uidvalidity> <uid>\n` returns `DATA <length>\n` followed by exactly
  that many original message octets. UIDVALIDITY identifies the mailbox
  generation observed by the selected IMAP session. The helper must check that
  generation in the same consistent read that resolves the UID and retrieves
  its bytes. A mismatch or a missing UID must produce no message data. The
  helper must exit successfully after all output; missing data or a nonzero
  exit fails the request rather than substituting mail. The older UID-only
  request is not supported: it cannot distinguish messages with reused UIDs.

An Overnet account needs a dedicated private, prefixless Overnet INBOX
namespace with no other namespaces. Mixing Overnet and Maildir in the same
account is rejected at initialization. The plugin can be loaded for ordinary
Maildir-only accounts without applying the Overnet command guard to them.

During IDLE, the mailbox polls for new entries at Dovecot's
`mailbox_idle_check_interval` and stops polling when IDLE ends or the mailbox
closes. The helper cannot raise its inherited CPU or address-space limits.
It is observed without reaping so that its private process group can be
cleaned up before releasing the numeric process ID.

The adapter exposes only INBOX, limits snapshots to 4,096 entries, limits
original messages to 10 MiB, and has a 10-second helper deadline. The Dovecot
index is disposable; the provider owns UID allocation, timestamps, and bytes.
Only append-only refresh is supported within a selected session. Dovecot may
project nonconforming message bytes when rendering IMAP literals. Exact storage
and projected bytes are different guarantees.

This contract is for a trusted local helper and a bounded read-only integration.
It is not a sandbox for third-party helper programs or a production mail recipe.

## AI Usage

Overnet is a human-led project developed extensively using AI agents.
