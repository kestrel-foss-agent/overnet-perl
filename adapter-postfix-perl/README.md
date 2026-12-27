# Overnet Postfix adapter

Standalone, inbound-only integration with an existing Postfix service. It
does not implement SMTP, run a public listener, provision accounts, or depend
on the Overnet email server. Postfix still owns its queue. This is an
experimental extraction of the existing isolated intake, not a deployment
recipe.

The Perl intake uses Sendmail::PMilter to handle local Postfix callbacks, the private
durable intake-token ledger, and validation of a one-recipient Postfix pipe
stream. It delegates storage to an operator-configured backend program.
Keep the token/header, CRLF, routing, and privilege constraints of the
[reference intake lab](https://github.com/overnet-project/email-server/tree/main/lab/inbound-mta).
The adapter preserves its defined callback byte representation, not the
original SMTP wire stream. No queue-ID-only delivery identity is inferred.

An embedding calls `Overnet::Adapter::Postfix::Intake::main` with
`args => \@ARGV, backend => [@command]`. The command must have a fixed argument vector. The subprocess receives the trusted config
path and bounded JSON metadata (`source_id`, `idempotency_key`, `recipient`,
`received_at`) as two arguments, and exact MIME bytes on stdin. It must exit
zero and emit exactly `received\n` only after durable custody. Every other
result defers. The configured backend must be trusted; this is not an IPC
sandbox. The original token is reused for retries; the storage backend must
commit the receipt and idempotency record together. Scope that record by
`(source_id, recipient, idempotency_key)`. Recipients of the same message
share the token, but each must get its own delivery. A retry for one
recipient reuses only that recipient's result. Never deduplicate by token alone.

A Perl backend can use `Overnet::Adapter::Postfix->run_pipe` with
`args => \@ARGV, input => \*STDIN, output => \*STDOUT, receive => sub { ... }`.
The callback receives config, delivery metadata, and raw bytes. On success,
return `{status => 'received', receipt => {entry_id => ..., content_sha256 => ...,
received_at => ...}}`. The adapter checks digest and original timestamp
before acknowledging. The callback may return a refusal or raise an exception
to defer. The reference mail server supplies the actual Store implementation.

The distribution requires Perl 5.40 or later, Sendmail::PMilter 1.28 or
later, DBI, and DBD::SQLite 1.60 or later with a SQLite runtime of 3.24.0
or later. Initialization checks the runtime before creating the ledger.
Use a ledger path without semicolons or control characters.
Delivery reads committed bindings without taking a writer lock.
The adapter does not require Python or libmilter. The
Milter endpoint is a local Unix socket; keep it in a restricted directory
and expose it only to the intended Postfix service. The adapter uses a
persistent sibling `.lock` file to serialize ownership. Leave that file in
place across restarts. It reclaims a stale socket after a definite connection
refusal, but will not replace a live listener or a non-socket file.
Configure Postfix to defer on filter failure, as in the reference lab.

Run the distribution tests on Linux:

```sh
cpanm --installdeps .
perl Makefile.PL && make test && make disttest
```

The distribution suite checks SQLite token custody and PMilter’s byte-level
callback behavior. The separate reference consumer lab runs real Postfix
queue retries and mailbox readback.

## AI Usage

Overnet is a human-led project developed extensively using AI agents.
