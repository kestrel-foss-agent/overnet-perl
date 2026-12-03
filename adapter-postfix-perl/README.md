# Overnet Postfix adapter

Standalone, inbound-only integration with an existing Postfix service. It
does not implement SMTP, run a public listener, provision accounts, or depend
on the Overnet email server. Postfix still owns its queue. This is an
experimental extraction of the existing isolated intake, not a deployment
recipe.

The bundled Python module handles local libmilter callbacks, the private
durable intake-token ledger, and validation of a one-recipient Postfix pipe
stream. It delegates storage to an operator-configured backend program.
Keep the token/header, CRLF, routing, and privilege constraints of the
[reference intake lab](https://github.com/overnet-project/email-server/tree/main/lab/inbound-mta).
The adapter preserves its defined callback byte representation, not the
original SMTP wire stream. No queue-ID-only delivery identity is inferred.

An embedding supplies a fixed argument vector to `main(backend=...)` or
`deliver(..., backend=...)`. The subprocess receives the trusted config
path and bounded JSON metadata (`source_id`, `idempotency_key`, `recipient`,
`received_at`) as two arguments, and exact MIME bytes on stdin. It must exit
zero and emit exactly `received\n` only after durable custody. Every other
result defers. The configured backend must be trusted; this is not an IPC
sandbox. The original token is reused for retries; the storage backend must
commit receipt and idempotency together.

A Perl backend can use `Overnet::Adapter::Postfix->run_pipe` with
`args => \@ARGV, input => \*STDIN, output => \*STDOUT, receive => sub { ... }`.
The callback receives config, delivery metadata, and raw bytes. On success,
return `{status => 'received', receipt => {entry_id => ..., content_sha256 => ...,
received_at => ...}}`. The adapter checks digest and original timestamp
before acknowledging. The callback may return a refusal or raise an exception
to defer. The reference mail server supplies the actual Store implementation.

Run the distribution tests on Linux:

```sh
perl Makefile.PL && make test
python3 -m venv /tmp/overnet-postfix-test
/tmp/overnet-postfix-test/bin/pip install --require-hashes -r share/requirements.txt
/tmp/overnet-postfix-test/bin/python t/test-intake.py
```

The Python tests use real SQLite and libmilter callbacks without a Postfix
daemon. Installing pymilter requires Python headers and libmilter development
files. The reference email server's separate real Postfix lab checks the
full queue retry and mailbox readback.
