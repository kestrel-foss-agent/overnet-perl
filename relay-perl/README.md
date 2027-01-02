# Overnet Relay Perl

Perl reference implementation workspace for the Overnet relay, relay sync, deploy wrappers, and relay-backed IRC integration gate.

GitHub: <https://github.com/overnet-project/overnet-perl/tree/main/relay-perl>

This distribution depends on [core-perl](https://github.com/overnet-project/overnet-perl/tree/main/core-perl) for shared core, authority, and program runtime modules.
Install the Overnet-Core and Overnet-Relay Perl distributions for the Perl interpreter that runs the commands.
The systemd examples expect the installed commands on the service executable search path.

## Scope

This distribution owns:

- `Overnet::Relay` and the relay module tree
- relay persistence, backup, and sync CLIs
- authoritative relay helpers
- relay deploy packaging and canary topology assets
- relay-backed IRC integration and release-gate tests

Shared core validation and runtime code live in [core-perl](https://github.com/overnet-project/overnet-perl/tree/main/core-perl).

## What the relay stores

The generic `volunteer-basic` relay accepts up to **10,000 retained events**
by default. Set `--max-events N` on the CLI or `max_events` in Perl. The
relay publishes the effective value in `overnet.limits.max_events` in NIP-11.
The systemd example exposes `OVERNET_RELAY_MAX_EVENTS`.

At capacity, publications that need another slot return `unavailable`.
They leave existing records intact. Duplicates stay idempotent and a newer
version of the same addressable record can replace its predecessor. Lowering
the limit on an existing store preserves all retained records. Increase the
limit or free space under your retention policy to resume growth. Allow
extra disk space for the database, its journal and backups. The event count
does not bound total disk or memory use or promise a retention period.
Use the relay admission methods for publications and sync. Raw store writes
and the inherited test helper `inject_event` bypass these checks.

The relay CLIs default to SQLite with local databases `relay.sqlite` and
`authority-relay.sqlite`, respectively. Set `--database PATH` to select a
persistent path, or `--store-backend memory` for deliberately ephemeral
tests. Both packaged relay units use separate databases on their persistent
volumes. The event and local admission/retention evidence share a transaction.
SQLite has a bounded 100ms writer busy wait; a storage failure is reported
as unavailable, not as accepted. An uncertain commit outcome requires reopening
and inspecting the durable state before retrying. No legacy log migration is
required; `--store-file PATH` explicitly selects the experimental append log.

### Optional PostgreSQL backend

Install [Net::Nostr::RelayStore::Postgres 0.001000 or newer](https://metacpan.org/release/NHUBBARD/Net-Nostr-RelayStore-Postgres-0.001000)
and its DBD::Pg dependency for a native deployment. The packaged relay image
includes the PostgreSQL client library and driver, not a database server.
Provision a dedicated database (or dedicated schema) for each relay, using a
role able to create and write its own tables. Select it explicitly:

```sh
overnet-relay.pl --store-backend postgres --database 'dbi:Pg:dbname=overnet;host=db.example.test;sslmode=verify-full;connect_timeout=5'
```

The authority relay accepts the same storage arguments; retain its other
required configuration. Set `OVERNET_RELAY_STORE_BACKEND=postgres` and the
DSN in `OVERNET_RELAY_DATABASE` in a native systemd deployment. Use
libpq's normal user, password-file and certificate configuration, without
putting passwords in the DSN, service unit or process arguments. For a
remote database, configure certificate verification and the trust root.

Each SQL backend composes Net::Nostr's event store with Overnet's local
evidence on a single owned connection. PostgreSQL uses serializable write
transactions, a 100ms lock timeout, a 5-second statement timeout and
server cursors. This bounds server-side lock and statement waits, not the
entire cost of a failed network connection. Use one relay writer per
database or dedicated schema. PostgreSQL's discard-marker index uses a
fixed-size digest to accommodate long valid object IDs; the original
exact key remains stored and is checked to prevent mistaken identity.
No SQLite-to-PostgreSQL migration is provided. Back up the dedicated
database or schema using PostgreSQL's normal backup tools, including both
Net::Nostr tables and Overnet evidence in a consistent snapshot.

The shared SQL integration tests run without PostgreSQL by default. To
exercise both stores, provide `OVERNET_TEST_POSTGRES_DSN` for a **disposable
test database**, using appropriate libpq credential configuration. The
tests create and remove their own temporary schemas and CI exercises both
backends, including the coverage gate.

## Replication and recovery

Sync compares event IDs with a peer. Select peers and filters that may learn
that inventory. In-process sync uses the relay's anonymous visibility checks
and requires open query and sync policies for the local inventory. Both modes
reject protected events and events outside the selected filter before
republishing. Copying an event gives a replica no signing keys, live
sessions or authority over a channel.

Check `rejected_ids` and `unresolved_ids` even on a completed pass. Over
WebSocket, `stored_ids` counts only explicit `accepted: stored` replies.
The authority relay can accept ordinary messages without that detail.
Verify a copy at the destination, as in the [canary check](deploy/canary/README.md).

`bin/overnet-relay-backup.pl` makes a **plaintext** recovery copy for the
same operator. Pause writes and use trusted private storage. The backup
includes local receipts and may include older records in the append log.
New stores and backups are owner-only. Protect existing stores separately.
The tool checks the staged log and signatures of retained events before
replacing the previous backup. It cannot authenticate local receipts, prove
that no records are missing or identify the newest backup. Compare a restore
with independent trusted evidence before resuming authority. Use separate
encrypted storage where required.

For SQLite, stop the relay cleanly before making a filesystem backup. Use
SQLite's backup API or copy the complete quiescent database after confirming
that no other process is using it; do not copy only the main file while a
journal or WAL is active. Restore to a new database path with the relay stopped,
then verify both retained events and admission receipts. The existing backup
CLI is for the explicit legacy append-log backend only, not SQL storage.

## Hosted channels

The authority CLI and Podman unit keep ordinary content by default. To
opt into eviction, set `--max-content-events N`. The next ordinary
publication can drop older content above that limit, including records
already in the store. Group controls, snapshots and delegation grants are
retained separately. Plan capacity for that history.
A generic store with automatic eviction cannot serve as the authority store.

Static channels continue to use their configured authority. For a dedicated
named deployment, the Perl builder accepts a `naming` option with two trusted
callbacks and requires a single configured snapshot key.

- `resolve($group_id)` returns a current verified naming result for the
  provisioned object. Return no route on suspension, clock uncertainty,
  conflict or incomplete recovery.
- `activation_for($group_id, $grant_id)` returns the live session activation
  from the core grant verifier. A restored or republished grant cannot
  supply this evidence. Issue a fresh session after each reactivation.

The relay checks the assigned key, endpoint, proof lifetime, initial operator
and historical evidence. It preserves the original classification of snapshots
and delegated actions even if a key changes roles. The host still owns
registration, fencing, safe transfer and verification of complete recovery.
Only use the relay where the deployment enforces the required read access.
The CLI provides static hosting only. Generic sync and the backup command
cannot perform a hosting move.

## Container Deployment

The relay includes a minimal, security-focused container image and rootless
Podman Quadlet units for its generic and authority roles. See the
[Podman and Quadlet deployment guide](deploy/podman/README.md) for image builds,
installation, configuration, persistence, security controls, and automated
Fedora base-image updates.

## Tests

Run the full relay-heavy verification path with:

```bash
prove -lr t
```

The default release gate is `bin/overnet-release-gate.pl`.

It runs the IRC verification path:

- `t/spec-conformance-irc-server.t`
- `t/program-irc-server.t`
- `t/program-irc-server-relay.t`
- `t/program-irc-server-relay-fault.t`
- `t/program-irc-server-relay-failover.t`
- `t/relay-live.t`
- `t/relay-sync-live.t`
- `t/deploy-restore-drill-live.t`

Run the default release gate with:

```bash
perl bin/overnet-release-gate.pl
```

## Related Components

- [spec](https://github.com/overnet-project/spec)
- [core-perl](https://github.com/overnet-project/overnet-perl/tree/main/core-perl)
- [adapter-irc-perl](https://github.com/overnet-project/overnet-perl/tree/main/adapter-irc-perl)
- [irc-server](https://github.com/overnet-project/irc-server)

## AI Usage

Overnet is a human-led project developed extensively using AI agents.
