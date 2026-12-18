# Overnet Canary Relay Topology

This canary uses two relays and one IRC server to test public message
replication. Point IRC at `relay-a` (port 7448). Give `relay-b` (port 7449)
a separate store. Only A serves as the authority for this channel.

Use an isolated test network. Install the two example configurations
under `/etc/overnet` using the paths in their environment files. Replace
earlier filters that selected moderation events and snapshots before
starting the timers. The examples now pull kind `7800` messages for
`#relay-test` on `overnet-canary` in opposite directions. Only use synthetic
messages approved for both peers. A tag filter cannot enforce room privacy.

Check each service's health file, send a test message and verify its ID at
both relays. The first sync should fetch the missing ID. Repeat the pass
and check that `need_ids` is empty. Inspect both reports for errors,
`rejected_ids` and `unresolved_ids`. The authority relay can accept an
ordinary message without explicitly reporting storage, so `stored_ids`
alone cannot tell you whether the copy arrived.

If A fails, stop authoritative writes. Sync cannot supply trusted acceptance
receipts or activate grants at B. See [replication and recovery](../../README.md#replication-and-recovery).
