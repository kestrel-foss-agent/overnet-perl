# Overnet Perl

This monorepo contains the Perl reference implementation components developed
together as the Overnet platform. Each component can be built independently:

- `core-perl/` - shared validation, authority, and program runtime libraries
- `relay-perl/` - relay, synchronization, deployment, and recovery tooling
- `adapter-irc-perl/` - IRC protocol adapter
- `adapter-postfix-perl/` - standalone inbound Postfix adapter
- `adapter-dovecot/` - standalone read-only Dovecot storage plugin (native C)
- `overnet-perl-style/` - shared Perl development standards and tooling

Overnet applications are maintained in separate repositories.
The authoritative protocol specification remains in the separate
[`spec`](https://github.com/overnet-project/spec) repository.

## The three pillars in this repository

The [design goals](https://github.com/overnet-project/spec/blob/main/docs/decisions.md#spec-three-pillars)
guide these checks in the current implementation.

- **User control and workspaces.** The [auth agent](core-perl/README.md#auth-agent)
  binds approvals to a program and key. The [runtime](core-perl/README.md#sharing-a-program-runtime)
  checks which instances may read private messages or use secrets.
- **Community governance.** [Naming verification](core-perl/README.md#naming-verification)
  identifies each hosting assignment. A [named channel](relay-perl/README.md#hosted-channels)
  keeps its roles and bans across a move and requires fresh grants for new actions.
- **Open, contributed infrastructure.** Operators can [limit relay storage](relay-perl/README.md#what-the-relay-stores).
  [Replicas and backups](relay-perl/README.md#replication-and-recovery) carry
  data without giving their operators permission to act for the community.

## Development

Run tests from the distribution directory with its dependencies installed. For
example, to run the Core tests from the repository root:

```bash
cd core-perl
prove -lr t/ xt/author/
```

Consult the relevant component README and tests before changing a component.

Third-party GitHub Actions are pinned to full commit SHAs, with release comments
kept beside the pins for review. `t/github-actions-pinning.t` enforces that
policy across every workflow, and Dependabot proposes weekly updates to the
pinned references.

## AI Usage

Overnet is a human-led project developed extensively using AI agents.
