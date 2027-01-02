#!/usr/bin/env bash
# Exercise the packaged PostgreSQL client against a disposable database server.
# The server is never included in the relay image or published on a host port.
set -euo pipefail

IMAGE="${1:?usage: smoke-postgres.sh IMAGE}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PG_IMAGE="docker.io/library/postgres:17.12@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57"
network="overnet-pg-smoke-$$"
server="overnet-pg-db-$$"
temp="$(mktemp -d)"
export PGUSER=overnet_test PGPASSWORD=overnet-test-local-only

cleanup() {
  podman rm -f -v "$server" >/dev/null 2>&1 || true
  podman network rm "$network" >/dev/null 2>&1 || true
  rm -rf "$temp"
}
trap cleanup EXIT

podman network create "$network" >/dev/null
podman run --detach --name "$server" --network "$network" \
  --env POSTGRES_USER="$PGUSER" --env POSTGRES_PASSWORD="$PGPASSWORD" \
  --env POSTGRES_DB=relay "$PG_IMAGE" >/dev/null
deadline=$(( SECONDS + 90 ))
# TCP readiness avoids the temporary local-socket-only initialization server.
until podman exec "$server" pg_isready -h 127.0.0.1 -U "$PGUSER" -d relay; do
  if (( SECONDS > deadline )); then
    podman logs "$server"
    echo "PostgreSQL smoke server did not become ready" >&2
    exit 1
  fi
  sleep 1
done
podman exec --env PGPASSWORD "$server" createdb --host 127.0.0.1 --username "$PGUSER" authority

# Preserve the unit's actual relay role, listener, health and mount settings.
# Replace only the storage configuration and attach to the test network.
for role in relay authority; do
  unit="$HERE/overnet-relay.container"
  [[ "$role" == relay ]] || unit="$HERE/overnet-authority-relay.container"
  candidate="$temp/$(basename "$unit")"
  sed -e "/^\[Container\]$/a PodmanArgs=--network $network --env PGUSER --env PGPASSWORD" \
      -e "s|--database /[^ ]*/store[.]sqlite|--store-backend postgres --database dbi:Pg:dbname=$role;host=$server;connect_timeout=5|" \
      "$unit" > "$candidate"
  grep -q -- '--store-backend postgres' "$candidate"
  "$HERE/smoke-test.sh" "$IMAGE" "$candidate"
done
