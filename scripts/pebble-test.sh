#!/usr/bin/env bash
# Runs the `pebble` test-suite against a Pebble server in a container
# (podman, rootless is fine; or docker with CONTAINER=docker).
#
#   scripts/pebble-test.sh            # Pebble 2.10.3
#   PEBBLE_VERSION=2.9.0 scripts/pebble-test.sh
#
# Pebble validates every challenge (PEBBLE_VA_ALWAYS_VALID=1), so no DNS
# record is published: the test checks the client side of the dance.
# It rejects 5% of the nonces (PEBBLE_WFE_NONCEREJECT, in percents), which the
# client is expected to retry.
set -euo pipefail

CONTAINER="${CONTAINER:-podman}"
PEBBLE_VERSION="${PEBBLE_VERSION:-2.10.3}"
PEBBLE_PORT="${PEBBLE_PORT:-14000}"
NAME="acme-not-a-joke-pebble-$$"

certs="$(mktemp -d)"
cleanup() {
    "$CONTAINER" rm -f "$NAME" >/dev/null 2>&1 || true
    rm -rf "$certs"
}
trap cleanup EXIT

"$CONTAINER" run -d --name "$NAME" \
    -p "127.0.0.1:${PEBBLE_PORT}:14000" \
    -e PEBBLE_VA_ALWAYS_VALID=1 \
    -e PEBBLE_VA_NOSLEEP=1 \
    -e PEBBLE_WFE_NONCEREJECT="${PEBBLE_WFE_NONCEREJECT:-5}" \
    "ghcr.io/letsencrypt/pebble:${PEBBLE_VERSION}" >/dev/null

# the root of Pebble's own TLS certificate (for localhost)
"$CONTAINER" cp "$NAME:/test/certs/pebble.minica.pem" "$certs/pebble.minica.pem"

directory="https://localhost:${PEBBLE_PORT}/dir"
for _ in $(seq 1 30); do
    curl -sf --cacert "$certs/pebble.minica.pem" "$directory" >/dev/null && break
    sleep 1
done

ACME_PEBBLE_DIRECTORY="$directory" SYSTEM_CERTIFICATE_PATH="$certs" \
    cabal test pebble --test-show-details=direct
