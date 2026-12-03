#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# End-to-end smoke test of the compose stack. Brings it up with generated
# secrets on spare ports, checks the endpoints, and always tears it down.
#
# COMPOSE overrides the compose command, for example COMPOSE="docker compose".

set -euo pipefail

cd "$(dirname "$0")/.."
COMPOSE=${COMPOSE:-${PODMAN:-podman} compose}
TIMEOUT=${SMOKE_TIMEOUT:-240}
HARMONY_PORT=${SMOKE_HARMONY_PORT:-18080}
POCKET_ID_PORT=${SMOKE_POCKET_ID_PORT:-11411}
PROJECT=harmony-smoke

workdir=$(mktemp -d)
envfile=$workdir/env
cat > "$envfile" <<EOT
POSTGRES_PASSWORD=$(openssl rand -hex 24)
POCKET_ID_ENCRYPTION_KEY=$(openssl rand -base64 32)
HARMONY_PORT=$HARMONY_PORT
POCKET_ID_PORT=$POCKET_ID_PORT
POCKET_ID_APP_URL=http://localhost:$POCKET_ID_PORT
EOT

compose() { $COMPOSE -p "$PROJECT" --env-file "$envfile" "$@"; }

cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        echo "smoke test failed; container logs follow" >&2
        compose logs --tail 40 >&2 || true
    fi
    compose down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$workdir"
    exit "$status"
}
trap cleanup EXIT

fetch() { curl -fsS --max-time 5 "$1"; }

wait_for() { # description, url
    local deadline=$((SECONDS + TIMEOUT))
    until fetch "$2" >/dev/null 2>&1; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "timed out waiting for $1 ($2)" >&2
            return 1
        fi
        sleep 2
    done
    echo "ok: $1"
}

compose up -d --build

base=http://localhost:$HARMONY_PORT
wait_for "harmony /readyz" "$base/readyz"
[ "$(fetch "$base/healthz")" = ok ]
echo "ok: /healthz"
[ "$(fetch "$base/readyz")" = ready ]
echo "ok: /readyz"
fetch "$base/" | grep -q Harmony
echo "ok: / serves the web client"
[ "$(curl -s -o /dev/null -w '%{http_code}' "$base/.well-known/nope")" = 404 ]
echo "ok: /.well-known/ does not fall back to the web client"
wait_for "pocket-id discovery" "http://localhost:$POCKET_ID_PORT/.well-known/openid-configuration"

echo "smoke test passed"
