#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# End-to-end check of the WebAssembly client (harmony-wasm) against the compose stack: brings the
# stack up on spare ports, signs a Pocket ID user in the way a script can (one-time access token
# instead of a passkey) and runs crates/harmony-wasm/tests/smoke.mjs under Node. That test signs in
# through the authorize redirects, enrols the session (key and ID-Cert), keeps it in a Web
# store, connects the gateway and waits for the event of a community it creates; then the chat
# client: a second user, a second device approved by the first, encrypted messages in a channel
# and a DM, a restart on the same store, and a look at the stored records (no plaintext secrets).
#
# WEB_DIR (default ../harmony-web) is the web client checkout the server image bundles.
# SMOKE_KEEP=1 leaves the stack running for a look; SMOKE_LOG=debug makes the client say more.

set -euo pipefail

cd "$(dirname "$0")/.."
export WEB_DIR=${WEB_DIR:-../harmony-web}
PODMAN=${PODMAN:-podman}
COMPOSE=${COMPOSE:-$PODMAN compose}
HARMONY_PORT=${SMOKE_HARMONY_PORT:-20010}
POCKET_ID_PORT=${SMOKE_POCKET_ID_PORT:-20011}
PROJECT=${SMOKE_PROJECT:-harmony-wasm-smoke}
IMAGE=${IMAGE:-localhost/harmony-dev}
TARGET_VOL=${HARMONY_CACHE:-harmony-cargo-target}
TIMEOUT=${SMOKE_TIMEOUT:-300}
work=$(mktemp -d)
envfile=$work/env
cat > "$envfile" <<EOT
POSTGRES_PASSWORD=$(openssl rand -hex 24)
POCKET_ID_ENCRYPTION_KEY=$(openssl rand -base64 32)
POCKET_ID_API_KEY=$(openssl rand -hex 32)
ADMIN_EMAIL=admin@example.org
HARMONY_PORT=$HARMONY_PORT
POCKET_ID_PORT=$POCKET_ID_PORT
POCKET_ID_APP_URL=http://localhost:$POCKET_ID_PORT
# The scripted sign-ins use one-time links, so nobody has a passkey.
HARMONY_REQUIRE_PASSKEY=false
EOT
# Own image name, so the stack does not replace the image of other work.
cat > "$work/override.yaml" <<EOT
services:
  harmony:
    image: localhost/harmony-server:wasm-smoke
EOT
compose() { $COMPOSE -p "$PROJECT" -f compose.yaml -f "$work/override.yaml" --env-file "$envfile" "$@"; }

cleanup() {
    status=$?
    [ -z "${link_maker:-}" ] || kill "$link_maker" 2>/dev/null || true
    [ "$status" -ne 0 ] && { echo "wasm smoke failed; logs follow" >&2; compose logs --tail 40 >&2 || true; }
    if [ -z "${SMOKE_KEEP:-}" ]; then
        compose down -v --remove-orphans >/dev/null 2>&1 || true
    else
        echo "SMOKE_KEEP set: stack $PROJECT left running" >&2
    fi
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT

base=http://localhost:$HARMONY_PORT
api_key=$(sed -n 's/^POCKET_ID_API_KEY=//p' "$envfile")
fetch() { curl -fsS --max-time 5 "$1"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
pid_post() { curl -fsS --max-time 10 -X "$1" -H "Content-Type: application/json" -H "X-API-KEY: $api_key" -d "$3" "http://localhost:$POCKET_ID_PORT/api/$2"; }
pid_api() { curl -fsS --max-time 5 -H "X-API-KEY: $api_key" "http://localhost:$POCKET_ID_PORT/api/$1"; }
in_dev() {
    $PODMAN run --rm --network host --security-opt label=disable -v "$PWD":/src \
        -v harmony-cargo-registry:/usr/local/cargo/registry -v "$TARGET_VOL":/cache/target \
        -v "$work":/work -e CARGO_TARGET_DIR=/cache/target -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_INCREMENTAL=0 \
        -w /src "$@"
}

# The package first: a build error should not wait for the stack.
pkg=/cache/target/wasm-smoke-pkg
in_dev "$IMAGE" sh -ec "cargo build -p harmony-wasm --target wasm32-unknown-unknown
    wasm-bindgen --target nodejs --out-dir $pkg /cache/target/wasm32-unknown-unknown/debug/harmony_wasm.wasm"
echo "ok: the nodejs package is built"

compose down -v --remove-orphans >/dev/null 2>&1 || true
# podman-compose cannot pass the web client as a build context, so the image is built here.
PODMAN="$PODMAN" scripts/server-image.sh localhost/harmony-server:wasm-smoke "$WEB_DIR"
compose up -d
deadline=$((SECONDS + TIMEOUT))
until [ "$(fetch "$base/readyz" 2>/dev/null || true)" = ready ]; do
    [ "$SECONDS" -ge "$deadline" ] && { echo "harmony did not become ready" >&2; exit 1; }; sleep 2
done
until fetch "http://localhost:$POCKET_ID_PORT/.well-known/openid-configuration" >/dev/null 2>&1; do
    [ "$SECONDS" -ge "$deadline" ] && { echo "pocket-id did not start" >&2; exit 1; }; sleep 2
done
until compose logs harmony 2>&1 | grep -q "identity provider setup done"; do
    [ "$SECONDS" -ge "$deadline" ] && { echo "harmony did not set Pocket ID up" >&2; exit 1; }; sleep 2
done
echo "ok: the stack is up"

# Pocket ID users, synced to Harmony, each with an identity provider session in a cookie jar:
# the browser's state once the user has signed in at Pocket ID.
provider=$(pid_api oidc/clients/harmony/scim-service-provider | json "d['id']")
user() { # name, cookie jar
    local id otp wait
    id=$(pid_post POST users "{\"username\":\"$1\",\"email\":\"$1@example.org\",\"emailVerified\":true,\"firstName\":\"$1\",\"lastName\":\"Test\",\"displayName\":\"$1 Test\",\"isAdmin\":false}" | json "d['id']")
    curl -fsS --max-time 60 -X POST -H "X-API-KEY: $api_key" "http://localhost:$POCKET_ID_PORT/api/scim/service-provider/$provider/sync" >/dev/null
    wait=$((SECONDS + 60))
    until compose exec -T postgres psql -U harmony -d harmony -tA -c "SELECT count(*) FROM actors WHERE external_id = '$id' AND active" | grep -q '^1$'; do
        [ "$SECONDS" -ge "$wait" ] && { echo "no actor for $1" >&2; exit 1; }; sleep 2
    done
    otp=$(pid_post POST "users/$id/one-time-access-token" '{"ttl":"5m"}' | json "d['token']")
    curl -fsS --max-time 10 -c "$2" -X POST "http://localhost:$POCKET_ID_PORT/api/one-time-access-token/$otp" >/dev/null
    echo "$id" > "$2.id"
}
user wasm "$work/idp.cookies"
user bob "$work/bob.cookies"
echo "ok: the users have identity provider sessions"

# Making a new-device link in Harmony needs the passkey confirmation, which a script cannot give.
# When the test asks for one, the code comes from Pocket ID, and the link is recorded as the
# server would for the user's newest session.
new_device_link() {
    local id otp
    until [ -e "$work/link.wanted" ]; do sleep 0.2; done
    id=$(cat "$work/idp.cookies.id")
    compose exec -T postgres psql -v ON_ERROR_STOP=1 -qU harmony -d harmony -c "INSERT INTO login_links
        (id, oidc_sub, kind, created_by, created_by_session, expires_at)
        SELECT gen_random_uuid(), oidc_sub, 'own', actor_fid, id, now() + interval '5 minutes'
        FROM sessions WHERE oidc_sub = '$id' ORDER BY issued_at DESC LIMIT 1" >&2
    otp=$(pid_post POST "users/$id/one-time-access-token" '{"ttl":"5m"}' | json "d['token']")
    echo "http://localhost:$POCKET_ID_PORT/lc/$otp" > "$work/link.tmp"
    mv "$work/link.tmp" "$work/link"
}
new_device_link &
link_maker=$!

in_dev -e HARMONY_SERVER="$base" -e IDP_COOKIE_JAR=/work/idp.cookies -e BOB_COOKIE_JAR=/work/bob.cookies -e LINK_DIR=/work \
    -e WASM_PKG=$pkg -e SMOKE_LOG="${SMOKE_LOG:-warn}" "$IMAGE" sh -ec "cd crates/harmony-wasm/tests && npm ci --no-audit --no-fund --silent
    node idb.mjs
    node smoke.mjs"
echo "wasm smoke test passed"
