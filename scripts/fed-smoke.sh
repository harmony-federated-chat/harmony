#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# End-to-end test of federation between two real stacks (a.localhost and
# b.localhost, see scripts/fed.sh). An actor logs in at A and
#   - gets an FSAT at B through a key trial, previews and accepts an invite there,
#   - is refused at B after revoking the session at A (home cache runs out),
#   - and with another session is refused at B at once after the signed notice.
# The signing is done by `fed_probe`, an example of harmony-client that the
# Makefile target builds first. Always tears the stacks down.
#
# Environment: PODMAN, IMAGE (dev image), FED_PROBE_VOL (cargo target volume holding
# the built example), FED_SMOKE_PORT (host port of the proxy), FED_SMOKE_PORT_POCKET_A/B,
# FED_SMOKE_PROJECT, FED_SMOKE_TTL (home cache validity in seconds), SMOKE_TIMEOUT,
# SMOKE_KEEP (leave the stacks running).

set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$PWD
PODMAN=${PODMAN:-$(command -v podman >/dev/null 2>&1 && echo podman || echo distrobox-host-exec podman)}
IMAGE=${IMAGE:-localhost/harmony-dev}
FED_PROBE_VOL=${FED_PROBE_VOL:-harmony-cargo-target}
TIMEOUT=${SMOKE_TIMEOUT:-300}
PORT=${FED_SMOKE_PORT:-19943}
PA=${FED_SMOKE_PORT_POCKET_A:-19910}
PB=${FED_SMOKE_PORT_POCKET_B:-19911}
TTL=${FED_SMOKE_TTL:-5}

workdir=$(mktemp -d)
export FED_DIR=$workdir/fed
export FED_PROJECT=${FED_SMOKE_PROJECT:-harmony-fed-smoke}
export FED_HTTPS_PORT=$PORT POCKET_ID_A_PORT=$PA POCKET_ID_B_PORT=$PB FED_CACHE_TTL_SECS=$TTL
export FED_SFU_A_PORT=${FED_SMOKE_SFU_A_PORT:-19882} FED_SFU_B_PORT=${FED_SMOKE_SFU_B_PORT:-19883}
export PODMAN
fed() { scripts/fed.sh "$@"; }

cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        echo "federation smoke test failed; container logs follow" >&2
        fed logs --tail 40 >&2 || true
    fi
    if [ -z "${SMOKE_KEEP:-}" ]; then
        fed destroy >/dev/null 2>&1 || true
        rm -rf "$workdir"
    else
        echo "SMOKE_KEEP set: stacks $FED_PROJECT left running, files in $workdir" >&2
    fi
    exit "$status"
}
trap cleanup EXIT

die() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

# The servers are named with the proxy's port (a.localhost:$PORT, FIDs like alicefed@a.localhost:$PORT):
# port 443 is not needed. *.localhost is not assumed to resolve: curl is pointed at the port.
cu() {
    curl -sS --max-time 20 --cacert "$FED_DIR/ca.pem" \
        --connect-to "a.localhost:$PORT:127.0.0.1:$PORT" --connect-to "b.localhost:$PORT:127.0.0.1:$PORT" "$@"
}
code() { cu -o /dev/null -w '%{http_code}' "$@"; }
location() { cu -o /dev/null -w '%{redirect_url}' "$@"; }

probe() {
    $PODMAN run --rm --network host --security-opt label=disable \
        -v "$FED_PROBE_VOL":/cache/target:ro -v "$workdir":/work -v "$FED_DIR":/fed:ro \
        "$IMAGE" /cache/target/debug/examples/fed_probe --ca /fed/ca.pem \
        --resolve a.localhost=127.0.0.1 --resolve b.localhost=127.0.0.1 "$@"
}
url() { echo "https://$1.localhost:$PORT"; }

wait_for() { # description, command...
    local what=$1; shift
    local deadline=$((SECONDS + TIMEOUT))
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || die "timed out waiting for $what"
        sleep 2
    done
    ok "$what"
}

fed up >/dev/null
wait_for "A answers /readyz" cu -f https://a.localhost:$PORT/readyz
wait_for "B answers /readyz" cu -f https://b.localhost:$PORT/readyz
[ "$(cu https://a.localhost:$PORT/.well-known/polyproto-core | json "d['api']")" = "a.localhost:$PORT/.p2/core/" ]
ok "the servers are served over TLS from the test CA"

port_of() { [ "$1" = a ] && echo "$PA" || echo "$PB"; }
key_of() { sed -n "s/^POCKET_ID_API_KEY_$(echo "$1" | tr a-z A-Z)=//p" "$FED_DIR/env"; }
pid_api() { curl -fsS --max-time 10 -H "X-API-KEY: $(key_of "$1")" "http://localhost:$(port_of "$1")/api/$2"; }
pid_post() { # stack, method, path, json
    curl -fsS --max-time 10 -X "$2" -H "Content-Type: application/json" -H "X-API-KEY: $(key_of "$1")" \
        -d "$4" "http://localhost:$(port_of "$1")/api/$3"
}
sql() { fed compose exec -T "postgres-$1" psql -U harmony -d harmony -tA -c "$2"; }
log_has() { fed logs "harmony-$1" 2>&1 | grep -q "$2"; }

for s in a b; do
    wait_for "Pocket ID $s is up" curl -fsS "http://localhost:$(port_of $s)/.well-known/openid-configuration"
    # The log line can be lost with the journald log driver: ask Pocket ID instead.
    wait_for "server $s set Pocket ID up" pid_api "$s" oidc/clients/harmony/scim-service-provider
done

provider() { pid_api "$1" oidc/clients/harmony/scim-service-provider | json "d['id']"; }
sync() {
    curl -fsS --max-time 60 -X POST -H "X-API-KEY: $(key_of "$1")" \
        "http://localhost:$(port_of "$1")/api/scim/service-provider/$(provider "$1")/sync" >/dev/null
}
make_user() { # stack, name -> user id (and the actor exists on the server)
    local id
    id=$(pid_post "$1" POST users "{\"username\":\"$2\",\"email\":\"$2@example.org\",\"emailVerified\":true,\"firstName\":\"$2\",\"lastName\":\"Fed\",\"displayName\":\"$2\",\"isAdmin\":false}" | json "d['id']")
    sync "$1"
    local deadline=$((SECONDS + TIMEOUT))
    until [ "$(sql "$1" "SELECT count(*) FROM actors WHERE external_id = '$id' AND active" | tr -d '[:space:]')" = 1 ]; do
        [ "$SECONDS" -lt "$deadline" ] || die "the SCIM sync did not create $2 on $1"
        sleep 2
    done
    echo "$id"
}

# Witnessed login by hand, as in smoke.sh: the script plays the browser. Prints "<hsat> <session record id>".
login() { # stack, user id
    local s=$1 base jar otp verifier challenge redirect idp_url callback back code_ token
    base=https://$s.localhost:$PORT
    jar=$workdir/cookies-$s-$2-$RANDOM
    otp=$(pid_post "$s" POST "users/$2/one-time-access-token" '{"ttl":"5m"}' | json "d['token']")
    curl -fsS --max-time 10 -c "$jar" -X POST "http://localhost:$(port_of "$s")/api/one-time-access-token/$otp" >/dev/null
    verifier=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
    challenge=$(python3 -c "import base64,hashlib,sys; print(base64.urlsafe_b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).rstrip(b'=').decode())" "$verifier")
    redirect=http://127.0.0.1:59871/callback
    idp_url=$(location "$base/.p2/core/v1/auth/authorize?response_type=code&redirect_uri=$redirect&state=fed&code_challenge=$challenge&code_challenge_method=S256&client_hint=fed")
    case "$idp_url" in "http://localhost:$(port_of "$s")/authorize?"*) ;; *) die "authorize at $s did not go to Pocket ID: $idp_url" ;; esac
    # The browser-facing OIDC redirect URI carries the server's port.
    case "$idp_url" in *"$s.localhost%3A$PORT"*) ;; *) die "authorize URL of $s has no :$PORT in its redirect: $idp_url" ;; esac
    callback=$(location -b "$jar" "$idp_url")
    case "$callback" in "$base/.p2/core/v1/auth/oidc/callback?code="*) ;; *) die "Pocket ID gave no code: $callback" ;; esac
    back=$(location "$callback")
    code_=$(python3 -c "import sys,urllib.parse; print(urllib.parse.parse_qs(urllib.parse.urlsplit(sys.argv[1]).query)['code'][0])" "$back")
    token=$(cu -f -X POST "$base/.p2/core/v1/auth/token" --data-urlencode grant_type=authorization_code \
        --data-urlencode "code=$code_" --data-urlencode "redirect_uri=$redirect" --data-urlencode "code_verifier=$verifier")
    echo "$(echo "$token" | json "d['access_token']") $(echo "$token" | json "d['session']['id']")"
}

alice_id=$(make_user a alicefed)
bob_id=$(make_user b bobfed)
ok "alice exists on A and bob on B"

read -r alice1_hsat alice1_rec < <(login a "$alice_id")
read -r alice2_hsat alice2_rec < <(login a "$alice_id")
read -r bob_hsat _ < <(login b "$bob_id")
mkdir -p "$workdir/alice1" "$workdir/alice2" "$workdir/bob"
probe enroll --server "$(url a)" --fid alicefed@a.localhost:$PORT --hsat "$alice1_hsat" --dir /work/alice1 >/dev/null
probe enroll --server "$(url a)" --fid alicefed@a.localhost:$PORT --hsat "$alice2_hsat" --dir /work/alice2 >/dev/null
probe enroll --server "$(url b)" --fid bobfed@b.localhost:$PORT --hsat "$bob_hsat" --dir /work/bob >/dev/null
ok "alice has two sessions with ID-Certs from A, bob one from B"

# Bob opens a community on B and invites.
chat=https://b.localhost:$PORT/.p2/harmony-chat/v0
community=$(cu -f -X POST "$chat/communities" -H "Authorization: Bearer $bob_hsat" -H 'Content-Type: application/json' -d '{"name":"Federation"}')
community_id=$(echo "$community" | json "d['community']['id']")
invite=$(cu -f -X POST "$chat/communities/$community_id/invites" -H "Authorization: Bearer $bob_hsat" -H 'Content-Type: application/json' -d '{}' | json "d['code']")
ok "bob created a community and an invite on B"

# 1. Alice's session 1 gets an FSAT at B by key trial.
fsat1=$(probe fsat --server "$(url b)" --domain b.localhost:$PORT --dir /work/alice1 | json "d['access_token']")
case "$fsat1" in fsat_*) ;; *) die "no FSAT: $fsat1" ;; esac
ok "an actor of A got an FSAT on B by key trial"
[ "$(code -H "Authorization: Bearer $alice1_hsat" "$chat/communities")" = 401 ]
[ "$(code -H "Authorization: Bearer $fsat1" "$chat/communities")" = 200 ]
ok "B accepts the FSAT (and not Alice's HSAT from A)"

# 2. Preview and accept the invite.
[ "$(cu -H "Authorization: Bearer $fsat1" "$chat/invites/$invite" | json "d['community']['name']")" = Federation ]
joined=$(cu -f -X POST -H "Authorization: Bearer $fsat1" -H 'Content-Type: application/json' -d '{}' "$chat/invites/$invite/accept")
[ "$(echo "$joined" | json "d['member']['fid']")" = alicefed@a.localhost:$PORT ]
members=$(cu -f -H "Authorization: Bearer $bob_hsat" "$chat/communities/$community_id/members")
[ "$(echo "$members" | json "sorted(m['fid'] for m in d['items'])")" = "['alicefed@a.localhost:$PORT', 'bobfed@b.localhost:$PORT']" ]
ok "Alice previewed and accepted the invite on B and is a member"

# 3. Revoke session 1 at A. B has not been told; its cache runs out within the TTL.
[ "$(code -X DELETE -H "Authorization: Bearer $alice1_hsat" "https://a.localhost:$PORT/.p2/core/v1/sessions/$alice1_rec")" = 204 ]
[ "$(code -H "Authorization: Bearer $alice1_hsat" "https://a.localhost:$PORT/.p2/core/v1/sessions")" = 401 ]
ok "A revoked the session"
deadline=$((SECONDS + TTL * 4 + 10))
until [ "$(code -H "Authorization: Bearer $fsat1" "$chat/communities")" = 401 ]; do
    [ "$SECONDS" -lt "$deadline" ] || die "B still accepts the revoked session"
    sleep 1
done
ok "B rejects the revoked session once its cache information ran out (TTL ${TTL}s)"
# B knows the certificate, so it may give a baseline token (core 11.2.1); that is no FSAT and
# grants no chat.
if revoked_token=$(probe fsat --server "$(url b)" --domain b.localhost:$PORT --dir /work/alice1 2>/dev/null | json "d['access_token']"); then
    case "$revoked_token" in fbsat_*) ;; *) die "B gave the revoked certificate a token that is no baseline token" ;; esac
    [ "$(code -H "Authorization: Bearer $revoked_token" "$chat/communities")" = 401 ] \
        || die "B gave the revoked certificate a token that opens chat"
fi
ok "B gives the revoked certificate no chat access (no FSAT; at most a baseline token)"

# 4. Session 2: the actor tells B (and A) with the signed notice, and B reacts at once.
fsat2=$(probe fsat --server "$(url b)" --domain b.localhost:$PORT --dir /work/alice2 | json "d['access_token']")
[ "$(code -H "Authorization: Bearer $fsat2" "$chat/communities")" = 200 ]
probe invalidate --server "$(url b)" --dir /work/alice2 >/dev/null
[ "$(code -H "Authorization: Bearer $fsat2" "$chat/communities")" = 401 ]
ok "a signed invalidation notice ends the foreign session on B at once"
[ "$(code -H "Authorization: Bearer $alice2_hsat" "https://a.localhost:$PORT/.p2/core/v1/sessions")" = 200 ]
probe invalidate --server "$(url a)" --dir /work/alice2 >/dev/null
[ "$(code -H "Authorization: Bearer $alice2_hsat" "https://a.localhost:$PORT/.p2/core/v1/sessions")" = 401 ]
ok "the notice to the home server revokes the session there"

echo "federation smoke test passed"
