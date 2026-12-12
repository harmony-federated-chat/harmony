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
HARMONY_PORT=${SMOKE_HARMONY_PORT:-19500}
POCKET_ID_PORT=${SMOKE_POCKET_ID_PORT:-19501}
PROJECT=${SMOKE_PROJECT:-harmony-smoke-m3a-scim}
ADMIN_EMAIL=admin@example.org

workdir=$(mktemp -d)
envfile=$workdir/env
cat > "$envfile" <<EOT
POSTGRES_PASSWORD=$(openssl rand -hex 24)
POCKET_ID_ENCRYPTION_KEY=$(openssl rand -base64 32)
POCKET_ID_API_KEY=$(openssl rand -hex 32)
ADMIN_EMAIL=$ADMIN_EMAIL
HARMONY_PORT=$HARMONY_PORT
POCKET_ID_PORT=$POCKET_ID_PORT
POCKET_ID_APP_URL=http://localhost:$POCKET_ID_PORT
EOT
[ -z "${HARMONY_IMAGE:-}" ] || echo "HARMONY_IMAGE=$HARMONY_IMAGE" >> "$envfile"

PODMAN=${PODMAN:-podman}
compose() { $COMPOSE -p "$PROJECT" --env-file "$envfile" "$@"; }

cleanup() {
    status=$?
    [ -n "${watchdog:-}" ] && kill "$watchdog" 2>/dev/null || true
    if [ "$status" -ne 0 ]; then
        echo "smoke test failed; container logs follow" >&2
        compose logs --tail 40 >&2 || true
    fi
    if [ -z "${SMOKE_KEEP:-}" ]; then
        compose down -v --remove-orphans >/dev/null 2>&1 || true
        rm -rf "$workdir"
    else
        echo "SMOKE_KEEP set: stack $PROJECT left running, env file $envfile" >&2
    fi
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

# A stack of an earlier run with the same project name would keep its volumes, and Pocket ID
# cannot decrypt them with the new key (it crash-loops). Start from nothing.
compose down -v --remove-orphans >/dev/null 2>&1 || true
# A watchdog: whatever hangs, the run ends with an error instead of waiting for ever.
( sleep "${SMOKE_MAX_SECS:-1800}"; echo "smoke test exceeded ${SMOKE_MAX_SECS:-1800}s; giving up" >&2; kill -TERM $$ ) &
watchdog=$!
# The image bundles the web client from a harmony-web checkout (WEB_DIR); podman-compose cannot
# pass the extra build context, so the image is built here.
$PODMAN build --format docker --build-context websrc="${WEB_DIR:-../harmony-web}" \
    -t "${HARMONY_IMAGE:-localhost/harmony-server:dev}" -f Containerfile .
compose up -d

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

# The image's HEALTHCHECK (compose overrides its timings) turns healthy, and both wasm modules are served.
cid=$($PODMAN ps -q --filter "label=io.podman.compose.project=$PROJECT" --filter label=io.podman.compose.service=harmony)
for _ in $(seq 1 30); do
    [ "$($PODMAN inspect --format '{{.State.Health.Status}}' "$cid")" = healthy ] && break
    sleep 2
done
[ "$($PODMAN inspect --format '{{.State.Health.Status}}' "$cid")" = healthy ]
echo "ok: harmony container is healthy"
[ "$($PODMAN exec "$cid" id -u)" != 0 ]
echo "ok: harmony container runs as non-root"
for w in harmony_wasm_bg harmony_highlight_wasm_bg; do
    f=$($PODMAN exec "$cid" find /usr/share/harmony/web -name "${w}.*.wasm" | head -1)
    [ -n "$f" ]
    [ "$(curl -s -o /dev/null -w '%{http_code}' "$base${f#/usr/share/harmony/web}")" = 200 ]
    echo "ok: $w wasm is served"
done

wait_for "pocket-id discovery" "http://localhost:$POCKET_ID_PORT/.well-known/openid-configuration"

# Pocket ID is configured through its API. Harmony does that in the background
# after start, so wait for it to report.
pid_api() { curl -fsS --max-time 5 -H "X-API-KEY: $(sed -n 's/^POCKET_ID_API_KEY=//p' "$envfile")" "http://localhost:$POCKET_ID_PORT/api/$1"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
harmony_log() { compose logs harmony 2>&1; }
count_log() { harmony_log | grep -c "$1" || true; }
wait_log() { # description, pattern, minimum count
    local deadline=$((SECONDS + TIMEOUT))
    until [ "$(count_log "$2")" -ge "$3" ]; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "timed out waiting for $1 in the harmony log" >&2
            return 1
        fi
        sleep 2
    done
    echo "ok: $1"
}

check_pocket_id() {
    local clients client scim
    clients=$(pid_api oidc/clients | json "sum(1 for c in d['data'] if c['name'] == 'Harmony')")
    [ "$clients" = 1 ]
    client=$(pid_api oidc/clients/harmony)
    [ "$(echo "$client" | json "d['isPublic']")" = False ]
    [ "$(echo "$client" | json "d['pkceEnabled']")" = True ]
    [ "$(echo "$client" | json "len(d['credentials']['secrets'])")" = 1 ]
    echo "$client" | json "d['callbackURLs']" | grep -q "localhost:$HARMONY_PORT/.p2/core/v1/auth/oidc/callback"
    scim=$(pid_api oidc/clients/harmony/scim-service-provider)
    [ "$(echo "$scim" | json "d['endpoint']")" = http://harmony:8080/.p2/core/v1/scim/v2 ]
    pid_api application-configuration/all | json "{c['key']: c['value'] for c in d}['allowUserSignups']" | grep -qx withToken
    [ "$(pid_api users | json "sum(1 for u in d['data'] if u['email'] == '$ADMIN_EMAIL')")" = 1 ]
}

wait_log "harmony set Pocket ID up" "identity provider setup done" 1
check_pocket_id
echo "ok: Pocket ID has the Harmony OIDC client, the SCIM provider and the signup settings"
[ "$(count_log "ADMIN SETUP: open http://localhost:$POCKET_ID_PORT/lc/")" = 1 ]
echo "ok: the admin setup link was logged"

# The home server's identity: /idcert/server returns a self-signed ID-Cert
# that parses and verifies, with signed cache validity information (§9.7.1).
# The postgres image already used by the stack has the openssl tool.
openssl_in_container() { $PODMAN run --rm -i --entrypoint sh docker.io/library/postgres:17 -ec "$1"; }
cert_json() { fetch "$base/.p2/core/v1/idcert/server"; }
cert_serial() { cert_json | json "d['idCert']" | openssl_in_container 'openssl x509 -noout -serial'; }
cert_json | json "d['idCert']" | openssl_in_container \
    'cat > /tmp/c.pem; openssl verify -CAfile /tmp/c.pem /tmp/c.pem; openssl x509 -in /tmp/c.pem -noout -subject -issuer -ext keyUsage' \
    > "$workdir/idcert.out" 2>&1 || { cat "$workdir/idcert.out" >&2; exit 1; }
grep -q ': OK' "$workdir/idcert.out"
grep -qi 'dc *= *localhost' "$workdir/idcert.out"
cert_json | json "d['cacheSignature']" | grep -Eq '^[0-9a-f]{9382}$'
echo "ok: /idcert/server returns a self-signed ID-Cert that openssl verifies, with a cache signature"

serial_before=$(cert_serial)

# SCIM: Pocket ID pushes a user and a group to Harmony, which creates the actor.
pid_post() { # method, path, json
    curl -fsS --max-time 10 -X "$1" -H "Content-Type: application/json" \
        -H "X-API-KEY: $(sed -n 's/^POCKET_ID_API_KEY=//p' "$envfile")" \
        -d "$3" "http://localhost:$POCKET_ID_PORT/api/$2"
}
psql_harmony() { compose exec -T postgres psql -U harmony -d harmony -tA -c "$1"; }
wait_sql() { # description, query, expected
    local deadline=$((SECONDS + TIMEOUT))
    until [ "$(psql_harmony "$2" | tr -d '[:space:]')" = "$3" ]; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "timed out waiting for $1" >&2
            return 1
        fi
        sleep 2
    done
    echo "ok: $1"
}
# The bootstrap syncs again after it created the administrator, so the admin
# is an actor without anyone pushing by hand. Pocket ID's internal static API
# user is no person and never becomes an actor.
wait_sql "the administrator is an actor right after startup" \
    "SELECT count(*) FROM actors WHERE user_name = 'admin' AND active" 1
wait_sql "Pocket ID's static API user is not an actor" \
    "SELECT count(*) FROM actors WHERE external_id = '00000000-0000-0000-0000-000000000000' OR user_name LIKE 'static-api-user%'" 0

provider=$(pid_api oidc/clients/harmony/scim-service-provider | json "d['id']")
pid_sync() { curl -fsS --max-time 60 -X POST -H "X-API-KEY: $(sed -n 's/^POCKET_ID_API_KEY=//p' "$envfile")" \
    "http://localhost:$POCKET_ID_PORT/api/scim/service-provider/$provider/sync" >/dev/null; }

user_id=$(pid_post POST users '{"username":"scimsmoke","email":"scimsmoke@example.org","emailVerified":true,"firstName":"Scim","lastName":"Smoke","displayName":"Scim Smoke","isAdmin":false}' | json "d['id']")
group_id=$(pid_post POST user-groups '{"name":"scim-smoke","friendlyName":"Scim smoke"}' | json "d['id']")
pid_post PUT "user-groups/$group_id/users" "{\"userIds\":[\"$user_id\"]}" >/dev/null
pid_sync
wait_sql "the SCIM sync created the actor" \
    "SELECT count(*) FROM actors WHERE external_id = '$user_id' AND localpart = 'scimsmoke' AND user_name = 'scimsmoke' AND active AND status = 'pending'" 1
wait_sql "the SCIM sync created the group with its member" \
    "SELECT count(*) FROM group_members m JOIN groups g ON g.id = m.group_id JOIN actors a ON a.id = m.actor_id WHERE g.display_name = 'Scim smoke' AND a.external_id = '$user_id'" 1

# Deactivating the user at the identity provider deactivates the actor.
pid_post PUT "users/$user_id" '{"username":"scimsmoke","email":"scimsmoke@example.org","emailVerified":true,"firstName":"Scim","lastName":"Smoke","displayName":"Scim Smoke","isAdmin":false,"disabled":true}' >/dev/null
pid_sync
wait_sql "disabling the user deactivated the actor" "SELECT count(*) FROM actors WHERE external_id = '$user_id' AND NOT active" 1

# Harmony rejects SCIM requests without the token.
[ "$(curl -s -o /dev/null -w '%{http_code}' "$base/.p2/core/v1/scim/v2/Users")" = 401 ]
echo "ok: SCIM requires the bearer token"

# Witnessed login. Pocket ID needs a passkey, which a script cannot present, but a
# one-time access token gives a session cookie. So the script plays the browser and
# follows the redirects by hand.
login_id=$(pid_post POST users '{"username":"loginsmoke","email":"loginsmoke@example.org","emailVerified":true,"firstName":"Login","lastName":"Smoke","displayName":"Login Smoke","isAdmin":false}' | json "d['id']")
pid_sync
wait_sql "the SCIM sync created the login actor" \
    "SELECT count(*) FROM actors WHERE external_id = '$login_id' AND active" 1
redirect=http://127.0.0.1:59871/callback
location() { curl -s --max-time 10 -o /dev/null -w '%{redirect_url}' "$@"; }
browser_login() { # user id; sets token_response, hsat and sessions
    local jar otp
    jar=$workdir/cookies-$1
    otp=$(pid_post POST "users/$1/one-time-access-token" '{"ttl":"5m"}' | json "d['token']")
    curl -fsS --max-time 10 -c "$jar" -X POST "http://localhost:$POCKET_ID_PORT/api/one-time-access-token/$otp" >/dev/null
    echo "ok: a one-time access token gave a Pocket ID browser session"
    login_with_jar "$jar"
}
login_with_jar() { # cookie jar of a Pocket ID session; sets token_response, hsat and sessions
    local jar=$1 verifier challenge idp_url callback back hs_code
    verifier=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
    challenge=$(python3 -c "import base64,hashlib,sys; print(base64.urlsafe_b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).rstrip(b'=').decode())" "$verifier")
    idp_url=$(location "$base/.p2/core/v1/auth/authorize?response_type=code&redirect_uri=$redirect&state=smoke&code_challenge=$challenge&code_challenge_method=S256&client_hint=smoke")
    case "$idp_url" in "http://localhost:$POCKET_ID_PORT/authorize?"*) ;; *) echo "authorize did not redirect to Pocket ID: $idp_url" >&2; exit 1 ;; esac
    # With the session cookie, Pocket ID's authorize endpoint redirects straight back to
    # Harmony's callback with a code (the client needs no consent).
    callback=$(location -b "$jar" "$idp_url")
    case "$callback" in "$base/.p2/core/v1/auth/oidc/callback?code="*) ;; *) echo "Pocket ID did not return a code: $callback" >&2; exit 1 ;; esac
    back=$(location "$callback")
    case "$back" in "$redirect?code="*"&state=smoke") ;; *) echo "callback did not return to the client: $back" >&2; exit 1 ;; esac
    echo "ok: the server completed the OIDC exchange with Pocket ID and redirected to the client"
    hs_code=$(python3 -c "import sys,urllib.parse; print(urllib.parse.parse_qs(urllib.parse.urlsplit(sys.argv[1]).query)['code'][0])" "$back")
    token_response=$(curl -fsS --max-time 10 -X POST "$base/.p2/core/v1/auth/token" \
        --data-urlencode grant_type=authorization_code --data-urlencode "code=$hs_code" \
        --data-urlencode "redirect_uri=$redirect" --data-urlencode "code_verifier=$verifier")
    hsat=$(echo "$token_response" | json "d['access_token']")
    case "$hsat" in hsat_*) ;; *) echo "no HSAT in the token response" >&2; exit 1 ;; esac
    [ "$(echo "$token_response" | json "d['session']['client_hint']")" = smoke ]
    sessions=$(curl -fsS --max-time 10 -H "Authorization: Bearer $hsat" "$base/.p2/core/v1/sessions")
    [ "$(echo "$sessions" | json "len(d['sessions'])")" = 1 ]
}
browser_login "$login_id"
echo "ok: PKCE token exchange returned an HSAT and the session is listed"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $hsat" "$base/.p2/core/v1/auth/logout")" = 204 ]
[ "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $hsat" "$base/.p2/core/v1/sessions")" = 401 ]
echo "ok: logout revokes the HSAT"

# A user created at Pocket ID can sign in at once, without a sync nobody triggered:
# the callback asks Pocket ID to sync when it finds no actor.
fresh_id=$(pid_post POST users '{"username":"freshsmoke","email":"freshsmoke@example.org","emailVerified":true,"firstName":"Fresh","lastName":"Smoke","displayName":"Fresh Smoke","isAdmin":false}' | json "d['id']")
[ "$(psql_harmony "SELECT count(*) FROM actors WHERE external_id = '$fresh_id'" | tr -d '[:space:]')" = 0 ]
browser_login "$fresh_id"
echo "ok: a user created at Pocket ID signed in at once, with no manual sync"
[ "$(psql_harmony "SELECT count(*) FROM actors WHERE external_id = '$fresh_id' AND active" | tr -d '[:space:]')" = 1 ]
echo "ok: the on-demand sync created the actor"

# Administration and account self-service (harmony-admin): the server proxies the Pocket ID admin
# API. The administrator and a plain user sign in the way a script can.
admin_id=$(pid_api users | json "[u['id'] for u in d['data'] if u['email'] == '$ADMIN_EMAIL'][0]")
browser_login "$admin_id"
admin_hsat=$hsat
browser_login "$login_id"
user_hsat=$hsat
adm=$base/.p2/harmony-admin/v0
api() { # hsat, method, path, [json]
    curl -sS --max-time 30 -X "$2" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' ${4:+-d "$4"} "$adm$3"
}
api_code() { # hsat, method, path, [json]
    curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -X "$2" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' ${4:+-d "$4"} "$adm$3"
}
[ "$(api "$user_hsat" GET /me | json "d['is_admin']")" = False ]
[ "$(api_code "$user_hsat" GET /admin/users)" = 403 ]
[ "$(api_code "$user_hsat" POST /admin/signup-links '{"hours":1,"uses":1}')" = 403 ]
echo "ok: a plain user has no administration (403) but can read their own account"
[ "$(api "$admin_hsat" GET /me | json "d['is_admin']")" = True ]
[ "$(api "$admin_hsat" GET '/admin/users?search=loginsmoke' | json "d['total']")" = 1 ]
echo "ok: the administrator lists and searches users"

created=$(api "$admin_hsat" POST /admin/users '{"username":"adminsmoke","email":"adminsmoke@example.org","display_name":"Admin Smoke"}')
created_id=$(echo "$created" | json "d['id']")
[ "$(pid_api "users/$created_id" | json "d['username']")" = adminsmoke ]
wait_sql "a user created by the administrator became an actor through SCIM" \
    "SELECT count(*) FROM actors WHERE external_id = '$created_id' AND active" 1
api "$admin_hsat" PATCH "/admin/users/$created_id" '{"display_name":"Admin Smoke 2"}' >/dev/null
[ "$(pid_api "users/$created_id" | json "d['displayName']")" = "Admin Smoke 2" ]
echo "ok: the administrator edited the user at Pocket ID"

link=$(api "$admin_hsat" POST "/admin/users/$created_id/login-link" '{"minutes":5}')
case "$(echo "$link" | json "d['url']")" in "http://localhost:$POCKET_ID_PORT/lc/"*) ;; *) echo "odd login link: $link" >&2; exit 1 ;; esac
link_token=$(echo "$link" | json "d['token']")
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://localhost:$POCKET_ID_PORT/api/one-time-access-token/$link_token")" = 200 ]
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://localhost:$POCKET_ID_PORT/api/one-time-access-token/$link_token")" != 200 ]
echo "ok: the one-time login link of a user works once"
own=$(api "$user_hsat" POST /me/login-link '{}')
case "$(echo "$own" | json "d['url']")" in "http://localhost:$POCKET_ID_PORT/lc/"*) ;; *) echo "odd own link: $own" >&2; exit 1 ;; esac
echo "ok: a user makes a one-time link for a new device"

signup=$(api "$admin_hsat" POST /admin/signup-links '{"hours":1,"uses":1}')
signup_id=$(echo "$signup" | json "d['id']")
case "$(echo "$signup" | json "d['url']")" in "http://localhost:$POCKET_ID_PORT/st/"*) ;; *) echo "odd signup link: $signup" >&2; exit 1 ;; esac
[ "$(api "$admin_hsat" GET /admin/signup-links | json "len(d['links'])")" = 1 ]
[ "$(api_code "$admin_hsat" DELETE "/admin/signup-links/$signup_id")" = 204 ]
[ "$(api "$admin_hsat" GET /admin/signup-links | json "len(d['links'])")" = 0 ]
echo "ok: signup links are made and deleted"

# Destructive actions are sensitive (core section 6.6): without the confirmation the server
# answers with a challenge and changes nothing.
[ "$(api_code "$admin_hsat" POST "/admin/users/$login_id/disable")" = 401 ]
[ "$(pid_api "users/$login_id" | json "d['disabled']")" = False ]
echo "ok: disabling a user asks for the step-up confirmation first"
# The confirmation itself is a fresh passkey login at Pocket ID (prompt=login), which a script
# cannot present; tests/admin.rs and the client tests cover the confirmed path.
[ "$(api_code "$admin_hsat" DELETE "/admin/users/$created_id/passkeys/none")" = 401 ]
[ "$(api_code "$admin_hsat" DELETE "/admin/users/$created_id")" = 401 ]
[ "$(pid_api "users/$created_id" | json "d['username']")" = adminsmoke ]
echo "ok: deleting a user and removing a passkey ask for the confirmation too, and changed nothing"

# Account deletion (core section 12.5) also deletes the Pocket ID user, so the person cannot sign
# in again to a fresh account. The deletion itself is a sensitive action a script cannot confirm
# (tests/migration.rs covers it against a fake Pocket ID), so here: without the confirmation
# (a session without an ID-Cert is refused too) nothing is deleted, and the Pocket ID call the server makes behaves as it expects: DELETE
# /api/users/{id} answers 2xx once and 404 afterwards (which the server treats as done).
[ "$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $user_hsat" "$base/.p2/core/v1/account")" != 204 ]
[ "$(pid_api "users/$login_id" | json "d['username']")" = loginsmoke ]
api_key=$(sed -n 's/^POCKET_ID_API_KEY=//p' "$envfile")
gone_id=$(pid_post POST users '{"username":"gonesmoke","email":"gonesmoke@example.org","emailVerified":true,"firstName":"Gone","lastName":"Smoke","displayName":"Gone Smoke","isAdmin":false}' | json "d['id']")
[ "$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "X-API-KEY: $api_key" "http://localhost:$POCKET_ID_PORT/api/users/$gone_id")" -lt 300 ]
[ "$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "X-API-KEY: $api_key" "http://localhost:$POCKET_ID_PORT/api/users/$gone_id")" = 404 ]
echo "ok: deleting an account asks for the confirmation first; Pocket ID deletes a user once and then answers 404"

# Community creation policy: an administrator edits it, and the server advertises it without a token.
chat=$base/.p2/harmony-chat/v0
[ "$(fetch "$chat/server" | json "d['community_creation']['foreign']")" = nobody ]
api "$admin_hsat" PATCH /admin/settings '{"community_creation":{"local":"admins","foreign":"allowlist","foreign_allow":["b.example"]}}' >/dev/null
[ "$(fetch "$chat/server" | json "d['community_creation']['local']")" = admins ]
[ "$(fetch "$chat/server" | json "d['community_creation']['foreign_allow'][0]")" = b.example ]
api "$admin_hsat" PATCH /admin/settings '{"community_creation":{"local":"everyone","foreign":"nobody","foreign_allow":[]}}' >/dev/null
echo "ok: the community creation policy is edited by an administrator and advertised"

# Signup through an invite link, against the real Pocket ID. Pocket ID needs a passkey for the
# last step of a signup, which a script cannot present; the account is made through the same
# signup token without it, and the session cookie it gives is the browser's.
# Chat requests need an enrolled session (see desktop-smoke), so the personal invite is made
# in the database; the routes are tested with real sessions elsewhere.
chat=$base/.p2/harmony-chat/v0
new_invite() { # max uses; prints the code
    local code
    code=$(openssl rand -hex 4)
    psql_harmony "INSERT INTO chat_invites (code, kind, inviter, created_at, expires_at, max_uses) VALUES ('$code', 'dm', 'loginsmoke@localhost', 0, (extract(epoch from now() + interval '1 day') * 1000)::bigint, $1)" >/dev/null
    echo "$code"
}
invite=$(new_invite 1)
# With the web client bundled, /invite/<code> is the web app; the server's page is /invite/<code>/signup.
fetch "$base/invite/$invite" | grep -q "Create an account" && { echo "/invite/<code> should serve the web app" >&2; exit 1; }
fetch "$base/invite/$invite/signup" | grep -q "Create an account"
echo "ok: the invite link opens the web app, and its signup page offers an account"
signup_url=$(curl -s --max-time 15 -o /dev/null -w '%{redirect_url}' -X POST "$base/invite/$invite/signup")
case "$signup_url" in "http://localhost:$POCKET_ID_PORT/st/"*) ;; *) echo "signup did not redirect to Pocket ID: $signup_url" >&2; exit 1 ;; esac
signup_token=${signup_url##*/st/}
[ "$(curl -s -o /dev/null -w '%{http_code}' "$signup_url")" = 200 ]
echo "ok: the invite made a Pocket ID signup token and sent the browser to its signup page"
[ "$(pid_api signup-tokens | json "sum(1 for t in d['data'] if t['token'] == '$signup_token' and t['usageLimit'] == 1)")" = 1 ]
# The one place of this invite is held by the pending token: a second start is refused.
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$base/invite/$invite/signup")" = 410 ]
echo "ok: the signup token is single-use and holds the invite's place"
signup_jar=$workdir/cookies-signup
signed_up=$(curl -fsS --max-time 15 -c "$signup_jar" -X POST -H 'Content-Type: application/json' \
    -d "{\"token\":\"$signup_token\",\"username\":\"invitee\",\"email\":\"invitee@example.org\",\"firstName\":\"Invi\",\"lastName\":\"Tee\"}" \
    "http://localhost:$POCKET_ID_PORT/api/signup")
invitee_id=$(echo "$signed_up" | json "d['id']")
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
    -d '{"token":"'"$signup_token"'","username":"invitee2","email":"invitee2@example.org","firstName":"A","lastName":"B"}' \
    "http://localhost:$POCKET_ID_PORT/api/signup")" -ge 400 ]
echo "ok: Pocket ID created the account from the token, and refuses to use the token again"
[ "$(psql_harmony "SELECT count(*) FROM actors WHERE external_id = '$invitee_id'" | tr -d '[:space:]')" = 0 ]
login_with_jar "$signup_jar"
[ "$(psql_harmony "SELECT count(*) FROM actors WHERE external_id = '$invitee_id' AND active" | tr -d '[:space:]')" = 1 ]
echo "ok: the first login after signup synced the new user and signed in"
echo "ok: the new user can sign in; the invite is accepted by the app after that"

compose restart harmony >/dev/null
wait_log "harmony restarted and re-checked Pocket ID" "identity provider setup done (already up to date)" 1
wait_for "harmony /readyz after restart" "$base/readyz"
check_pocket_id
[ "$(count_log "ADMIN SETUP")" = 1 ]
echo "ok: a restart changes nothing (one client, one secret, one admin, no second link)"
[ "$(cert_serial)" = "$serial_before" ]
echo "ok: the server ID-Cert survives a restart unchanged"

# The administrator's off switch: no button, and the server refuses to make a token.
echo "HARMONY_ALLOW_INVITE_SIGNUPS=false" >> "$envfile"
compose up -d harmony >/dev/null
wait_for "harmony /readyz with signups off" "$base/readyz"
off_invite=$(new_invite 5)
fetch "$base/invite/$off_invite/signup" | grep -q "Create an account" && { echo "the button is still there" >&2; exit 1; }
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$base/invite/$off_invite/signup")" = 403 ]
[ "$(curl -fsS "$chat/invites/$off_invite" | json "d['signup_available']")" = False ]
echo "ok: with HARMONY_ALLOW_INVITE_SIGNUPS=false the page hides the option and the server refuses it"

echo "smoke test passed"
