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

compose() { $COMPOSE -p "$PROJECT" --env-file "$envfile" "$@"; }

cleanup() {
    status=$?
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
# one-time access token gives a session cookie, and its authorize API is what the
# Pocket ID login page calls. So the script plays the browser: it follows the
# redirects by hand and stands in for the page where the user would authenticate.
login_id=$(pid_post POST users '{"username":"loginsmoke","email":"loginsmoke@example.org","emailVerified":true,"firstName":"Login","lastName":"Smoke","displayName":"Login Smoke","isAdmin":false}' | json "d['id']")
pid_sync
wait_sql "the SCIM sync created the login actor" \
    "SELECT count(*) FROM actors WHERE external_id = '$login_id' AND active" 1
jar=$workdir/cookies
otp=$(pid_post POST "users/$login_id/one-time-access-token" '{"ttl":"5m"}' | json "d['token']")
curl -fsS --max-time 10 -c "$jar" -X POST "http://localhost:$POCKET_ID_PORT/api/one-time-access-token/$otp" >/dev/null
echo "ok: a one-time access token gave a Pocket ID browser session"

verifier=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
challenge=$(python3 -c "import base64,hashlib,sys; print(base64.urlsafe_b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).rstrip(b'=').decode())" "$verifier")
redirect=http://127.0.0.1:59871/callback
location() { curl -s --max-time 10 -o /dev/null -w '%{redirect_url}' "$@"; }
idp_url=$(location "$base/.p2/core/v1/auth/authorize?response_type=code&redirect_uri=$redirect&state=smoke&code_challenge=$challenge&code_challenge_method=S256&client_hint=smoke")
case "$idp_url" in "http://localhost:$POCKET_ID_PORT/authorize?"*) ;; *) echo "authorize did not redirect to Pocket ID: $idp_url" >&2; exit 1 ;; esac
authorize_body=$(IDP_URL="$idp_url" python3 - <<'PY'
import json, os, urllib.parse
q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(os.environ["IDP_URL"]).query))
print(json.dumps({"clientId": q["client_id"], "scope": q["scope"], "callbackURL": q["redirect_uri"],
    "nonce": q["nonce"], "codeChallenge": q["code_challenge"], "codeChallengeMethod": q["code_challenge_method"]}))
PY
)
authorized=$(curl -fsS --max-time 10 -b "$jar" -X POST -H "Content-Type: application/json" -d "$authorize_body" "http://localhost:$POCKET_ID_PORT/api/oidc/authorize")
callback=$(echo "$authorized" | json "d['callbackURL'] + ('&' if '?' in d['callbackURL'] else '?') + 'code=' + d['code'] + '&state=' + __import__('urllib.parse').parse.parse_qs(__import__('urllib.parse').parse.urlsplit('$idp_url').query)['state'][0]")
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
echo "ok: PKCE token exchange returned an HSAT and the session is listed"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $hsat" "$base/.p2/core/v1/auth/logout")" = 204 ]
[ "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $hsat" "$base/.p2/core/v1/sessions")" = 401 ]
echo "ok: logout revokes the HSAT"

compose restart harmony >/dev/null
wait_log "harmony restarted and re-checked Pocket ID" "identity provider setup done (already up to date)" 1
wait_for "harmony /readyz after restart" "$base/readyz"
check_pocket_id
[ "$(count_log "ADMIN SETUP")" = 1 ]
echo "ok: a restart changes nothing (one client, one secret, one admin, no second link)"

echo "smoke test passed"
