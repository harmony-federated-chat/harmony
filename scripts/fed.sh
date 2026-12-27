#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Two full Harmony stacks on one machine, for federation: a.localhost and
# b.localhost, each with PostgreSQL and Pocket ID, behind one reverse proxy with
# certificates from a private test CA. See docs/federation-testing.md.
#
#   scripts/fed.sh up        create the CA, certificates and secrets (once), start the stacks
#   scripts/fed.sh down      stop and remove the containers (keeps data and the CA)
#   scripts/fed.sh destroy   like down, and also removes the volumes and the CA directory
#   scripts/fed.sh status    show the containers
#   scripts/fed.sh env       print the settings other scripts need (FED_DIR, ports, ...)
#
# Settings (environment): FED_DIR (default <repo>/.fed), FED_PROJECT (compose project,
# default harmony-fed), FED_HTTPS_PORT (host port of the proxy, default 443; another port
# becomes part of the servers' names: a.localhost:8443, alice@a.localhost:8443),
# POCKET_ID_A_PORT / POCKET_ID_B_PORT (default 1411 / 1412), FED_CACHE_TTL_SECS (home
# server cache validity, default 3600), FED_SFU_A_PORT / FED_SFU_B_PORT (published UDP+TCP
# port of each server's voice media server, default 7882 / 7883), FED_VOICE_PUBLIC_IPS (address
# the SFU advertises, default 127.0.0.1), FED_TURN_URLS / FED_TURN_SECRET (an existing TURN
# server for voice; default none; FED_TURN_URLS_B / FED_TURN_SECRET_B for server b, default the same), FED_ALLOW_A/B and FED_BLOCK_A/B (server-wide
# federation lists), FED_REQUIRE_PASSKEY (default false: hold back sign-ins without a passkey), FED_CREATION_FOREIGN (nobody/allowlist/everyone: foreign communities on both
# servers, default nobody), FED_EXTRA_COMPOSE (a compose file layered on top, e.g. coturn.yaml), COMPOSE (default: "$PODMAN compose").

set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$PWD
PODMAN=${PODMAN:-$(command -v podman >/dev/null 2>&1 && echo podman || echo distrobox-host-exec podman)}
COMPOSE=${COMPOSE:-$PODMAN compose}
export FED_DIR=${FED_DIR:-$ROOT/.fed}
export FED_PROJECT=${FED_PROJECT:-harmony-fed}
export FED_HTTPS_PORT=${FED_HTTPS_PORT:-443}
export POCKET_ID_A_PORT=${POCKET_ID_A_PORT:-1411}
export POCKET_ID_B_PORT=${POCKET_ID_B_PORT:-1412}
export FED_CACHE_TTL_SECS=${FED_CACHE_TTL_SECS:-3600}
export FED_SFU_A_PORT=${FED_SFU_A_PORT:-7882} FED_SFU_B_PORT=${FED_SFU_B_PORT:-7883}
export FED_VOICE_PUBLIC_IPS=${FED_VOICE_PUBLIC_IPS:-127.0.0.1}
export FED_TURN_URLS=${FED_TURN_URLS:-} FED_TURN_SECRET=${FED_TURN_SECRET:-}
# Server b's own TURN settings (default: the same as a's); a test can tell the two servers apart with them.
export FED_TURN_URLS_B=${FED_TURN_URLS_B:-$FED_TURN_URLS} FED_TURN_SECRET_B=${FED_TURN_SECRET_B:-$FED_TURN_SECRET}
export FED_CREATION_FOREIGN=${FED_CREATION_FOREIGN:-} FED_POCKET_NO_RATE_LIMIT=${FED_POCKET_NO_RATE_LIMIT:-false}
# Off: the scripted sign-ins use one-time links, so nobody has a passkey.
export FED_REQUIRE_PASSKEY=${FED_REQUIRE_PASSKEY:-false}
export FED_TURN_PORT=${FED_TURN_PORT:-3478} FED_TURN_MIN_PORT=${FED_TURN_MIN_PORT:-20100} FED_TURN_MAX_PORT=${FED_TURN_MAX_PORT:-20140}
export FED_ALLOW_A=${FED_ALLOW_A:-} FED_ALLOW_B=${FED_ALLOW_B:-}
export FED_BLOCK_A=${FED_BLOCK_A:-} FED_BLOCK_B=${FED_BLOCK_B:-}
export FED_IMAGE=${FED_IMAGE:-localhost/harmony-server:fed}
# Without host port 443 the servers are named with the port (a.localhost:8443); the proxy also
# listens on it inside the network (on 444 when the port is 443: Caddy cannot bind 443 twice).
if [ "$FED_HTTPS_PORT" = 443 ]; then
    export FED_PORT_SUFFIX= FED_EXTRA_PORT=444
else
    export FED_PORT_SUFFIX=:$FED_HTTPS_PORT FED_EXTRA_PORT=$FED_HTTPS_PORT
fi
FILE=$ROOT/deploy/federation/compose.yaml

# FED_EXTRA_COMPOSE: another compose file layered on top (e.g. deploy/federation/coturn.yaml).
compose() { $COMPOSE -p "$FED_PROJECT" -f "$FILE" ${FED_EXTRA_COMPOSE:+-f "$FED_EXTRA_COMPOSE"} --env-file "$FED_DIR/env" "$@"; }

make_ca() {
    [ -f "$FED_DIR/ca.pem" ] && return
    echo "creating the test CA in $FED_DIR"
    mkdir -p "$FED_DIR"
    chmod 755 "$FED_DIR"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$FED_DIR/ca-key.pem" -out "$FED_DIR/ca.pem" -days 3650 \
        -subj "/CN=Harmony federation test CA" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    for name in a b; do
        host=$name.localhost
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
            -keyout "$FED_DIR/$host-key.pem" -out "$FED_DIR/$host.csr" -subj "/CN=$host" 2>/dev/null
        printf 'subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' "$host" \
            > "$FED_DIR/$host.ext"
        openssl x509 -req -in "$FED_DIR/$host.csr" -CA "$FED_DIR/ca.pem" -CAkey "$FED_DIR/ca-key.pem" \
            -CAcreateserial -days 825 -extfile "$FED_DIR/$host.ext" -out "$FED_DIR/$host.pem" 2>/dev/null
        rm -f "$FED_DIR/$host.csr" "$FED_DIR/$host.ext"
    done
    # The proxy runs as a different user than you: it only needs to read.
    chmod 644 "$FED_DIR"/*.pem
}

# Secrets are made once. The settings are written on every run into the env file the compose
# command reads: with `distrobox-host-exec` the environment of this script does not reach it.
make_env() {
    mkdir -p "$FED_DIR"
    if [ ! -f "$FED_DIR/secrets.env" ]; then
        cat > "$FED_DIR/secrets.env" <<EOT
POSTGRES_PASSWORD_A=$(openssl rand -hex 24)
POSTGRES_PASSWORD_B=$(openssl rand -hex 24)
POCKET_ID_ENCRYPTION_KEY_A=$(openssl rand -base64 32)
POCKET_ID_ENCRYPTION_KEY_B=$(openssl rand -base64 32)
POCKET_ID_API_KEY_A=$(openssl rand -hex 32)
POCKET_ID_API_KEY_B=$(openssl rand -hex 32)
ADMIN_EMAIL=${ADMIN_EMAIL:-admin@example.org}
EOT
        chmod 600 "$FED_DIR/secrets.env"
    fi
    {
        cat "$FED_DIR/secrets.env"
        for v in FED_DIR FED_HTTPS_PORT POCKET_ID_A_PORT POCKET_ID_B_PORT FED_CACHE_TTL_SECS \
            FED_ALLOW_A FED_ALLOW_B FED_BLOCK_A FED_BLOCK_B FED_PORT_SUFFIX FED_EXTRA_PORT FED_IMAGE \
            FED_SFU_A_PORT FED_SFU_B_PORT FED_VOICE_PUBLIC_IPS FED_TURN_URLS FED_TURN_SECRET FED_TURN_URLS_B FED_TURN_SECRET_B FED_CREATION_FOREIGN FED_POCKET_NO_RATE_LIMIT FED_REQUIRE_PASSKEY FED_TURN_PORT FED_TURN_MIN_PORT FED_TURN_MAX_PORT; do
            echo "$v=${!v}"
        done
    } > "$FED_DIR/env"
    chmod 600 "$FED_DIR/env"
}

case "${1:-}" in
    up)
        make_ca
        make_env
        # The image bundles the web client from a harmony-web checkout (WEB_DIR); podman-compose cannot
        # pass the extra build context, so the image is built here.
        PODMAN="$PODMAN" scripts/server-image.sh "$FED_IMAGE" "${WEB_DIR:-../harmony-web}"
        compose up -d
        cat <<EOT

Two servers are starting: https://a.localhost$FED_PORT_SUFFIX and https://b.localhost$FED_PORT_SUFFIX
(Pocket ID: http://localhost:$POCKET_ID_A_PORT and http://localhost:$POCKET_ID_B_PORT).
Trust this CA in your browser or desktop app:  $FED_DIR/ca.pem
Setup links for the administrators:  scripts/fed.sh logs | grep 'ADMIN SETUP'
EOT
        ;;
    down)
        [ -f "$FED_DIR/secrets.env" ] || { echo "nothing to stop ($FED_DIR/secrets.env missing)"; exit 0; }
        make_env
        compose down --remove-orphans
        ;;
    destroy)
        if [ -f "$FED_DIR/secrets.env" ]; then
            make_env
            compose down -v --remove-orphans || true
        fi
        rm -rf "$FED_DIR"
        ;;
    status)
        make_env
        compose ps
        ;;
    logs)
        shift
        make_env
        compose logs "$@"
        ;;
    env)
        for v in FED_DIR FED_PROJECT FED_HTTPS_PORT POCKET_ID_A_PORT POCKET_ID_B_PORT FED_CACHE_TTL_SECS \
            FED_SFU_A_PORT FED_SFU_B_PORT; do
            echo "$v=${!v}"
        done
        ;;
    compose)
        shift
        make_env
        compose "$@"
        ;;
    *)
        sed -n '5,23p' "$0" | sed 's/^# \{0,1\}//'
        exit 2
        ;;
esac
