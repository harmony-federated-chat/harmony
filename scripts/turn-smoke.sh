#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# TURN smoke test (harmony-voice §5.2, §5.3; conformance S-60, S-61). Starts a coturn container
# configured as the spec asks (use-auth-secret, denied-peer-ip for loopback, private and
# link-local addresses, no multicast peers, no client-to-client relay) on its own network, builds
# credentials the way `GET /ice-servers` does (username `<expiry>:<id>`, base64 HMAC-SHA1 of it;
# the server side of that is covered by the voice::turn unit tests and tests/voice.rs), and with
# turnutils_uclient checks that
#   - an allocation with these credentials succeeds,
#   - a wrong secret and an expired username are refused (401),
#   - creating a permission for a loopback and a private address is refused (403 Forbidden IP),
#   - a permission for the allowed peer (stands in for the SFU) is created.
#
# Environment: PODMAN, COTURN_IMAGE (default docker.io/coturn/coturn:latest),
# TURN_SMOKE_NAME (container and network name prefix).

set -euo pipefail

PODMAN=${PODMAN:-podman}
IMAGE=${COTURN_IMAGE:-docker.io/coturn/coturn:latest}
NAME=${TURN_SMOKE_NAME:-harmony-turn-smoke-$$}
NET=$NAME-net
SECRET=$(openssl rand -hex 16)
# The address standing in for the SFU: the only internal address coturn may relay to.
SFU_IP=10.89.77.9

cleanup() {
    $PODMAN rm -f -v "$NAME" >/dev/null 2>&1 || true
    $PODMAN network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cred() { printf '%s' "$1" | openssl dgst -sha1 -hmac "$2" -binary | base64; }
fail() { echo "FAIL: $*" >&2; exit 1; }

$PODMAN network create --subnet 10.89.77.0/24 "$NET" >/dev/null
$PODMAN run -d --name "$NAME" --network "$NET" --tmpfs /var/lib/coturn --entrypoint turnserver "$IMAGE" \
    --use-auth-secret --static-auth-secret="$SECRET" --realm=harmony.test \
    --listening-port=3478 --min-port=49160 --max-port=49200 --fingerprint \
    --no-multicast-peers --no-tls \
    --allowed-peer-ip="$SFU_IP" \
    --denied-peer-ip=0.0.0.0-0.255.255.255 --denied-peer-ip=10.0.0.0-10.255.255.255 \
    --denied-peer-ip=100.64.0.0-100.127.255.255 --denied-peer-ip=127.0.0.0-127.255.255.255 \
    --denied-peer-ip=169.254.0.0-169.254.255.255 --denied-peer-ip=172.16.0.0-172.31.255.255 \
    --denied-peer-ip=192.168.0.0-192.168.255.255 --denied-peer-ip=::1 \
    --denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff \
    --denied-peer-ip=fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff \
    --denied-peer-ip=::ffff:0:0-::ffff:ffff:ffff \
    --log-file=stdout >/dev/null
server=$($PODMAN inspect -f "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}" "$NAME")
[ -n "$server" ] || fail "no address for the TURN server"
sleep 2

uclient() { timeout 40 $PODMAN run --rm --network "$NET" --tmpfs /var/lib/coturn --entrypoint turnutils_uclient "$IMAGE" "$@" 2>&1 || true; }

now=$(date +%s)
user="$((now + 3600)):$(openssl rand -hex 8)"
pass=$(cred "$user" "$SECRET")

# S-60, TURN side: credentials built like the server builds them are accepted.
out=$(uclient -u "$user" -w "$pass" -e "$SFU_IP" -n 1 "$server")
echo "$out" | grep -qiE 'allocate.*success|start_mclient: tot_send_bytes' || {
    echo "$out" | tail -15; fail "allocation with valid credentials"; }
echo "$out" | grep -qE 'Cannot complete Allocation|401|Unauthorized' && { echo "$out" | tail -15; fail "valid credentials refused"; }
echo "$out" | grep -iE "allocat|success|relay" | head -5 >&2 || true
echo "ok: allocation with REST credentials (S-60)"

# A wrong secret and an expired username are refused.
out=$(uclient -u "$user" -w "$(cred "$user" wrong-secret)" -e "$SFU_IP" -n 1 "$server")
echo "$out" | grep -qE 'Cannot complete Allocation|401|Unauthorized' || { echo "$out" | tail -15; fail "wrong secret accepted"; }
old="$((now - 3600)):$(openssl rand -hex 8)"
out=$(uclient -u "$old" -w "$(cred "$old" "$SECRET")" -e "$SFU_IP" -n 1 "$server")
echo "$out" | grep -qE 'Cannot complete Allocation|401|Unauthorized' || { echo "$out" | tail -15; fail "expired username accepted"; }
echo "ok: wrong secret and expired credentials refused"

# S-61: a permission for loopback or a private address is refused (403 Forbidden IP).
for peer in 127.0.0.1 10.89.77.50 192.168.1.10 169.254.1.1; do
    out=$(uclient -u "$user" -w "$pass" -e "$peer" -n 1 "$server")
    echo "$out" | grep -qE '403|Forbidden IP' || { echo "$out" | tail -15; fail "permission for $peer was not refused"; }
done
echo "ok: loopback and private peers refused with 403 (S-61)"
out=$(uclient -u "$user" -w "$pass" -e "$SFU_IP" -n 1 "$server")
echo "$out" | grep -qE '403|Forbidden IP' && { echo "$out" | tail -15; fail "the SFU's own address was refused"; }
echo "ok: the SFU address is allowed"
echo "turn-smoke: all passed"
