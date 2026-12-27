#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Checks the release image without a database: it runs as a non-root user, has a HEALTHCHECK, and
# bundles the web client with both wasm modules. Usage: scripts/image-check.sh [IMAGE]
# (default localhost/harmony-server:dev). PODMAN overrides the container command.
set -euo pipefail
IMAGE=${1:-localhost/harmony-server:dev}
PODMAN=${PODMAN:-podman}
fail() { echo "FAIL: $*" >&2; exit 1; }

user=$($PODMAN image inspect --format '{{.Config.User}}' "$IMAGE")
case "$user" in ''|0|root|root:*|0:*) fail "image user is '$user', must not be root" ;; esac
echo "ok: image user is $user"

$PODMAN image inspect --format '{{json .Config.Healthcheck}}' "$IMAGE" | grep -q healthcheck \
    || fail "no HEALTHCHECK (build with --format docker)"
echo "ok: HEALTHCHECK is set"

out=$($PODMAN run --rm --entrypoint sh "$IMAGE" -c \
    'id -u; find /usr/share/harmony/web -name "*.wasm"; test -f /usr/share/harmony/web/index.html && echo index')
[ "$(echo "$out" | head -1)" != 0 ] || fail "container runs as uid 0"
echo "ok: container uid is $(echo "$out" | head -1)"
echo "$out" | grep -q '^index$' || fail "no index.html in the web dir"
echo "$out" | grep -q 'harmony_wasm_bg.*\.wasm' || fail "harmony-wasm module missing"
echo "$out" | grep -q 'harmony_highlight_wasm_bg.*\.wasm' || fail "harmony-highlight-wasm module missing"
echo "$out" | grep -q 'harmony_push_wasm_bg.*\.wasm' || fail "harmony-push-wasm module missing"
echo "ok: web client with its wasm modules"
