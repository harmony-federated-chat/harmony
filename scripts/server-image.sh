#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Builds the server image (Docker format keeps HEALTHCHECK) with the web client of a harmony-web
# checkout, and removes what earlier builds left:
#   scripts/server-image.sh TAG [WEB_DIR [podman build options...]]
# The stages are tagged localhost/harmony-server-cache:<stage>, so that the layer cache of the last
# build stays; other nameless images of these builds go once they are 2 hours old.
set -euo pipefail
PODMAN=${PODMAN:-$(command -v podman >/dev/null 2>&1 && echo podman || echo distrobox-host-exec podman)}
tag=${1:?tag}
core=$(cd "$(dirname "$0")/.." && pwd)
web=$(cd "${2:-$core/../harmony-web}" && pwd)
shift $(($# < 2 ? $# : 2))
build() { $PODMAN build --format docker --build-context websrc="$web" -f "$core/Containerfile" "$@" "$core" 8>&-; }

# A build holds a shared lock and the prune an exclusive one, so that no build loses a stage it is
# about to use. While another build runs, the prune is left to a later one.
locked=
if command -v flock >/dev/null 2>&1; then
    locks=${XDG_RUNTIME_DIR:-$HOME/.cache}/harmony-locks
    mkdir -p "$locks"
    exec 8>"$locks/server-image"
    flock -s 8
    locked=1
fi
build -t "$tag" "$@"
for stage in wasm web server; do # all from the cache of the build above
    build -q --target "$stage" -t "localhost/harmony-server-cache:$stage" >/dev/null
done
if [ -n "$locked" ]; then
    flock -u 8
    flock -xn 8 || exit 0
fi
$PODMAN image prune -f --filter label=org.harmony.build --filter until=2h >/dev/null 2>&1 8>&- || true
