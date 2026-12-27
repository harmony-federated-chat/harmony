#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Run before a build that uses a cargo cache volume (the Makefiles do):
#   scripts/cargo-cache.sh VOLUME NAME=DIR...
# - Keeps the volume bounded: cargo never removes old artifacts, so a volume of CACHE_MAX_GB
#   (default 30) or more is removed first, unless a container is using it.
# - Every worktree is mounted at the same path and cargo goes by file times, so after another
#   checkout built here it would silently reuse that one's build. The volume notes which DIR built
#   last as NAME; when it is not this one, the sources are touched.
# Environment: PODMAN, IMAGE (any image with sh and du), CACHE_MAX_GB.
set -euo pipefail
PODMAN=${PODMAN:-$(command -v podman >/dev/null 2>&1 && echo podman || echo distrobox-host-exec podman)}
IMAGE=${IMAGE:-localhost/harmony-dev}
vol=${1:?volume}; shift
max=${CACHE_MAX_GB:-30}

notes=()
for arg in "$@"; do notes+=("${arg%%=*}=$(cd "${arg#*=}" && pwd -P)"); done

# Prints the size in GB; when under the limit (or with "keep"), also writes the notes and prints
# the folders whose note was another.
note() {
    $PODMAN run --rm --security-opt label=disable -v "$vol":/c "$IMAGE" sh -ec '
        max=$1 keep=$2; shift 2
        gb=$(($(du -sk /c | cut -f1) / 1048576)); echo "$gb"
        [ "$gb" -lt "$max" ] || [ -n "$keep" ] || exit 0
        mkdir -p /c/.harmony-built-from
        for n in "$@"; do
            f=/c/.harmony-built-from/${n%%=*} dir=${n#*=}
            [ "$(cat "$f" 2>/dev/null)" = "$dir" ] || { echo "$dir"; echo "$dir" >"$f"; }
        done' sh "$max" "$1" "${notes[@]}"
}

out=$(note "")
gb=${out%%$'\n'*}
if [ "$gb" -ge "$max" ]; then
    if $PODMAN volume rm "$vol" >/dev/null 2>&1; then
        echo "cargo cache $vol: $gb GB, removed (limit $max GB)"
    else
        echo "cargo cache $vol: $gb GB, over $max GB but in use: kept" >&2
    fi
    out=$(note keep)
fi
while IFS= read -r dir; do
    echo "cargo cache $vol: last built from another checkout, touching the sources of $dir"
    (cd "$dir" && find Cargo.toml crates interop -name target -prune -o -type f -print0 2>/dev/null |
        xargs -0 -r touch) || true
done < <(tail -n +2 <<<"$out")
