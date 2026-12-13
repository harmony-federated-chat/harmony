#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Removes stale cargo target-cache volumes: harmony-target-<branch> when no worktree has that branch
# checked out, and any other unused harmony cache volume larger than CACHE_MAX_GB (default 50).
# Volumes used by any container are never touched. DRY_RUN=1 only prints. PODMAN overrides podman.
set -u
PODMAN=${PODMAN:-$(command -v podman >/dev/null 2>&1 && echo podman || echo distrobox-host-exec podman)}
IMAGE=${IMAGE:-localhost/harmony-dev}
MAX_KB=$(( ${CACHE_MAX_GB:-50} * 1024 * 1024 ))
DRY_RUN=${DRY_RUN:-}

# Volume-safe names of all checked-out branches (slashes become dashes, as in the Makefile).
branches=$(git worktree list --porcelain | sed -n 's|^branch refs/heads/||p' | tr / -)

# Size in KiB: read the volume's mountpoint directly if reachable, else measure in a container.
size_kb() {
	local mp kb
	mp=$($PODMAN volume inspect --format '{{.Mountpoint}}' "$1" 2>/dev/null)
	if [ -n "$mp" ] && kb=$(du -sk "$mp" 2>/dev/null | cut -f1) && [ -n "$kb" ]; then
		echo "$kb"
	else
		$PODMAN run --rm -v "$1":/v:ro "$IMAGE" du -sk /v 2>/dev/null | cut -f1
	fi
}

total=0
for vol in $($PODMAN volume ls --format '{{.Name}}' | grep -E '^(harmony-cargo-target|harmony-target-.+)$'); do
	if [ -n "$($PODMAN ps -a --filter "volume=$vol" -q)" ]; then
		echo "keep   $vol (in use by a container)"
		continue
	fi
	reason=
	if [[ $vol == harmony-target-* ]] && ! grep -qxF -- "${vol#harmony-target-}" <<<"$branches"; then
		reason="no worktree for branch ${vol#harmony-target-}"
	fi
	kb=$(size_kb "$vol"); kb=${kb:-0}
	if [ -z "$reason" ] && [ "$kb" -gt "$MAX_KB" ]; then
		reason="over ${CACHE_MAX_GB:-50} GB cap"
	fi
	gb=$(awk -v k="$kb" 'BEGIN{printf "%.1f", k/1048576}')
	if [ -z "$reason" ]; then
		echo "keep   $vol ($gb GB)"
		continue
	fi
	if [ -n "$DRY_RUN" ]; then
		echo "would remove $vol ($gb GB, $reason)"
	else
		$PODMAN volume rm "$vol" >/dev/null && echo "removed $vol ($gb GB, $reason)" || { echo "failed  $vol" >&2; continue; }
	fi
	total=$((total + kb))
done
echo "total ${DRY_RUN:+would be }freed: $(awk -v k="$total" 'BEGIN{printf "%.1f", k/1048576}') GB"
