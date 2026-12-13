#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Test for prune-target-caches.sh using a stub podman and a temporary git repo with a worktree.
set -u
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0

# Temp repo: main checkout on branch "main", worktree on branch "alive".
git init -q -b main "$tmp/repo"
git -C "$tmp/repo" -c user.name=t -c user.email=t@t commit -q --allow-empty -m init
git -C "$tmp/repo" worktree add -q -b alive "$tmp/wt-alive"

# Stub podman. State: $STATE/volumes lines "name kb inuse(0|1)". Calls are logged to $STATE/calls.
STATE="$tmp/state"; mkdir -p "$STATE"
cat > "$tmp/podman" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$STATE/calls"
case "$1 $2" in
"volume ls") awk '{print $1}' "$STATE/volumes" ;;
"volume inspect") echo "/nonexistent/$(echo "$*" | awk '{print $NF}')" ;;
"volume rm") sed -i "/^$3 /d" "$STATE/volumes" ;;
"ps -a")
	vol=$(echo "$*" | sed 's/.*volume=\([^ ]*\).*/\1/')
	awk -v v="$vol" '$1==v && $3==1 {print "abc123"}' "$STATE/volumes" ;;
"run --rm")
	vol=$(echo "$*" | sed 's/.* -v \([^:]*\):.*/\1/')
	awk -v v="$vol" '$1==v {printf "%s\t/v\n", $2}' "$STATE/volumes" ;;
*) echo "unexpected: $*" >&2; exit 1 ;;
esac
STUB
chmod +x "$tmp/podman"
export STATE

GB=1048576
setup() {
	cat > "$STATE/volumes" <<EOV
harmony-cargo-target $((10 * GB)) 0
harmony-target-alive $((10 * GB)) 0
harmony-target-stale $((1 * GB)) 0
harmony-target-busy $((1 * GB)) 1
harmony-target-main $((1 * GB)) 0
harmony-cargo-registry $((200 * GB)) 0
unrelated $((300 * GB)) 0
EOV
	: > "$STATE/calls"
}
run() { (cd "$tmp/repo" && env PODMAN="$tmp/podman" "$@" bash "$here/prune-target-caches.sh" 2>&1); }
has() { grep -q "^$1 " "$STATE/volumes"; }
check() { # description, condition result
	if [ "$2" = ok ]; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi
}
t() {
	if [ "$1" = "!" ]; then shift; if "$@"; then echo no; else echo ok; fi; else if "$@"; then echo ok; else echo no; fi; fi
}

setup
out=$(run)
check "stale branch volume removed" "$(t ! has harmony-target-stale)"
check "existing worktree volume kept" "$(t has harmony-target-alive)"
check "main checkout branch volume kept" "$(t has harmony-target-main)"
check "in-use volume kept" "$(t has harmony-target-busy)"
check "under-cap shared volume kept" "$(t has harmony-cargo-target)"
check "non-harmony volumes untouched" "$(t has unrelated)"
check "registry volume untouched" "$(t has harmony-cargo-registry)"
check "prints removed volume and total" "$(t grep -q 'harmony-target-stale' <<<"$out")"
check "prints total" "$(t grep -qi total <<<"$out")"

setup
sed -i "s/^harmony-cargo-target .*/harmony-cargo-target $((60 * GB)) 0/" "$STATE/volumes"
run >/dev/null
check "oversized unused shared volume removed" "$(t ! has harmony-cargo-target)"

setup
sed -i "s/^harmony-cargo-target .*/harmony-cargo-target $((60 * GB)) 1/; s/^harmony-target-busy .*/harmony-target-busy $((90 * GB)) 1/" "$STATE/volumes"
run >/dev/null
check "oversized in-use shared volume kept" "$(t has harmony-cargo-target)"

setup
sed -i "s/^harmony-cargo-target .*/harmony-cargo-target $((60 * GB)) 0/" "$STATE/volumes"
run CACHE_MAX_GB=100 >/dev/null
check "CACHE_MAX_GB raises the cap" "$(t has harmony-cargo-target)"

setup
sed -i "s/^harmony-cargo-target .*/harmony-cargo-target $((60 * GB)) 0/" "$STATE/volumes"
out=$(run DRY_RUN=1)
check "DRY_RUN removes nothing" "$([ "$(t has harmony-target-stale)$(t has harmony-cargo-target)" = okok ] && echo ok || echo no)"
check "DRY_RUN makes no rm call" "$(t ! grep -q 'volume rm' "$STATE/calls")"
check "DRY_RUN reports what it would remove" "$(t grep -q 'harmony-target-stale' <<<"$out")"

[ "$fails" -eq 0 ] && echo "all passed" || { echo "$fails failed"; exit 1; }
