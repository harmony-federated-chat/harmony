# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT

# All targets run inside the dev container. Override with PODMAN=docker etc.
PODMAN ?= $(shell command -v podman >/dev/null 2>&1 && echo podman || echo distrobox-host-exec podman)
IMAGE  := localhost/harmony-dev
# In a git worktree, .git points into the main repo's git dir. Mounting that dir at the same path
# lets tools in the container (reuse) see the repository and its .gitignore. SELinux labelling is
# disabled for those runs so the shared git dir is never relabelled.
GIT_COMMON := $(shell git rev-parse --path-format=absolute --git-common-dir 2>/dev/null)
IN_WORKTREE := $(filter-out $(CURDIR)/.git,$(GIT_COMMON))
GIT_MOUNT  := $(if $(IN_WORKTREE),--security-opt label=disable -v "$(GIT_COMMON)":"$(GIT_COMMON)":ro)

# One cargo cache volume for every checkout and worktree. scripts/cargo-cache.sh (around each
# cargo step, $(CACHE)) lets one step at a time use it, removes it at CACHE_MAX_GB and rebuilds what another checkout built. A queue that runs
# builds side by side gives each place its own with HARMONY_CACHE. CARGO_TARGET_VOL is not taken from
# outside: every new name would be another cache that nothing removes.
override CARGO_TARGET_VOL := $(or $(HARMONY_CACHE),harmony-cargo-target)
CACHE_MAX_GB ?= 30
CACHE = PODMAN="$(PODMAN)" IMAGE="$(IMAGE)" CACHE_MAX_GB="$(CACHE_MAX_GB)" \
	scripts/cargo-cache.sh $(CARGO_TARGET_VOL) core="$(CURDIR)" --
# No debug info and no incremental builds, as in CI: faster, and a much smaller cache.
CARGO_ENV ?= -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_INCREMENTAL=0

# The test databases are thrown away: nothing in them has to survive a crash. Their files are in the
# container and go with it; the volume that the image declares, and that would stay behind, is a
# tmpfs nobody uses.
PG_DATA = --tmpfs /var/lib/postgresql/data:size=1m -e PGDATA=/var/lib/pgdata
PG_FAST = -c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_wal_size=128MB

RUN_NET = $(CACHE) $(PODMAN) run --rm -v "$(CURDIR)":/src:z \
	-v harmony-cargo-registry:/usr/local/cargo/registry \
	-v $(CARGO_TARGET_VOL):/cache/target \
	-e CARGO_TARGET_DIR=/cache/target $(CARGO_ENV) -w /src --network $$net
RUN = $(CACHE) $(PODMAN) run --rm -v "$(CURDIR)":/src:z $(GIT_MOUNT) \
	-v harmony-cargo-registry:/usr/local/cargo/registry \
	-v $(CARGO_TARGET_VOL):/cache/target \
	-e CARGO_TARGET_DIR=/cache/target $(CARGO_ENV) -w /src $(IMAGE)

.PHONY: test-db-only dev-image fmt lint test test-db build check-windows image smoke check interop fed-up fed-down fed-smoke wasm-pkg wasm-smoke

dev-image:
	$(PODMAN) build -t $(IMAGE) -f containers/dev.Containerfile containers

fmt:
	$(RUN) cargo fmt --all

lint:
	$(RUN) sh -ec 'cargo fmt --all --check; \
		cargo clippy --workspace --all-targets -- -D warnings; \
		reuse lint'

test:
	$(RUN) cargo test --workspace

build:
	$(RUN) sh -ec 'cargo build --workspace; \
		cargo build -p harmony-wasm --target wasm32-unknown-unknown; \
		cargo build -p harmony-e2ee --target wasm32-unknown-unknown; \
		cargo build -p harmony-push-wasm --target wasm32-unknown-unknown; \
		CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
			cargo test -p harmony-sframe -p harmony-sframe-wasm --target wasm32-unknown-unknown'

# Runs the database-backed tests against a throwaway Postgres container.
test-db:
	@set -e; \
	net=harmony-testdb-$$$$; pg=$$net-pg; \
	trap '$(PODMAN) rm -f -v $$pg >/dev/null 2>&1; $(PODMAN) network rm $$net >/dev/null 2>&1' EXIT; \
	$(PODMAN) network create $$net >/dev/null; \
	$(PODMAN) run -d --name $$pg --network $$net -e POSTGRES_PASSWORD=test \
		$(PG_DATA) \
		docker.io/library/postgres:17 -c max_connections=1000 $(PG_FAST) >/dev/null; \
	until $(PODMAN) exec $$pg pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; \
	$(RUN_NET) -e HARMONY_TEST_DATABASE_URL=postgres://postgres:test@$$pg:5432/postgres \
		$(IMAGE) scripts/test-db-tests.sh

# Runs only the given tests against a throwaway PostgreSQL, e.g.
#   make test-db-only T="-p harmony-client --test chat_federation_e2e an_actor_of_another"
test-db-only:
	@set -e; \
	net=harmony-testdb-$$$$; pg=$$net-pg; \
	trap '$(PODMAN) rm -f -v $$pg >/dev/null 2>&1; $(PODMAN) network rm $$net >/dev/null 2>&1' EXIT; \
	$(PODMAN) network create $$net >/dev/null; \
	$(PODMAN) run -d --name $$pg --network $$net -e POSTGRES_PASSWORD=test \
		$(PG_DATA) \
		docker.io/library/postgres:17 -c max_connections=1000 $(PG_FAST) >/dev/null; \
	until $(PODMAN) exec $$pg pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; \
	$(RUN_NET) -e HARMONY_TEST_DATABASE_URL=postgres://postgres:test@$$pg:5432/postgres \
		$(IMAGE) cargo test $(T) -- --nocapture

# Builds the server container image (Docker format keeps HEALTHCHECK).
# The image bundles the web client, built from a checkout of harmony-web (WEB_DIR).
WEB_DIR ?= ../harmony-web
image:
	PODMAN="$(PODMAN)" scripts/server-image.sh localhost/harmony-server:dev $(WEB_DIR)

# End-to-end test of the compose stack.
smoke:
	PODMAN="$(PODMAN)" scripts/smoke.sh

# The JavaScript packages of harmony-wasm in crates/harmony-wasm/pkg, of the lazy-loaded code
# highlighter in crates/harmony-highlight-wasm/pkg and of the media transform worker's SFrame in
# crates/harmony-sframe-wasm/pkg, and of the service worker's reader of pushes in
# crates/harmony-push-wasm/pkg (WASM_TARGET: web, bundler or nodejs; see wasm-bindgen). Built one
# after the other, so that the features of the other modules' dependencies don't change
# harmony-wasm.
WASM_TARGET ?= web
wasm-pkg:
	$(RUN) sh -ec 'cargo build -p harmony-wasm --target wasm32-unknown-unknown --profile wasm; \
		wasm-bindgen --target $(WASM_TARGET) --remove-name-section --remove-producers-section --out-dir crates/harmony-wasm/pkg \
			/cache/target/wasm32-unknown-unknown/wasm/harmony_wasm.wasm; \
		cargo build -p harmony-highlight-wasm --target wasm32-unknown-unknown --profile wasm; \
		wasm-bindgen --target $(WASM_TARGET) --remove-name-section --remove-producers-section --out-dir crates/harmony-highlight-wasm/pkg \
			/cache/target/wasm32-unknown-unknown/wasm/harmony_highlight_wasm.wasm; \
		cargo build -p harmony-sframe-wasm --target wasm32-unknown-unknown --profile wasm; \
		wasm-bindgen --target $(WASM_TARGET) --remove-name-section --remove-producers-section --out-dir crates/harmony-sframe-wasm/pkg \
			/cache/target/wasm32-unknown-unknown/wasm/harmony_sframe_wasm.wasm; \
		cargo build -p harmony-push-wasm --target wasm32-unknown-unknown --profile wasm; \
		wasm-bindgen --target $(WASM_TARGET) --remove-name-section --remove-producers-section --out-dir crates/harmony-push-wasm/pkg \
			/cache/target/wasm32-unknown-unknown/wasm/harmony_push_wasm.wasm'

# End-to-end test of the WebAssembly client (sign-in, ID-Cert, gateway) under Node against the
# compose stack, like the desktop smoke test.
wasm-smoke:
	$(CACHE) env PODMAN="$(PODMAN)" IMAGE="$(IMAGE)" HARMONY_CACHE="$(CARGO_TARGET_VOL)" WEB_DIR="$(WEB_DIR)" \
		scripts/wasm-smoke.sh

# Two full stacks (a.localhost, b.localhost) with a private test CA, to try and test
# federation; see docs/federation-testing.md. Needs port 443 unless FED_HTTPS_PORT is set.
fed-up:
	PODMAN="$(PODMAN)" scripts/fed.sh up

fed-down:
	PODMAN="$(PODMAN)" scripts/fed.sh down

# End-to-end test of federation between the two stacks (brings them up on spare ports
# and always tears them down).
fed-smoke:
	$(CACHE) sh -ec '$(RUN) cargo build -p harmony-client --example fed_probe; \
		PODMAN="$(PODMAN)" IMAGE="$(IMAGE)" FED_PROBE_VOL="$(CARGO_TARGET_VOL)" scripts/fed-smoke.sh'

# Interop tests against the polyproto-rs reference SDK (crate outside the workspace, its own
# lockfile; fetches crates from crates.io). Not part of `check`.
interop:
	$(RUN) sh -ec 'cd interop/polyproto-rs && cargo test $(INTEROP_ARGS)'

# Portability: the client crates must still compile for Windows (mingw, no Windows SDK needed).
# macOS can't be checked here (no Apple SDK); see docs/portability.md.
check-windows:
	$(RUN) cargo check -p harmony-client --target x86_64-pc-windows-gnu

check: lint test test-db build check-windows
