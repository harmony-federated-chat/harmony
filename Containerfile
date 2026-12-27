# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

# Harmony server image: the home server binary plus the built web client.
# Build with `podman build --format docker .` so that HEALTHCHECK is kept.

# Every stage has the label org.harmony.build, so that what old builds leave can be found and
# removed: `podman image prune --filter label=org.harmony.build`.

# The client library for the web client: harmony-wasm and its JavaScript package. A web client
# built without it refuses to start.
FROM docker.io/library/rust:1.100.1-bookworm AS wasm
LABEL org.harmony.build="server-image"
# Must be the version of the wasm-bindgen crate in Cargo.lock.
RUN rustup target add wasm32-unknown-unknown \
    && cargo install wasm-bindgen-cli --version 0.2.130 --locked
WORKDIR /src
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY crates/ crates/
# The code highlighter is a module of its own, which the web client loads on the first code block;
# so are the SFrame code of the media transform worker and the service worker's reader of pushes.
# Built one after the other, so that the features of its dependencies don't change harmony-wasm.
RUN cargo build --profile wasm --locked -p harmony-wasm --target wasm32-unknown-unknown \
    && wasm-bindgen --target web --remove-name-section --remove-producers-section --out-dir /pkg \
        target/wasm32-unknown-unknown/wasm/harmony_wasm.wasm \
    && cargo build --profile wasm --locked -p harmony-highlight-wasm --target wasm32-unknown-unknown \
    && wasm-bindgen --target web --remove-name-section --remove-producers-section --out-dir /pkg-highlight \
        target/wasm32-unknown-unknown/wasm/harmony_highlight_wasm.wasm \
    && cargo build --profile wasm --locked -p harmony-sframe-wasm --target wasm32-unknown-unknown \
    && wasm-bindgen --target web --remove-name-section --remove-producers-section --out-dir /pkg-sframe \
        target/wasm32-unknown-unknown/wasm/harmony_sframe_wasm.wasm \
    && cargo build --profile wasm --locked -p harmony-push-wasm --target wasm32-unknown-unknown \
    && wasm-bindgen --target web --remove-name-section --remove-producers-section --out-dir /pkg-push \
        target/wasm32-unknown-unknown/wasm/harmony_push_wasm.wasm

FROM docker.io/library/node:26-bookworm-slim AS web
LABEL org.harmony.build="server-image"
WORKDIR /web
# The web client lives in the harmony-web repo: pass it as `--build-context websrc=../harmony-web`.
COPY --from=websrc package.json package-lock.json ./
RUN npm ci
COPY --from=websrc . ./
# This image's harmony-wasm, in place of any package the checkout has.
RUN rm -rf src/lib/wasm src/lib/wasm-highlight src/lib/wasm-sframe src/lib/wasm-push
COPY --from=wasm /pkg src/lib/wasm
COPY --from=wasm /pkg-highlight src/lib/wasm-highlight
COPY --from=wasm /pkg-sframe src/lib/wasm-sframe
COPY --from=wasm /pkg-push src/lib/wasm-push
RUN npm run build

FROM docker.io/library/rust:1.100.1-bookworm AS server
LABEL org.harmony.build="server-image"
WORKDIR /src
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY crates/harmony-core/Cargo.toml crates/harmony-core/
COPY crates/harmony-client/Cargo.toml crates/harmony-client/
COPY crates/harmony-wasm/Cargo.toml crates/harmony-wasm/
COPY crates/harmony-highlight-wasm/Cargo.toml crates/harmony-highlight-wasm/
COPY crates/harmony-e2ee/Cargo.toml crates/harmony-e2ee/
COPY crates/harmony-sframe/Cargo.toml crates/harmony-sframe/
COPY crates/harmony-sframe-wasm/Cargo.toml crates/harmony-sframe-wasm/
COPY crates/harmony-push-wasm/Cargo.toml crates/harmony-push-wasm/
COPY crates/harmony-markdown/Cargo.toml crates/harmony-markdown/
COPY crates/harmony-server/Cargo.toml crates/harmony-server/
# Build the dependencies first, against empty crates, so this layer is cached
# until a manifest changes.
RUN for c in core client wasm highlight-wasm e2ee sframe sframe-wasm push-wasm markdown; do mkdir -p crates/harmony-$c/src && touch crates/harmony-$c/src/lib.rs; done \
    && mkdir -p crates/harmony-server/src \
    && touch crates/harmony-server/src/lib.rs \
    && echo 'fn main() {}' > crates/harmony-server/src/main.rs \
    && cargo build --release --locked -p harmony-server
COPY crates/ crates/
RUN touch crates/*/src/*.rs && cargo build --release --locked -p harmony-server

FROM docker.io/library/debian:bookworm-slim
LABEL org.harmony.build="server-image"
LABEL org.opencontainers.image.title="Harmony server" \
      org.opencontainers.image.description="Harmony polyproto home server with the bundled web client" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.source=""
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin harmony
COPY --from=server /src/target/release/harmony-server /usr/local/bin/harmony-server
COPY --from=web /web/build /usr/share/harmony/web
# State that must survive restarts, such as the home server identity key. Mount
# a volume here; a new named volume inherits this ownership.
RUN mkdir -p /var/lib/harmony && chown harmony:harmony /var/lib/harmony && chmod 700 /var/lib/harmony
VOLUME /var/lib/harmony
USER harmony
ENV HARMONY_LISTEN=0.0.0.0:8080 \
    HARMONY_WEB_DIR=/usr/share/harmony/web \
    HARMONY_DATA_DIR=/var/lib/harmony
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["harmony-server", "healthcheck"]
ENTRYPOINT ["harmony-server"]
