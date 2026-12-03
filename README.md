# Harmony

Harmony is an independent implementation suite of
[polyproto](https://polyproto.org/docs/protocols/core), a federated identity
protocol, written from scratch in Rust and TypeScript. It consists of a protocol
library, a home server and a web client, and will add a Discord-style chat
extension (communities and channels) on top of unmodified polyproto core. The
target specification is polyproto core v1.0-beta.16.

Status: **pre-alpha (milestone M0)**. This repository currently contains the
project skeleton only; no protocol functionality is implemented yet.

## Components

| Component | Path | Description | Licence |
|---|---|---|---|
| `harmony-core` | `crates/harmony-core` | Protocol types, certificates and cryptography, no I/O | Apache-2.0 OR MIT |
| `harmony-client` | `crates/harmony-client` | Client library | Apache-2.0 OR MIT |
| `harmony-wasm` | `crates/harmony-wasm` | WebAssembly build of the client library | Apache-2.0 OR MIT |
| `harmony-server` | `crates/harmony-server` | Home server (axum) | AGPL-3.0-or-later |
| Web client | `web/` | SvelteKit application | Apache-2.0 OR MIT |

See [docs/architecture.md](docs/architecture.md) for how the pieces fit together
and [docs/spec-coverage.md](docs/spec-coverage.md) for conformance status.

## Building and testing

All tooling runs in a container, so the only requirements are `make` and Podman
(or set `PODMAN=` to another container engine).

```sh
make dev-image   # build the dev container (Rust, Node, reuse)
make check       # lint, test and build everything
```

Individual targets: `fmt`, `lint`, `test`, `build`.

## Licence

The libraries (`harmony-core`, `harmony-client`, `harmony-wasm`) and the web
client are available under either the Apache License 2.0 or the MIT licence, at
your option. The server (`harmony-server`) is licensed under the GNU Affero
General Public License v3.0 or later. The full texts are in
[LICENSES/](LICENSES/); every file carries an SPDX header or is covered by
`REUSE.toml`, and compliance is checked with `reuse lint`.
