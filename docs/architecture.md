# Architecture

Harmony implements polyproto core v1.0-beta.16 and a chat extension built on
top of it. This page describes the intended structure; at milestone M0 only the
skeleton exists.

## Crates

| Crate | Role |
|---|---|
| `harmony-core` | Protocol types, ID-Cert and ID-CSR handling, signatures. Pure logic with no I/O, so it can run on the server, natively and in WASM. |
| `harmony-client` | Client library: HTTP and gateway access to home servers, session and key management, built on `harmony-core`. |
| `harmony-wasm` | `wasm32-unknown-unknown` build of the client library, exposing it to JavaScript. |
| `harmony-server` | Home server (axum). Authenticates users via OIDC, issues ID-Certs, stores data and federates with other servers. |

## Web client

`web/` is a SvelteKit application built with `adapter-static`. It uses
`harmony-wasm` for all protocol logic, including per-session identity key
generation. The home server serves the built static files, so a deployment
needs no separate web host.

## Deployment model

A deployment is one server container image (the server binary plus the web
client build, built from `Containerfile`) started by `compose.yaml`, which
works under Docker and Podman. The compose file also runs PostgreSQL 17 and a
bundled [Pocket ID](https://pocket-id.org) instance as the OIDC identity
provider, so users sign in with passkeys. The two required settings are the
database password and the Pocket ID encryption key (see `.env.example`).
Wiring the server to Pocket ID is not done yet.

The server is configured with `HARMONY_*` environment variables and an
optional TOML file; see [configuration.md](configuration.md) for every option.

Routes: `/healthz` (liveness), `/readyz` (200 when the database answers),
`/.well-known/polyproto-core` (discovery), `/.p2/core/v1/` (core routes,
starting with `capabilities`), further `/.p2/<extension>/` base paths mounted
from `routes::builtin_extensions`, and the web client for everything else,
with a single-page-app fallback to `index.html`. `/.p2/` and `/.well-known/`
never fall back, so unknown protocol routes return a 404 problem document.
Errors on protocol paths are `application/problem+json` (see
[spec-notes.md](spec-notes.md)). `harmony-server healthcheck` probes `/healthz`
and is used as the container health check.

Code layout in `crates/harmony-server/src/`: `config` (typed settings),
`telemetry` (logging, request IDs), `error` (`ApiError`), `http` (shared
layers: compression, limits, timeout), `routes/` (router and handlers),
`capabilities` (registry that features add entries to), `repo` (the only
code that writes SQL) and `state` (`AppState`: config and pool).

Nothing is placed in front of Harmony's routes as an authentication proxy,
because federation needs public discovery and certificate routes.
