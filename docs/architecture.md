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

The server reads its configuration from environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `HARMONY_DATABASE_URL` | required | PostgreSQL connection URL. Connection is retried for about 60 s, then embedded migrations run. |
| `HARMONY_LISTEN` | `0.0.0.0:8080` | Listen address. |
| `HARMONY_WEB_DIR` | `/usr/share/harmony/web` | Built web client. If absent, only the API is served. |

Routes: `/healthz` (liveness), `/readyz` (200 when the database answers), and
the web client for everything else, with a single-page-app fallback to
`index.html`. `/.p2/` and `/.well-known/` never fall back, so protocol routes
return a real 404. `harmony-server healthcheck` probes `/healthz` and is used
as the container health check.

Nothing is placed in front of Harmony's routes as an authentication proxy,
because federation needs public discovery and certificate routes.
