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
database password, the Pocket ID encryption key and the Pocket ID API key
(see `.env.example`); `scripts/smoke.sh` generates all of them.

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
`identity/` holds the home server's own key and self-signed ID-Cert (the key
in the `harmony-data` volume, the certificate in the database), the signed
cache validity information, and ID-Cert issuance. Issuance asks an
`IssuanceAuthorizer` whether a request may have a certificate; the session
machinery (HSATs, the one-time initial allowance, sensitive actions) implements
that trait and is plugged in with `AppState::with_issuance_authorizer`. Until
then every issuance request is answered 401.

Nothing is placed in front of Harmony's routes as an authentication proxy,
because federation needs public discovery and certificate routes.

## Identity provider setup

After the migrations, the server runs `idp::pocket_id::bootstrap` in the
background (it retries for up to five minutes while Pocket ID starts). It uses
the Pocket ID admin API, authenticated with the `STATIC_API_KEY`, and only
writes what differs, so it is a no-op on later starts. It makes sure that:

- a confidential OIDC client with the fixed ID `harmony` exists, with PKCE,
  no consent screen, the redirect URI `<public URL>/.p2/core/v1/auth/oidc/callback`
  and the back-channel logout URL
  `<HARMONY_INTERNAL_URL>/.p2/core/v1/auth/oidc/backchannel-logout`;
- a SCIM service provider for that client points at
  `<HARMONY_INTERNAL_URL>/.p2/core/v1/scim/v2` with a random bearer token.
  Pocket ID sets SCIM `externalId` to the user ID, which is the OIDC `sub`
  (core 6.2.1, with public subject identifiers). The SCIM server is part of
  milestone M3; until then the sync fails, which is logged and tolerated;
- invite-based signups (`allowUserSignups = withToken`) and emailed login codes
  (`emailOneTimeAccessAsUnauthenticatedEnabled`) are enabled. Login codes need
  SMTP, which compose does not configure: set it in Pocket ID's settings
  (admin UI) to make "email me a login code" send mail;
- if `ADMIN_EMAIL` is set and this is the first run, that administrator exists
  and the log shows one line `ADMIN SETUP: open <link> ...` with a one-time
  link (valid 7 days) to register a passkey. Find it with
  `podman compose logs harmony | grep "ADMIN SETUP"`.

The client secret and the SCIM token are kept in the `idp_config` table and
never logged. A client secret is only shown by Pocket ID once, so a missing or
revoked stored secret is replaced by a new one.

### Issuer split

Browsers reach Pocket ID at its public `APP_URL`, but the server reaches it at
`http://pocket-id:1411`. The OIDC issuer is always the public URL: it is in the
signed tokens and in the discovery document, whichever address serves it.
`OidcEndpoints::discover` therefore fetches the discovery document from the
internal URL, requires `issuer` to equal the public URL, keeps the
authorization and end-session endpoints public (browsers are redirected to
them) and rewrites the token, userinfo and JWKS endpoints to the internal URL
(calls made by the server). The `idp` module documents the fixed paths: the
OIDC callback `/.p2/core/v1/auth/oidc/callback` and the SCIM base
`/.p2/core/v1/scim/v2`.
