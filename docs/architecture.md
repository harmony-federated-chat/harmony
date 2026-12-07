# Architecture

> **Repository split.** The desktop app (`crates/harmony-desktop`), the web client (`web/`), the chat spec (`docs/spec/`) and the design system (`docs/design/`) now live in their own repositories in the `harmony-federated-chat` organisation: harmony-desktop, harmony-web, harmony-spec and harmony-design. Sections below that describe them still apply; paths refer to those repositories.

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

## Federation

Servers never talk chat to each other; clients talk to each host directly. What
servers ask one another is the status of ID-Certs (core §9.6, §9.7), through the
`/.p2/core/v1/idcert/` routes, found by the domain of a federation ID. The
`federation` module of `harmony-server` fetches and caches them
(`federation::resolver`), runs key trials and issues foreign server access
tokens (FSATs, `federation::fsat`, `routes::federation`), and provides the real
certificate store for signed chat writes (`federation::certs`). The gateway and
the chat routes accept HSATs and FSATs through one authenticator
(`AppState::tokens`). Server-wide and per-community allow/blocklists decide
which servers' actors take part (`federation::policy`). See
[configuration.md](configuration.md) and
[federation-testing.md](federation-testing.md).

## Cryptography

Harmony defends against "harvest now, decrypt later": recorded traffic and state
that a future quantum computer could read. Key agreement is hybrid
post-quantum everywhere; signatures are not yet.

| Where | Algorithm | Post-quantum safe? |
|---|---|---|
| Chat group key agreement (MLS, `harmony-e2ee`) | `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`, codepoint `0x004F` (provisional, draft-ietf-mls-pq-ciphersuites), openmls 0.10 with libcrux | Yes: ML-KEM-768 + X25519 hybrid KEM |
| MLS message protection | AES-128-GCM | Adequate (see notes) |
| Envelope, attachment, history-key and vault encryption | XChaCha20-Poly1305 with 256-bit keys, HKDF-SHA-256 | Yes |
| TLS, native clients and server-to-server (rustls with aws-lc-rs) | `X25519MLKEM768` preferred, X25519 as fallback | Yes when the peer offers it |
| TLS, browsers and the Caddy proxy of the federation stack | `X25519MLKEM768` negotiated by the browser and Go's TLS stack | Yes |
| Identity: ID-Certs and ID-CSRs, key trials, message and envelope signatures, cache validity, credentials | Hybrid Ed25519 + ML-DSA-87, both must verify; certificates keep Ed25519 as subject key and signature and carry ML-DSA in X.509 alternative-key extensions | Yes, as long as ML-DSA holds (and Ed25519 stays verifiable for plain polyproto peers) |
| MLS leaf and handshake signatures | Ed25519 (the suite fixes it; the hybrid credential binds the key) | No: residual risk, see spec §4.2.6 |
| Database connection (sqlx, rustls with ring) | classical TLS inside the compose network | No |

Notes:

- AES-128-GCM only protects MLS handshake traffic and small key shares; bulk content uses
  the 256-bit XChaCha20-Poly1305 layer. A quantum computer halves the effective key
  length of a symmetric cipher (Grover), so 256-bit keys keep 128 bits.
- Since the NSA advisory of 2026-12-02 Ed25519 alone is not trusted: every signature is
  Ed25519 + ML-DSA-87 and valid only if both parts verify. A signature is 4691 bytes, an actor
  ID-Cert about 7.7 KB. The MLS handshake keeps plain Ed25519 because openmls has no hybrid
  signature scheme; see [the chat spec](spec/harmony-chat.md) §4.2.6 for the residual risk.
- The MLS codepoint is provisional. When IANA assigns final values, it changes in a new
  profile version.
- Native TLS installs the aws-lc-rs provider once per process (`harmony_client::tls`,
  `harmony_server::tls`); `reqwest` is built without a provider of its own, so a client
  made before installation fails loudly instead of using a classical-only default.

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

## SCIM and actor accounts

`crates/harmony-server/src/scim/` is the SCIM 2.0 service provider (core 6.2) at
`/.p2/core/v1/scim/v2`. Every request needs the bearer token from `idp_config`
(compared in constant time) and errors use the SCIM error document. It serves
`ServiceProviderConfig`, `ResourceTypes`, `Schemas`, and `Users` and `Groups`
(create, get, list with `filter`, `startIndex` and `count`, `PUT`, `PATCH`,
`DELETE`). `ETag` and `If-Match` follow `meta.version`. Sorting, bulk and
`.search` are not supported, and filters do not support `valuePath` brackets.

Accounts live in the `actors` table behind `repo::ActorRepo`
(`find_by_external_id` is what the OIDC login uses, `find_by_localpart`,
`find_by_id`):

- `userName` is the FID localpart: lowercased and checked with `harmony-core`'s
  FID rules (so at most 160 characters of `a-z 0-9 . _ % + -`), unique
  case-insensitively, `409 uniqueness` on a clash.
- `externalId` is required and unique; it is the identity provider's subject.
- A new actor has `status = pending` until its first ID-Cert is issued
  (`ActorRepo::mark_active`, core 6.5).
- `active: false` deactivates the account. `DELETE` tombstones it (`deleted_at`);
  the row keeps its localpart and `externalId`, so an FID is never reused.
- A `userName` change moves the localpart, unless the actor has the persisted
  override (`localpart_persist`, scope `p2:core:fid:manage:persist`, core 6.3.1).
  The localpart-only migration (core 12) is a `HOOK(localpart-migration)`.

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
  (core 6.2.1, with public subject identifiers). Harmony's SCIM server
  (below) receives the sync;
- invite-based signups (`allowUserSignups = withToken`) and emailed login codes
  (`emailOneTimeAccessAsUnauthenticatedEnabled`) are enabled. Login codes need
  SMTP, which compose does not configure: set it in Pocket ID's settings
  (admin UI) to make "email me a login code" send mail;
- if `ADMIN_EMAIL` is set and this is the first run, that administrator exists
  and the log shows one line `ADMIN SETUP: open <link> ...` with a one-time
  link (valid 7 days) to register a passkey. Find it with
  `podman compose logs harmony | grep "ADMIN SETUP"`.

### Signup through an invite link

A community invite or a personal DM link (`https://<host>/invite/<code>`) also creates accounts,
unless the administrator turned it off with `HARMONY_ALLOW_INVITE_SIGNUPS=false`. The flow:

1. The browser opens `GET /invite/<code>`, a server-rendered page (not the web client). For a valid
   invite (not expired, uses left) it shows what the invite is for and, if signups are allowed,
   a **Create an account** button.
2. The button is a `POST /invite/<code>/signup`. The server checks the rate limits (5 per address
   and 20 per invite and hour), then asks Pocket ID for a signup token: `POST /api/signup-tokens`
   with the API key, `{"ttl": "900s", "usageLimit": 1}`. The token is single-use and expires
   after 15 minutes at Pocket ID itself, so unused ones need no cleanup. The server records it in
   `invite_signups`, and until it expires it holds one place of the invite's `max_uses`.
3. The browser is redirected (303) to `<Pocket ID URL>/st/<token>`, Pocket ID's own signup page:
   the person picks a username and email and registers a passkey there. Pocket ID has no way to
   send the browser back to Harmony afterwards (the `redirect` parameter of `/st/` is dropped by
   its signup page), so the invite page tells the person to return to the app.
4. In the desktop app, the signed-out sign-in screen has **Join with an invite**. It reads the
   invite without a session, shows **Create an account** (opens the invite page in the browser)
   and **Sign in and join**. The sign-in is the normal OIDC login; the first one makes Pocket ID
   push the new user to Harmony (the login-sync), and the app then accepts the invite it kept.

Harmony never creates the account itself: Pocket ID does, and Harmony learns the user by SCIM.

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

## Login and sessions

Login is the witnessed authorization code flow (core 6.1, 6.7). The server is
the authorization server toward public clients and a confidential client toward
the identity provider; clients never see an IdP token.

1. The client opens `GET /.p2/core/v1/auth/authorize` in the user's browser with
   a PKCE S256 challenge and a redirect URI. Native apps use RFC 8252's loopback
   address (`http://127.0.0.1:<random port>/callback`, so no client secret is
   needed); the web client uses `<public URL>/auth/callback`. Anything else is
   refused (`auth::redirect`).
2. The server stores the attempt and redirects to the IdP with its own state,
   nonce and PKCE (the two PKCE pairs are independent).
3. The IdP returns to `/.p2/core/v1/auth/oidc/callback`. The server exchanges
   the code with its client secret, validates the ID token (`auth::idtoken`,
   JWKS cached, refetched on an unknown `kid`), maps the identity to a
   SCIM-provisioned actor (`auth::ActorLookup`) and commits a pending session
   record, then redirects the client with the server's own code.
4. The client redeems that code with its PKCE verifier at `POST .../auth/token`
   and receives the HSAT. Only its SHA-256 hash is stored. Sessions are listed
   and revoked under `.../sessions`; the IdP's back-channel logout revokes
   sessions too. `auth::AuthSession` extracts a session from a bearer token,
   and `auth::SensitiveAction` adds the step-up proof of core 6.6.

`harmony-client::login` has the client side: `LoopbackLogin` (native),
`PendingLogin` (for a web redirect) and `SessionsClient`. Routes and payload
choices are in [spec-notes.md](spec-notes.md).

## Desktop: where to change what

`crates/harmony-desktop/src/`. Logic lives in `state.rs` (testable without iced); `app/` wires it to the backend and iced (Elm style: `Msg` in, `Task` out); `view/` only draws. Neither `app/` nor `view/` has a file over about 900 lines.

| Change | Files |
|---|---|
| New backend call | the `Backend` trait in `backend.rs` (plus its types) → `real/` (`mod.rs`, or the topic file: `account.rs`, `roles.rs`, `moderation.rs`, `profile.rs`, `rail.rs`, `live*.rs`; wire/domain mapping in `map.rs`) → `mock.rs` (`mock_admin.rs`, `mock_automation.rs` for the admin and bot parts) |
| New `Msg` | add the variant to the enum in `app/mod.rs`, under its area heading; handle it in `update_<area>` in `app/<area>.rs`; add the variant to the matching line in `App::update_msg` (the dispatcher, exhaustive), or the compiler tells you |
| New screen or dialog | a `Dialog` variant in `app/mod.rs`; opening and submitting in `app/dialogs.rs` (`OpenDialog`, `dialog_submit`, `dialog_done`); drawing in `view/dialog/<kind>.rs` and the kind's line in `view/dialog/mod.rs`. A whole feature with its own state gets a pair like `moderation.rs` + `view_moderation.rs` |
| User menu, member mod actions, delete others' messages | `usermenu.rs` (items by perms and rank, `Msg::UserMenu`, `run`) + `view_usermenu.rs`; right-click wiring in `view/members.rs` and `view/timeline.rs`; `Backend::moderate_member` |
| Notification settings (levels, mutes, badge rules) | `notif.rs` (pure) + `app/notif.rs` (`Msg::Notif*`) + `view_notif.rs` (dialog); badges in `state.rs` (`channel_badge`, `community_badge`); `Backend::set_notifications` |
| Side lanes (thread, pins, members) | `lanes.rs` (pure: open order, collapse, fit to the window, per-channel memory in `lanes.json` via `prefs.rs`, `addable` = what the "+" lists) + `app/lanes.rs` (`Msg::Lane`, `sync_lanes`, the "+" menu state `lane_menu`) + `view_lanes.rs` (shared frame, strips, the "+" column and menu, SVG icons from `assets/icons/`). The lane row is the only control surface: the channel header has no panel buttons; the lane bodies are `view_threads::panel`, `view_expressions::pins_panel`, `view/members.rs` |
| Theme colours | `theme.rs`: `theme::t()` returns the palette of the mode in use; tokens come from `tokens_gen.rs` |
| Markdown | `mdview.rs` draws parsed Markdown (the parser is `harmony-markdown`); mentions, emoji and links in plain text are in `richtext.rs` |
| Extra chat lanes (more conversations beside the main chat) | `Lane::Extra(id)` in `lanes.rs` joins the same layout (LRU folding, `STRIP`, `MIN_CHAT`, widths per id; order main, side lanes, members, extras; `Memory.extras` = `SavedExtra` list restored on start, extras are not kept per channel but carried over when the main channel changes) + `extras.rs` (`Extras`: id to conversation `Nav` and per-lane `ExtraUi` draft/reply/files, `ExtraMsg`) + `app/extras.rs` (`open_beside`, `jump_to_extra`, `make_main` swap, switcher, send via `Chat::send_in`, `sync_extras` = restore + `Chat::set_watching`) + `view_extras.rs` (header with channel switcher, timeline via `view::timeline::timeline_in`, composer). Opening: Ctrl+click (`Msg::Ctrl` tracks the key, `App::ctrl`), middle-click, "Open beside" in channel and DM menus (`MenuTarget::Dm`) = `Msg::OpenBeside(Nav)`. Read state: `Chat::watching` (unfolded extras) counts as viewing in `incoming`, `on_page`, `send_result`, `on_caught_up`; a folded lane's strip dot is `Chat::has_news`. Extras are full chats: per-lane `@name`/`/command` suggestions (`ExtraUi.mention`, `Chat::*_in(nav, ..)` resolve people, roles and commands in the lane's own community), Edit and Pin in the toolbar (`ExtraUi.editing`; `SetPin` pins in `channel_of_message`), typing notices sent and shown per lane, dropped files go to `Extras.hover` (the lane under the pointer), the emoji picker opens in the lane (`picker_layer(.., Some(id))`), and a jump to an open lane flashes its border (`Extras.flash`, 1 s). Every composer (main, thread, extra) uses `view::composer_box`: the `text_editor` keeps its own border and focus ring and fills the width, with `composer_pad` reserving room for the attach, emoji and send buttons laid over it in a `stack!` |
| Test hooks | `HARMONY_DESKTOP_MOCK=1` runs on `mock.rs`; `HARMONY_MOCK_SIGNED_IN=1` skips login; `HARMONY_MOCK_OPEN=<requests\|create-community\|security\|settings\|mention\|bio\|profile\|jump\|channel-perms\|community-delete\|thread\|forum\|lanes\|lane-add\|chat-lanes\|admin-user\|pinned-channels\|channel-drag\|user-menu\|recent\|notifications>` is handled in `app/navigation.rs` (`Msg::Initial`); `HARMONY_DESKTOP_OPEN_MODERATION`, `HARMONY_DESKTOP_OPEN_MEMBER_ROLES` and `HARMONY_DESKTOP_SHOT` are read in `App::boot` (`app/mod.rs`); `HARMONY_DESKTOP_WINDOW=<w>x<h>` sets the first window size; `HARMONY_DESKTOP_SCREENSHOT=<png>` (+ `_DELAY_MS`) saves the window and exits (`screenshot_task`) |

### `app/` (one `impl App` per area, each with `update_<area>` and its helpers)

| File | Area |
|---|---|
| `mod.rs` | `Msg`, `Dialog`, `Form`, `App`, `boot`, `subscription`, `update_msg` (the dispatcher), small misc messages |
| `login.rs` | sign-in, invite, code and sign-out flows |
| `navigation.rs` | `Initial`, communities, channels, conversations, `start_main`, `after_navigation` |
| `dms.rs` | DM requests, personal invite links, privacy |
| `rail.rs` | server rail: folders, drag, menu, saving |
| `timeline.rs` | pages, live events, hover, reactions, read receipts |
| `attachments.rs` | previews, saving, uploads, images (`fetch_images`) |
| `composer.rs` | typing, mentions (`refresh_mention`), `submit`, reply, edit, delete |
| `dialogs.rs` | `dialog_submit` and `dialog_done` for every dialog kind |
| `settings.rs` | tabs, sessions, presence, accent and theme |
| `profile.rs` | profile page, personas, bio |

`view/` mirrors this: `mod.rs` (`view`, `face`, `avatar`, `modal`, fonts), `login`, `rail`, `navigation` (sidebar, DM and channel lists), `timeline` (main area, messages), `attachments`, `composer`, `members`, `settings`, and `dialog/` (`mod.rs` dispatches by kind to `community`, `dm`, `persona`, `account`, `viewer`; shared `dialog_input`, `dialog_buttons`, `dialog_err`). A `Msg` or view moves between areas freely: the files share names through `use super::*`.

### Tests

Run in the dev container (see `RUN` in the Makefile), with a filter:
- `cargo test -p harmony-desktop state::` — pure logic (`state.rs`, `state_tests.rs`);
- `cargo test -p harmony-desktop app::composer` (or `app::login`, `app::profile`, `app::timeline`) — update tests sit in the area file they test;
- `cargo test -p harmony-desktop mock::`, `mdview::`, `richtext::` — mock backend, Markdown, mentions;
- real backend, against a throwaway PostgreSQL: `make test-db-only T="-p harmony-desktop real::tests::<filter>" CARGO_TARGET_VOL=harmony-target-<branch>` (tests in `real/tests.rs`).
