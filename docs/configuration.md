# Configuration

The server reads its settings from environment variables with the prefix
`HARMONY_`, optionally layered over a TOML file. Variables win over the file.
`HARMONY_CONFIG` names the file; without it only variables are used.

The configuration is validated at startup. Every problem is reported at once
and the server exits with a non-zero status. Secrets such as the database
password are never printed.

## Options

| Variable | TOML key | Default | Meaning |
|---|---|---|---|
| `HARMONY_CONFIG` | n/a | none | Path of a TOML file with the keys in this table. |
| `HARMONY_LISTEN` | `listen` | `0.0.0.0:8080` | IP address and port to bind. Use `[::]:8080` for IPv6 (and usually IPv4 too, depending on the host's dual-stack setting). Core §5.5 requires software to handle both IP versions. |
| `HARMONY_DOMAIN` | `domain` | `localhost` | The visible domain name: the domain that appears on the ID-Certs this server issues. A bare name such as `example.org`, optionally with a port (`example.org:8443`), without scheme or path. See "Ported server names". |
| `HARMONY_PUBLIC_URL` | `public_url` | `https://<domain>` | Where clients reach this server (the "actual domain name" of core §5.2), as `http(s)://host[:port]` without a path. Set it when the server is hosted under a different name than `HARMONY_DOMAIN`. |
| `HARMONY_DATABASE_URL` | `database_url` | required | PostgreSQL URL, `postgres://user:password@host:5432/db`. |
| `HARMONY_WEB_DIR` | `web_dir` | `/usr/share/harmony/web` | Directory of the built web client. If it has no `index.html`, only the API is served. It is served with a Content-Security-Policy made from its `index.html` at start: restart after putting another build in place. |
| `HARMONY_DOWNLOADS_DIR` | `downloads_dir` | `<data_dir>/downloads` | Folder of the desktop app files offered at `/download`. See "Desktop app downloads". |
| `HARMONY_OIDC_DISCOVERY_URL` | `oidc_discovery_url` | none | URL of the identity provider's OpenID configuration document (`.../.well-known/openid-configuration`). Core §5.2 requires it in `/.well-known/polyproto-core`; while unset, that route answers 503 `not_configured` and the server logs a warning. |
| `HARMONY_POCKET_ID_URL` | `pocket_id_url` | none | Pocket ID as reached by the server, `http://pocket-id:1411` in compose. Without it the identity provider setup is skipped. See [architecture.md](architecture.md#identity-provider-setup). |
| `HARMONY_POCKET_ID_API_KEY` | `pocket_id_api_key` | required with the URL | Pocket ID's `STATIC_API_KEY`. A secret, never logged. |
| `HARMONY_POCKET_ID_PUBLIC_URL` | `pocket_id_public_url` | the Pocket ID URL | Pocket ID's `APP_URL`: the URL browsers use, and the OIDC issuer. |
| `HARMONY_INTERNAL_URL` | `internal_url` | `http://harmony:8080` | This server as Pocket ID reaches it (SCIM endpoint, back-channel logout). |
| `ADMIN_USERNAME` | `admin_username` | from the email: letters, digits, `.` `_` `-`, without them at the ends, else `admin` | Username of the first administrator, and so the local part of their address: 1 to 32 letters, digits, `.`, `_` or `-`, starting and ending with a letter or digit, stored lower-case. Used only on the first setup, when the administrator is created (not when `ADMIN_EMAIL` is changed later, nor when a user with that email exists). An invalid value stops the server. If the name is taken or reserved, no administrator is created. Each start logs one line, `ADMIN READY: username=…` or `ADMIN FAILED: …`; a failed first setup is tried again at the next start. |
| `ADMIN_DISPLAY_NAME` | `admin_display_name` | `Admin` | Display name of that administrator, up to 64 characters. Used on the same first setup. |
| `ADMIN_EMAIL` | `admin_email` | none | Email of the first administrator, created in Pocket ID on the first run. It only appoints: the user ID is stored, and the address gives no rights afterwards. Each value is handled once, at a start. A new value appoints the user with that address, or creates one (sign-in link in the log). If the stored administrator no longer exists the log says so: give an account the administrator role in Pocket ID, or change the value. |
| `HARMONY_DATA_DIR` | `data_dir` | `/var/lib/harmony` | Directory for state that must survive restarts. Holds the home server identity key. In the container image it is a volume; compose mounts the named volume `harmony-data` there. |
| `HARMONY_SERVER_KEY_FILE` | `server_key_file` | `<data dir>/server-key.pem` | File with the home server's Ed25519 identity key (PKCS #8 PEM). If it does not exist on the first start, a key is generated and written there with mode 0600. |
| `HARMONY_SERVER_KEY` | `server_key` | none | The identity key as PKCS #8 PEM text, instead of a file (for example from a secret store). Wins over the file and is never written to disk. A secret, never logged. |
| `HARMONY_SERVER_CERT_LIFETIME_DAYS` | `server_cert_lifetime_days` | `1825` | Lifetime of the home server's own ID-Cert (core §9.3 suggests 3 to 15 years). |
| `HARMONY_SERVER_CERT_RENEW_BEFORE_DAYS` | `server_cert_renew_before_days` | `90` | The server certificate is renewed with the same key this long before it expires (checked at start and hourly). Must be less than the lifetime. |
| `HARMONY_ACTOR_CERT_LIFETIME_DAYS` | `actor_cert_lifetime_days` | `30` | Lifetime of the ID-Certs issued to actor sessions (core §9.1 recommends at most 60 days). Never extends beyond the server certificate. |
| `HARMONY_CACHE_TTL_SECS` | `cache_ttl_secs` | `3600` | Time to live of the cache validity information attached to served ID-Certs (core §9.6 recommends 1 to 12 hours; at most 43200). |
| `HARMONY_ALLOW_INVITE_SIGNUPS` | `allow_invite_signups` | `true` | Whether an invite link (community or personal) may also create an account on this server for a person who has none. When `false` the invite page shows no "Create an account" button, `POST /invite/<code>/signup` answers 403 and invite previews say `signup_available: false`. Accepting invites with an existing account is not affected. Needs the bundled Pocket ID. See [architecture.md](architecture.md#signup-through-an-invite-link). |
| `HARMONY_INVITE_PREVIEWS` | `invite_previews` | `true` | Whether an invite link pasted into a chat service shows a card with the community's name, description and picture (tags in the head of `/invite/<code>`, only with the web client). Anyone who has the link can see these anyway. No inviter name or member count; personal and dead invites get a neutral text. |
| `HARMONY_FEDERATION_ALLOW` | `federation_allow` | empty | Comma-separated server domains (an array in the TOML file). If not empty, only actors of these servers may use this one. A server-wide allowlist; see "Federation" below. |
| `HARMONY_FEDERATION_BLOCK` | `federation_block` | empty | Comma-separated server domains that may never federate with this server. Wins over `HARMONY_FEDERATION_ALLOW` and over every community's own policy. An entry may name a port (`evil.example:8443`), and then covers only that port; the same domain without a port (port 443) is refused too, to be safe. |
| `HARMONY_FEDERATION_CA_FILE` | `federation_ca_file` | none | PEM file with extra root certificate(s) trusted for outbound HTTPS to other servers, next to the system roots. For a private CA such as the one of the federation test setup. The server refuses to start if the file cannot be read. |
| `HARMONY_FEDERATION_ALLOW_PRIVATE_ADDRESSES` | `federation_allow_private_addresses` | `false` | Whether requests to other servers may go to loopback, private, link-local, CGNAT and unique-local addresses. Other people choose which names the server asks, so leave this off on a public server. Set it to `true` for development, a test setup on one host, or servers that reach each other inside one network. Also needed when your router resolves another server's (or your own second server's) public domain to a LAN address: the log then says that a server with a private address was not contacted. A network whose machines have public IPv6 addresses cannot be told apart from the Internet. While it is off, these requests do not use an HTTP proxy from the environment; a server that reaches the Internet only through one has to turn it on, and then has no address check. The server warns at the start when a proxy is set and passed by. |
| `HARMONY_CHAT_PUSH_ALLOW_LOCAL_ENDPOINTS` | none | `false` | Whether push endpoints may be plain `http` or name loopback and private addresses (for development). While it is off, push notifications do not use an HTTP proxy from the environment either; a server that needs one has to turn this on, which also drops the address check. |
| `HARMONY_FEDERATION_RECHECK_SECS` | `federation_recheck_secs` | `21600` | How often the status of the ID-Cert of every foreign device with a session here is checked with its home server (harmony-chat §3.2 requires at least every 24 hours, so at most `86400`). |
| `HARMONY_CONTINUITY_ATTEMPTS` | `continuity_attempts` | `3` | Failed attempts to reach an actor's home server after which it counts as unreachable and sessions of its actors enter continuity mode (core §11.2.2). |
| `HARMONY_CONTINUITY_ATTEMPT_GAP_SECS` | `continuity_attempt_gap_secs` | `60` | Least time between two attempts for them to count as separate. `0` counts every failed request. |
| `HARMONY_CONTINUITY_PROBE_SECS` | `continuity_probe_secs` | `300` | How often an unreachable home server is probed again, and open resolution records of degraded messages are retried (core §11.2.2, §11.4). |
| `HARMONY_MIGRATION_RESIGN_WINDOW_SECS` | `migration_resign_window_secs` | `604800` | How long a re-signing permission lasts after the old actor's key trials passed (core §12.3 `expires`). |
| `HARMONY_MIGRATION_RESIGN_INTERVAL_SECS` | `migration_resign_interval_secs` | `0` | Seconds a client must wait between re-signed batches (`Retry-After`, core §12.4.2.2). `0` means none; at most `65535`. |
| `HARMONY_MIGRATION_RESIGN_BODY_LIMIT` | `migration_resign_body_limit` | `4194304` | The largest HTTP body of re-signed messages in bytes, announced in `X-P2-Return-Body-Size-Limit` (core §12.4.2.1). `0` means none. |
| `HARMONY_MIGRATION_IMPORT_MAX_BYTES` | `migration_import_max_bytes` | `268435456` | The largest data import archive, compressed and unpacked (core §12.5). The archive is held in memory while it is imported; send it without `Content-Encoding`, one import per actor at a time. |
| `HARMONY_RAWR_ENABLED` | `rawr_enabled` | `true` | Whether the server stores resources addressed with relative roots (core §12.6). With `false`, `/.p2/core/resource` answers 404. |
| `HARMONY_RAWR_MAX_BYTES` | `rawr_max_bytes` | `16777216` | The largest RawR resource. |
| `HARMONY_COMMUNITY_CREATION_LOCAL` | `community_creation_local` | `everyone` | Who of this server's own people may create communities here: `everyone`, or `admins` (only server administrators, as the identity provider says). |
| `HARMONY_COMMUNITY_CREATION_FOREIGN` | `community_creation_foreign` | `nobody` | Whether people of other servers may create communities on this one (harmony-chat §3.1): `nobody`, `allowlist` (only servers in `HARMONY_COMMUNITY_CREATION_FOREIGN_ALLOW`) or `everyone`. |
| `HARMONY_COMMUNITY_CREATION_FOREIGN_ALLOW` | `community_creation_foreign_allow` | empty | Comma-separated server domains (an array in the TOML file) that `allowlist` admits. |
| `HARMONY_CHAT_MAX_ATTACHMENT_BYTES` | `chat_max_attachment_bytes` | `26214400` | The largest attachment, as ciphertext, in bytes. |
| `HARMONY_CHAT_MAX_ATTACHMENT_STORAGE_BYTES` | `chat_max_attachment_storage_bytes` | `1073741824` | Attachment storage one person, local or remote, may use on this server, in bytes (harmony-chat §5.11.1); each attachment counts at least 4 KiB. `0` means no limit. Somebody above it keeps everything and gets no new upload until enough is deleted. |
| `HARMONY_CHAT_MAX_IMAGES_PER_SERVER` | `chat_max_images_per_server` | `2000` | Public pictures (avatars, banners, icons) all people of one other server may keep here together, whatever its port; each also has their own limit. Emoji and stickers are not counted. Every other stored picture is, also one that nothing uses any more, until it is deleted. `0` means no limit. Local users are not affected. |
| `HARMONY_CHAT_MAX_ATTACHMENT_STORAGE_PER_SERVER_BYTES` | `chat_max_attachment_storage_per_server_bytes` | `10737418240` | Attachment storage all people of one other server may use here together, in bytes, whatever its port; each attachment counts at least 4 KiB. `0` means no limit. Local users are not affected. |
| `HARMONY_LOG_FORMAT` | `log_format` | `text` | `text` or `json` (one object per line). |
| `HARMONY_LOG_LEVEL` | `log_level` | `info` | A `tracing` filter: a level (`info`, `debug`) or per-module directives such as `harmony_server=debug,info`. |
| `HARMONY_TRUSTED_PROXY_HOPS` | `trusted_proxy_hops` | `1` | Proxies in front of the server, for the limits per client address: see "Client addresses" below. `0` never reads `X-Forwarded-For`. |
| `HARMONY_MAX_BODY_BYTES` | `max_body_bytes` | `1048576` | Largest request body, counted after decompression. Larger bodies get 413. |
| `HARMONY_REQUEST_TIMEOUT_SECS` | `request_timeout_secs` | `30` | Time a request may take before it gets 408. The upload of an attachment has longer: this, plus the time the largest one needs at 32 KiB/s, 50 minutes at most. It ends after 30 s without data. |
| `HARMONY_DATABASE_CONNECT_TIMEOUT_SECS` | `database_connect_timeout_secs` | `60` | How long startup waits for the database, retrying with backoff. |
| `HARMONY_DATABASE_MAX_CONNECTIONS` | `database_max_connections` | `10` | Connection pool size. |
| `HARMONY_GATEWAY_HEARTBEAT_INTERVAL_SECS` | `gateway_heartbeat_interval_secs` | `45` | Heartbeat interval announced to gateway clients in the Hello event (core §10.2 recommends 30 to 60 seconds). A client that stays silent for this interval plus a grace period is asked for a heartbeat, then disconnected. |
| `HARMONY_GATEWAY_RESUME_WINDOW_SECS` | `gateway_resume_window_secs` | `120` | How long a disconnected gateway session can be resumed (core §10.4 caps it at two minutes). |
| `HARMONY_GATEWAY_REPLAY_BUFFER_EVENTS` | `gateway_replay_buffer_events` | `1024` | Unacknowledged events kept per gateway session for replay. A client that missed more than this cannot resume. |
| `HARMONY_GATEWAY_REPLAY_BUFFER_BYTES` | `gateway_replay_buffer_bytes` | `8388608` | The size of those events as JSON that is kept per session, oldest dropped first, and that may wait for a connection that does not read. |
| `HARMONY_VOICE_PUBLIC_IPS` | none | the bind address, or that of the default route | Comma-separated addresses that voice and video clients connect to (UDP and TCP, `HARMONY_VOICE_MEDIA_PORT`, 7882). Entries may be host names (a CNAME too), for a connection whose address changes. A name is looked up at the start and every 5 minutes, and a new answer is used for new calls without a restart; calls under way through the old address may drop and reconnect. A failed lookup keeps the last answer and logs a warning; while a name has none, it is tried every 15 seconds, and if there is no address at all, joining voice is refused with the reason. A private or loopback answer (split DNS at home) is used, with a warning, since people outside cannot reach it. With a name in the list the server uses one socket pair: on a machine with several addresses of its own, list the addresses themselves. |
| `HARMONY_REQUIRE_PASSKEY` | `require_passkey` | `true` | Whether a sign-in of an account without a passkey is held back: the browser gets a page with a button to add one and "Continue", which checks again. Goes through when Pocket ID cannot be asked. Sensitive actions and external login services are not affected. `false` is for test setups that sign in with one-time links only. |

The three `HARMONY_COMMUNITY_CREATION_*` values are only the starting policy: an administrator
can change them in the desktop app (Settings, Administration, Server settings) or with
`PATCH /.p2/harmony-admin/v0/admin/settings` ([admin-api.md](admin-api.md)). The edited policy
is kept in the database and wins over the configuration until it is edited again. It is
advertised by `GET /server` and in the `ready` event. `HARMONY_CHAT_LOCAL_COMMUNITIES_ONLY`, where
set, still forces `nobody` for other servers.

Unknown keys in the TOML file are rejected, so typos are not silently ignored.
The container health check (`harmony-server healthcheck`) reads only
`HARMONY_LISTEN`.

## Desktop app downloads

`/download` is a page from which anyone, without signing in, can get the desktop app; `/download/index.json` is the same list for programs. Put the files in the downloads folder (`HARMONY_DOWNLOADS_DIR`); they are seen without a restart. `update.json` and `update.json.sig` there, written by the desktop app's signing tool, are served at `/download/` too: installed apps update themselves from them.

- Offered by name: `*.exe` and `*.msi` (Windows), `*.AppImage`, `*.flatpak`, `*.deb` and `*.rpm` (Linux), `*.dmg` (macOS). Other files, names that start with a dot, symlinks and subfolders are ignored.
- An optional `version.txt` gives the version shown on the page.
- SHA-256 checksums are worked out in the background, again when a file's size or time changes.
- Copy a new file under another ending or a dot name and rename it when it is complete, so that nobody gets half of it.

## Example file

```toml
domain = "example.org"
public_url = "https://harmony.example.org"
database_url = "postgres://harmony:secret@postgres:5432/harmony"
oidc_discovery_url = "https://id.example.org/.well-known/openid-configuration"
log_format = "json"
log_level = "info"
max_body_bytes = 1048576
```

## Logging

Each request runs in a span carrying a request ID, which is also returned in
the `X-Request-Id` response header. A client may send its own `X-Request-Id`
(up to 64 characters of `A-Z a-z 0-9 - _`); anything else is replaced by a
generated UUID. Logs contain the method, path, status and latency of a
request, and never the query string, headers or bodies.

## Client addresses

Requests that anyone may send (starting a sign-in or a key trial, answering one,
invalidation notices, device authorizations, invite signups, wrong bot keys) are
limited per client address; an IPv6 client counts by its /64. For starting
sign-ins and key trials, answering them and invalidation notices, the /64
networks of one /48 also share a limit, 10 times that of one of them.

The address is that of the connection. When that is a loopback or private
address (100.64.0.0/10 and link-local IPv6 included), it is taken from `X-Forwarded-For` instead: the entry that the
outermost of `HARMONY_TRUSTED_PROXY_HOPS` proxies appended.

- One reverse proxy: the default, `1`. The proxy must set or append the header.
- A CDN or second proxy in front of yours: `2`, and both must append to it.
- No proxy, but connections arriving from a private address (a published port
  of a rootless Podman container): `0`, or clients could forge their address.

A private address may stand for every user (a proxy that sends no header, or a
container network that hides the clients), so starting sign-ins and key trials
allows it 1200 requests in 5 minutes instead of 60, and the log warns once. With
a shared address the limit protects much less and one client can still use it up
for all: pass the real addresses on where you can.

One address may also have 64 gateway connections open that have not identified
yet; a connection identifies within 15 seconds or is closed.

## HTTP behaviour

- Responses are compressed with zstd when the client sends
  `Accept-Encoding: zstd`; uncompressed responses stay available. Request
  bodies with `Content-Encoding: zstd` are accepted.
- HTTP/1.1 and HTTP/2 (cleartext, prior knowledge) are served. TLS is expected
  at a reverse proxy.
- Errors on `/.p2/` and `/.well-known/` use `application/problem+json`, see
  `docs/spec-notes.md`.
- The web client's Content-Security-Policy lets it call other servers over HTTPS
  only, so it cannot reach a server that is served over plain `http` (development
  setups).

## Federation

Servers federate without any setup: another server's actors can get a session
here (a key trial, core §6.8), and this server finds their ID-Certs by the
domain in their federation ID (the `.well-known` document of core §5.2, else the
domain itself), always over HTTPS. The certificates are cached for as long as
the cache validity information of the actor's home server says (its
`HARMONY_CACHE_TTL_SECS`), and fetched again after that. A foreign session
therefore ends at the latest one cache window after its certificate is revoked,
or at once when the actor's notice of the invalidation reaches this server
(`POST /.p2/core/v1/idcert/invalidate`).

At most 4 fetches run at once to one domain and 64 in total, 16 of them kept
for servers this server already has users of. When there is no place within 10
seconds the request answers `503`; that does not count against the other server.

Both servers' clocks should be within a few seconds of each other: cache
validity windows are judged in whole seconds.

Who may take part is decided in two layers, and a block always wins:

1. The server-wide lists, `HARMONY_FEDERATION_BLOCK` and
   `HARMONY_FEDERATION_ALLOW`. A blocked server gets no sessions here, its
   actors' certificates are not accepted for signed writes, and existing
   sessions stop working. With an allowlist, only the listed servers (and this
   server's own actors) are admitted. The default, both empty, is open
   federation.
2. The community's own `federation_policy` (`open`, `blocklist` or
   `allowlist` of domains, set with `PATCH /communities/{id}`), checked when an
   actor of another server previews or accepts an invite, joins or acts in the
   community. Actors of this server are never limited by either layer. A member the policy shuts
   out stays a member but is served nothing of the community (no events, notifications or voice,
   and its devices leave the encryption groups) until the block is lifted.

The lists take effect at the next start. A server administrator can also block servers while the
server runs (`PUT /admin/servers/{domain}`, [admin-api.md](admin-api.md)); those blocks are stored
in the database and add to the lists, which they cannot lift. A blocked server is also shut out of
DMs, push notifications, webhooks and invite links, whichever way it was blocked.

Check `HARMONY_FEDERATION_ALLOW` before a start: a list that is wrong or incomplete signs out
everybody of the servers left out, and deletes their push subscriptions, their waiting message
requests and the DMs that only wait on them. Correcting the list does not bring those back.

## Ported server names

Core §3.1 allows a port in a server's name: `HARMONY_DOMAIN=chat.example.org:8443` gives FIDs like
`alice@chat.example.org:8443`, and the default public URL becomes `https://chat.example.org:8443`.
This is for servers that cannot use port 443, such as a local two-server test setup
(`docs/testing-guide.md` section 5). What it changes:

- **Address.** The name with its port is the server's address everywhere: `https://<name>` for
  the `.well-known` document, the ID-Cert routes, key trials and chat calls, in invite links, in
  community hosts, DM hosts and the spaces list, and as the key of the clients' certificate caches.
  The `api` value of `/.well-known/polyproto-core` carries the port too.
- **Certificates.** A port is not part of a domain name, so the `dc` components of ID-Certs name
  the domain only (`dc=chat,dc=example,dc=org`). The port stays in the `UID` of actors. Two servers
  on one domain with different ports therefore have the same certificate subject; they are
  told apart by the FID and the address. See `docs/spec-notes.md`.
- **Binding.** The certificate subject cannot tell `a.test:8443` from `a.test:9443`, so the address
  binds: ID-Certs are fetched from `https://<name:port>`, the certificate caches are keyed by that
  name, and an actor certificate carries the FID with the port in its `UID`. An actor of one
  cannot pass as an actor of the other (tested in `tests/federation.rs`).
- **Lists.** Federation allow and block lists (server-wide and per community) and the community
  creation allowlist match the domain: an entry `b.example.org` covers every port. An entry with
  a port (`b.example.org:9000`) covers only that port.
- **Clients.** A client that learns of a server by an `https://host:port` link uses the port as part
  of the server's name. Plain-HTTP development servers (`http://localhost:8080`) keep their name
  without the port.

## Home server identity

On the first start the server generates an Ed25519 identity key and a
self-signed ID-Cert for `HARMONY_DOMAIN`. The key is written to
`HARMONY_SERVER_KEY_FILE` (default `/var/lib/harmony/server-key.pem`, mode 0600,
in the `harmony-data` volume of the compose stack); the certificate is stored in
the database. Both are reused on every later start. The certificate is renewed
with the same key shortly before it expires, and replaced if the domain or the
key changes. The key is never logged or stored in the database.

**Back the key file up.** Losing it means a new server certificate, and every
actor session needs a new ID-Cert (core §9.3). Keep it private: anyone who has
it can issue certificates in the name of the server. To manage the key
yourself, set `HARMONY_SERVER_KEY` or point `HARMONY_SERVER_KEY_FILE` at your
file; generate one with `openssl genpkey -algorithm ED25519`.

When the certificate is replaced (renewed, or new because of a new key or
domain), every connected client is sent the `SERVER_KEY_CHANGE` event (core
§9.3, §10.7.8), and clients that connect later in the next 30 days are told when
they identify.

The certificate is public at `GET /.p2/core/v1/idcert/server`, which is also
where clients check a server reached through another domain (core §5.2).
