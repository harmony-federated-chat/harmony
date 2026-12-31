<!--
SPDX-FileCopyrightText: 2026 Harmony contributors
SPDX-License-Identifier: Apache-2.0 OR MIT
-->

# Specification notes

Ambiguities or inconsistencies in polyproto core v1.0-beta.16, and how Harmony
reads them. Where the text allows several readings, the stricter one is used.

## §3.1 Federation IDs

- **Regular expression is a hint.** The spec says it "can be used to validate"
  FIDs and that matching "does not guarantee that the ID is valid". The regex is
  also not anchored at the start (`\b`). Harmony matches the whole string and
  additionally enforces DNS label rules: labels of 1 to 63 characters that do not
  start or end with `-`, a domain of at most 253 characters, and a port of 1 to
  65535 (the regex admits `:99999` and `:0`).
- **Case-insensitive.** Input may use upper case; it is normalised to lowercase
  on parsing so that equality and the text form are canonical.
- **Ports are supported, everywhere.** The regex allows `actor@domain:8080`, so
  Harmony treats `domain[:port]` (`Fid::host()`) as the server's address: it is
  what clients connect to (`https://<domain:port>`), what `HARMONY_DOMAIN` may
  hold, the challenge string's `requesting_server`, the key of certificate
  caches, and what community and DM hosts, invites and migration redirects
  carry. The spec does not say whether federation lists name a domain or an
  address; Harmony matches the domain, so a list entry without a port covers every
  port. See "Ported server names" in `docs/configuration.md`.

## §3.4 and §8 Personas

The spec gives the persona ID syntax and the idea (§8.1, §8.2) but no certificates, routes or
data format; §8 itself says it is "not at all considered finished". Harmony's reading
(`harmony_core::persona`, routes in `routes/personas.rs`):

- **Persona IDs.** `^[a-z0-9._%+-]{1,20}$`, case-insensitive on input like FIDs. The regex in §3.4
  starts with `\b` and has no `^`; as for FIDs the whole string is matched. `root` is the actor,
  is never stored and is refused for creation, deletion and certificates. `@actor@host` equals
  `@root:actor@host`; parsing `@<pid>:<fid>` takes an `@` before the first `:` to mean the sugar
  form, because a port in the FID also contains a `:`.
- **No persona keys, no persona ID-Certs.** §8.1 says the root identity is in every ID-Cert and
  the actor's keys sign for all personas. So Harmony issues no X.509 certificate per persona.
  A *persona certificate* is instead a signed statement ("this actor's session presents persona
  `pid` in `scope` with this profile at `issued_at`"), signed with the session's hybrid key and
  judged through the ID-Cert chain exactly like a message (§9.4, §9.5): it verifies on any
  server that can resolve the actor's ID-Cert, and not with another actor's or server's chain.
  `scope` stops a certificate given to one context from working in another.
- **Persona data (§8.2).** Display name (1 to 32 characters), bio (up to 256), avatar (an opaque
  reference, a public image of the chat provider), stored by the home server in `personas`. The
  home server keeps a SHA-256 hash of each persona's secret (32 random bytes, base64url). It
  answers `GET /.p2/core/v1/personas/{fid}/{pid}` with the secret in `X-Persona-Secret` only;
  a wrong secret, a missing header, an unknown persona and `root` give the same 404. At most
  20 personas per actor. The secret is shown at creation and on rotation only. As the spec says,
  it hides personas from guessing and harvesting, nothing more.
- **Own routes.** `/me/personas` (list, create), `/me/personas/{pid}` (patch, delete) and
  `/me/personas/{pid}/secret` (rotate), with an HSAT. Not sensitive actions.
- **Chat.** A member shows a persona per community with a persona certificate for scope
  `chat:<community id>` (harmony-chat §2.6, §5.4). The certificate carries the display data, so
  the host and other members need no secret. Messages are unchanged: they stay signed by the
  session key and attributed to the FID, and clients show the persona's name for that member.
  The root identity stays visible in member details; bans and roles apply to it.

## §3.2 Session IDs

- The sentence "Session IDs are 1-32 characters long and." is cut off. Harmony
  reads it as 1 to 32 characters, each any `IA5String` character (U+0000 to
  U+007F, control characters included).

## §3.3 polyproto Distinguished Names

- **Contradiction on `dc`.** A pDN "MUST have at least one `dc`", but if a server
  has no domain names "the `dc` field SHOULD be omitted". Harmony requires at
  least one `dc` always.
- **No port in `dc`.** §3.3 says `dc` is "the domain name under which the
  homeserver can be reached" and §3.1 lists the port as a separate part of the
  FID, not of the domain name. Harmony reads this as: `dc` holds the labels of the
  domain name only, `UID` holds the full FID with its port
  (`cn=alice,UID=alice@a.test:8443,uniqueIdentifier=s1,dc=a,dc=test`). A server
  certificate for `a.test:8443` is `dc=a,dc=test`; the check "the certificate is
  for the domain asked" (§5.2 point 5) ignores the port.
- **`dc` and the FID.** The spec says `dc` carries the domain under which the
  home server can be reached and that `UID` is the full FID, but does not say the
  two must agree. Harmony requires, for actor pDNs, that the `dc` labels equal the
  labels of the `UID`'s domain (port excluded), in the same order as written in
  the DN string.
- **Order of RDNs.** Not specified. Harmony writes `cn`, `UID`,
  `uniqueIdentifier`, other attributes, then `dc`, most specific domain label
  first (RFC 4514 order), and accepts any order when parsing.
- **OIDs.** A commented-out passage claims `UID` and `uniqueIdentifier` share one
  OID. Harmony identifies the attributes by name (`cn`, `UID`,
  `uniqueIdentifier`, `dc`, case-insensitive) in the string form; the OID mapping
  is a certificate-level concern for a later milestone.
- **Partial actor attributes.** A pDN with some but not all of `cn`, `UID` and
  `uniqueIdentifier` is rejected: it is neither a valid actor nor a valid home
  server pDN.
- The text form uses RFC 4514 syntax. Multi-valued RDNs, quoted values and
  `#`-hex values are rejected; unescaped leading and trailing spaces too.

## §3.5 Extension Namespaces

- **Scheme detection.** "When no scheme is given, HTTPS MUST be assumed" does not
  say how to tell `example.com:8443/x` (host and port) from `scheme:rest`.
  Harmony treats `prefix:` followed only by digits (and then end, `/`, `?` or
  `#`) as host and port. A genuine URI such as `tel:5551234` is therefore read as
  host `tel`, port 5551234 and rejected as an invalid port; write
  `tel:+5551234`.
- Scheme and host are lowercased (RFC 3986 §6.2.2.1); the rest is kept as given.
  `http` and `https` URIs must have an authority.

## §4.5 JSON and Canonicalization

- RFC 8785 requires I-JSON input (§3.1: no duplicate member names). Harmony
  rejects duplicates and integers beyond ±2^53, instead of letting a parser
  silently pick one value or round.
- "If the serialization of a received JSON payload does not match its JCS-canonical
  form byte-for-byte" is implemented as `canonical_json::verify`, which parses
  the payload strictly, canonicalizes it and compares bytes.

## §4.1 to §4.4 ID-CSRs and ID-Certs

- **Issuer of an actor certificate.** §4.3 says the issuer Name "MUST be an actor
  `pDN` if the ID-Cert is for an actor". An actor cannot sign certificates, and
  the next paragraph requires issuer and subject `dc` to be equal, which only
  makes sense for a home server issuer. Harmony reads it as: the issuer is the
  pDN of the home server (the subject of its certificate), and must be a home
  server pDN. Home server certificates are self-signed (§9 `cert` field "is
  self-signed"), so their issuer equals their subject.
- **"Subject Unique Identifier".** §4.3 maps the session ID to the X.509 "Subject
  Unique Identifier", a BIT STRING field that RFC 5280 §4.1.2.8 tells CAs not to
  generate. Harmony carries the session ID as the `uniqueIdentifier` attribute
  (OID 0.9.2342.19200300.100.1.44, `IA5String`) of the subject DN, as §3.3 says,
  and rejects certificates that use the X.509 unique ID fields. `UID` is
  0.9.2342.19200300.100.1.1 (`UTF8String`), `dc` 0.9.2342.19200300.100.1.25
  (`IA5String`), `cn` 2.5.4.3 (`UTF8String`). DER lists the RDNs most
  significant first (`dc=com`, `dc=example`, ..., `uniqueIdentifier`, `UID`,
  `cn`), one attribute per RDN; multi-valued RDNs and repeated attributes are
  rejected.
- **Additional pDN attributes** ("MAY have other attributes", and elsewhere "MUST
  be non-critical X.509 extensions", which contradicts attributes living in the
  DN). Harmony accepts extra DN attributes with a numeric OID or one of `c`, `l`,
  `st`, `o`, `ou`, encoded as `UTF8String`, and ignores unknown non-critical
  extensions. Unknown critical extensions are rejected (RFC 5280 §4.2).
- **ID-CSR layout.** "A list of X.509 capabilities which the entity requests":
  Harmony puts `basicConstraints` and `keyUsage` (critical) into a PKCS #9
  `extensionRequest` attribute. The CSR version is PKCS #10 v1 (0), since "X.509
  version v3" cannot apply to a PKCS #10 request. Other request attributes are
  rejected. §14.1 mentions an expiry date "if set" in a CSR, but PKCS #10 has no
  such field; Harmony takes validity from the issuing server and checks it is
  inside the issuer's period (§4.3, §14.1).
- **§4.4 keyUsage required.** Actors "MUST have the `digitalSignature` OR
  `contentCommitment` flag" and home servers "MUST have `keyCertSign`", so
  `keyUsage` is required in both. For actors `basicConstraints` may be omitted
  ("`CA` false or omitted"); if present with `cA` false it must have no path
  length. Home servers also get `digitalSignature` in issued certificates (they
  sign key-trial and other objects); only `keyCertSign` is required on receipt.
  Harmony requires the home server path length to be exactly 0, present.
- **Extra extensions.** Issued certificates carry `subjectKeyIdentifier` and (for
  actors) `authorityKeyIdentifier`, non-critical, key id = leftmost 160 bits of
  SHA-256 of the key (RFC 7093). Receivers require them to match when both are
  present, and do not require them.
- **Validity.** The home server certificate defines the window: an actor
  certificate may not start before nor end after it (§4.3), checked at issuance
  and on `verify`. The 60 day lifetime in §9.1 is a SHOULD and not enforced.
  Times before 2050 are `UTCTime`, later ones `GeneralizedTime` (RFC 5280
  §4.1.2.5); other encodings are rejected.
- **Serial numbers** "MUST be unique across all certificates issued by a home
  server" is server state; `Serial` only enforces RFC 5280 (positive, DER INTEGER
  of at most 20 octets). §9.1 same-key renewal requires the same session ID and
  key; `IdCert::renews` also requires a different serial.
- **Strict encoding.** CSRs and certificates must be canonical DER (re-encoding
  must reproduce the input), PEM must hold exactly one object, and Ed25519
  algorithm identifiers must have absent parameters (RFC 8410 §3). Signatures are
  verified with Ed25519 strict verification.

## HTTP error format (§5)

Core defines no error body for HTTP responses (the gateway has close codes and
an `error` string, §10, but HTTP does not). The API documentation is the only
place it could live. Harmony uses RFC 9457 `application/problem+json` for every
error on `/.p2/` and `/.well-known/`:

```json
{
  "type": "urn:harmony:error:not_found",
  "title": "Not Found",
  "status": 404,
  "code": "not_found",
  "detail": "no such route",
  "errors": [{ "field": "name", "message": "must not be empty" }]
}
```

`code` is the machine-readable error code (a snake case enum, see
`ErrorCode`), `detail` and `errors` are optional. Internals such as SQL errors
are logged and never sent. If the API documentation later defines a format,
`ApiError` is the one place to change.

## Capabilities (§5.7)

The spec defers the payload to the API documentation and the route is not in
core.md. Harmony serves `GET /.p2/core/v1/capabilities` with

```json
{
  "capabilities": [{ "namespace": "urn:oid:1.3.6.1.4.1.61536.1.1", "versions": ["1.0-beta.16"] }],
  "endpoints": [{ "method": "GET", "path": "/.p2/core/v1/capabilities" }]
}
```

The two lists correspond to the two bullets in §5.7 (capabilities formatted per
§3.5, supported API endpoints). Versions use the spec's number without the
leading `v`.

## `.well-known` (§5.2)

- The example gives `"api": "[actual domain name]/.p2/core/"` without a scheme
  and without `v1`, while the base path in the header table is `/.p2/core/v1/`
  and §3.5 says HTTPS is assumed when a scheme is missing. Harmony writes the
  value as in the example: `host[:port]/.p2/core/`, taken from
  `HARMONY_PUBLIC_URL`. A plain-HTTP development server therefore cannot be
  described, because the scheme is lost.
- The server certificate is fetched from `[actual domain name]/.p2/core/idcert/server`
  in §5.2 point 5, but the other routes sit under `/.p2/core/v1/`. Harmony
  mounts the stub at `/.p2/core/v1/idcert/server` and answers 501 until server
  keys exist.
- `oidc_discovery` is REQUIRED but the spec does not say what a server without
  an identity provider does. Harmony answers 503 `not_configured` rather than
  inventing a value.
- The document is served with `Access-Control-Allow-Origin: *`, because
  browser clients read it cross-origin. The spec does not mention CORS.

## Compression (§5.6)

The section is an unfinished TODO. Harmony implements its TL;DR: zstd is
offered on the HTTP API, uncompressed stays available, and request bodies may
be zstd compressed. Recommended zstd levels are only relevant for the gateway,
which is not built yet; HTTP responses use the library default level.

## §5.3 and §10 Gateway

- **No endpoint path.** Neither §5.3 nor §10 says where the WebSocket is served.
  Harmony serves it at `/.p2/core/v1/gateway`, under the core base path, and lists
  it in the capabilities response. The reference OpenAPI also puts `/gateway`
  under core.
- **Encoding.** §5.3 names no encoding. Harmony uses one JSON envelope per
  WebSocket text frame; binary frames are answered with close code 4002.
- **Sequence numbers.** §10.7.1.3 says the counter "starts at 0 for the first
  event sent by the server" and "increases by one for every gateway message",
  and §10.1 says every connection has its own counter, yet resuming (§10.5)
  needs numbers that continue across connections. Harmony reads it so: Hello
  is always sent with `s: 0` and is not part of the session sequence. The
  session's counter starts at 1 (Identify ACK) and continues across resumed
  connections. Hello, Heartbeat ACK and Heartbeat Request are control messages:
  they carry no `s` (Hello excepted), are never buffered or replayed, so
  clients must not treat missing numbers on them as a gap.
- **Heartbeat ACK and request examples.** The ACK example has `s: 1`, yet a
  separate counter value per ACK would make the replay buffer contain
  acknowledgements; Harmony omits `s`. The heartbeat request example uses
  `op: 7` (the ACK opcode); opcode 11 from the table is used.
- **Identify ACK echoes the token.** The example payload of opcode 12 is the
  token. Harmony follows it, though the value tells the client nothing.
- **Resumed payload.** The example JSON is malformed. Harmony sends opcode 10 with
  `d` as an array of envelopes, each keeping its original `s`. Resumed has no
  `s` itself. After it, new events continue with the next number.
- **Close code for unresumable requests.** §10.5 says "ex.: 4010". Harmony uses
  4010 for every refused resume: unknown session, expired window, events
  evicted from the buffer, or a sequence number the server never sent.
- **Heartbeat acknowledges events.** §10.2 and §10.4 say heartbeat sequence
  numbers "form an application-layer acknowledgement". Harmony drops buffered
  events up to the heartbeat's number. A number above the last sent or below a
  number already acknowledged is invalid (4007).
- **Identify timeout.** Not specified. A connection that has not identified
  within `identify_timeout` is closed with 4009. Heartbeats are accepted
  before identifying (§5.3 shows them first).
- **Client heartbeat before any event.** `d` is `null`; with a number before
  identifying the server answers 4007.
- **Actor certificate invalidation (opcode 4).** The example quotes `serial` and
  `invalidSince` as strings although the table says `uint64`. Harmony accepts
  both and sends numbers. A client-sent invalidation is accepted but not
  processed yet.
- **Disconnected sessions.** The two-minute resume window (§10.4) starts when the
  connection ends. A clean close by the client (1000) does not end the session:
  it stays resumable until the window passes.
- **New Session (§6.11).** The event is dispatched when a session is created
  (`GatewayHub::announce_new_session`), not on connect. The spec also requires
  that clients "re-establishing connections MUST be updated on any new
  sessions generated during their absence": that works through the replay
  buffer within the resume window. After a fresh identify, the client has to
  learn about missed sessions from the sessions API, which does not exist yet.
- **Namespaces `n`.** `core` is a bare string and not a URI, so it cannot be a
  `Namespace` value (which would normalise it to `https://core`).
  Extension messages sent by clients are not handled yet and close the
  connection with 4001.

## ID-Cert routes (§5.2, §6.7, §9.1, §9.6, §9.7)

The spec names these operations but defines the routes in the API
documentation, which is not part of the pinned text (only
`POST /.p2/core/v1/idcert/generate` is named, in the §6.7 diagram). Harmony
defines the following, all below `/.p2/core/v1/idcert/`. Certificates are PEM
text in JSON, and every certificate comes with the cache validity information of
§9.7.1 (field names as in the spec's table, timestamps as decimal strings, the
signature in hex), flattened into the same object:

```json
{
  "idCert": "-----BEGIN CERTIFICATE-----...",
  "cacheNotValidBefore": "1796256000",
  "cacheNotValidAfter": "1796259600",
  "cacheSignature": "9f...",
  "invalidatedAt": "1796257000"
}
```

| Route | Meaning |
|---|---|
| `GET /server` | The home server's self-signed ID-Cert. §9.7.1 requires cache validity information on it. Public, CORS-open. |
| `GET /actor/{fid}[?timestamp=T]` | `{ "certs": [...] }`: the actor's certificates valid now (not invalidated), or, with `timestamp`, all valid at `T` including invalidated ones (§9.1: "for a given timestamp"). 404 if there are none or the FID belongs to another domain. |
| `GET /actor/{fid}/{session_id}[?timestamp=T]` | The newest certificate of one session, same rules. |
| `POST /generate` | Body `{ "idCsr": "<PEM>" }`. Authenticated by the HSAT. 201 with the certificate. |
| `POST /renew` | Same body. Same-key renewal (§9.1) for the session of the HSAT. 201. |

- **Cache window.** The spec does not say how long a window is: Harmony signs
  `[now, now + TTL]` (TTL: `HARMONY_CACHE_TTL_SECS`, default 1 hour, §9.6
  recommends 1 to 12 hours), cut off at the certificate's `notAfter`. For a
  point-in-time request (§9.7.2) the window is `[T, T + TTL]`, which covers `T`
  by construction ("MAY issue a window retroactively"). `T` in the future is
  rejected with 422. `cacheSignature` signs the string of §9.7.1 with the serial
  in decimal.
- **Renewal in one step.** §9.1 describes renewal as "inform the server, then
  request a certificate". Harmony does both in one request to `/renew`: the CSR
  must have the HSAT's session ID and the same key as the session's current
  certificate; the old certificate stays valid until it expires. A different key
  is a rotation and goes through `/generate` after a sensitive action.
- **`/generate` after the initial allowance.** Per §6.7 any further request with
  the HSAT uses the sensitive action flow, and §9.1 says only the HSAT's own
  session can get certificates, so `/generate` then issues a certificate with a
  new key for the same session ID (key rotation). §9.1 says a key rotation
  replaces the old key, so the session's older certificates are invalidated at
  that moment (`invalidatedAt`, §9.2); a same-key renewal leaves them valid.
- **Uniqueness.** Serial numbers come from one database sequence for all
  certificates of the server. The initial certificate of a session is unique per
  `(fid, session_id)` by a unique index, so concurrent requests cannot create
  two sessions with one ID.
- **`NEW_SESSION`.** Issuing an initial certificate dispatches the event to the
  actor's other sessions (§6.11). Renewals and rotations do not.

## §4.6 Challenge strings and key trials

- **Nonce characters.** "32 to 256 ASCII printable characters, excluding the
  space character" is read as U+0021 to U+007E. Length is checked after the
  characters, so a non-ASCII nonce is blamed on its character.
- **`requesting_server`** is a lowercase domain name without port (the spec
  says FQDN). The actor compares it to the server it asked, exactly.
- **Lifetime.** The challenge "fails" when the time "surpasses" `expires`: a
  check at `expires` itself still passes. The spec sets no maximum lifetime,
  so none is enforced here.
- **Canonical form.** The challenge string is "JCS-encoded", and the actor
  signs "the entire string": Harmony signs the canonical bytes and refuses to
  parse, and so to sign, anything else.
- **Key trial request.** §6.8 names the body members (`signature`,
  `federation_id`, `cert_serial`) but not their encodings. Harmony uses
  hexadecimal text for the signature (like `cacheSignature`) and decimal text
  for the serial (like the §9.7.1 signature string).

## §9.4-§9.5 Message signing and verification

- **No message format.** The spec leaves it to extensions, so `sign_message`
  signs bytes; `signing_bytes` gives the JCS encoding of a JSON message
  (§4.5), which is what Harmony's chat extension signs.
- **Signing time.** Verification takes the signing time from the caller. The
  spec says certificates are checked "at the signing time" but not where that
  time comes from, and a sender-supplied time can be false. Hosts accepting
  new messages should pass a time they observed themselves.
- **Evidence by purpose.** §9.5.3 requires cache validity to cover "the
  evaluation time for new actions, or the signing time for existing messages".
  Harmony models this as `Purpose::NewAction` and `Purpose::ExistingMessage`.
  Without fresh evidence a new action is `rejected` (§9.6) and an existing
  message is `historicallyVerified`.
- **Revocation.** An invalidation at or before the applicable time (now, or
  the signing time) is `revoked`. One between the signing time and now leaves
  an existing message `historicallyVerified` and revokes new actions.
- **`degradedContinuity`.** Represented but never produced by verification: the
  spec assigns it only to the accepting foreign server at acceptance (§11.4).
- **Cache validity wire format.** Timestamps are decimal strings, as the table
  says ("String", unsigned 64-bit integer); the signature is hexadecimal. The
  signed string uses the decimal serial number (`41 1761088523 1824160523`).

## §6.2 SCIM and §6.5 Account creation

- **Delete vs deactivate.** Core only says the SCIM server manages the lifecycle.
  Harmony treats `active: false` as a deactivation (the account stays, may not
  sign in) and `DELETE` as a tombstone: the actor disappears from SCIM, but its
  localpart and `externalId` stay reserved, so a later user cannot take over an
  FID that other servers may still know. The same holds for a name left by a rename
  (below). The cost: re-creating a deleted user name gives `409 uniqueness`.
- **`externalId` format.** §6.2.1 recommends `percent-encoded iss | percent-encoded sub`.
  Pocket ID sends the plain user ID (the `sub`) and cannot be configured otherwise,
  so Harmony stores `externalId` verbatim and the login flow must derive the same
  string from the token. Pocket ID has a single issuer, so this stays unambiguous.
- **`externalId` is required** on User creation (§6.5: it MUST be set); RFC 7643 makes it optional.
- **`userName` and `@`.** `userName` must be a bare localpart, so a value with `@` is
  rejected, although Pocket ID may allow such user names.
- **Name changes** (the §6.5 TODO): the localpart follows `userName` only until the
  first ID-Cert is issued (and not at all with the persisted override, §6.3.1). From
  then on the FID is fixed: a rename at the identity provider only changes the
  `userName` Harmony reports back over SCIM, so that the provider sees its write as
  done. No localpart migration is started yet.
- **Names are never reused.** A localpart that ever belonged to an actor (also one
  left by a rename before the first ID-Cert, or by a deleted account or bot) is
  never given to another actor: SCIM create, PUT, PATCH, bot creation and the admin
  API answer `409`. A refused PUT or PATCH still stores the other attributes under the
  old name, so that a deactivation in the same request arrives. The table `reserved_localparts` holds them. A rename before the
  first ID-Cert ends the sessions of the old FID. Harmony sets Pocket ID's
  `allowOwnAccountEdit` to `false`. A name chosen at Pocket ID's own sign-up page is
  only checked when SCIM delivers it: such a user gets no Harmony account. The
  sign-in then answers `access_denied` with an `error_description` saying why, the
  admin API marks the user `problem: "username_reserved"`, and an administrator can
  rename them (`PATCH /admin/users/{id}`) while they have no ID-Cert.

- **Pocket ID disable propagation.** Pocket ID (v2) sends a disabled user as `active: false`
  through an ordinary SCIM update; it neither deletes nor skips the user. It decides
  whether to send the update by comparing its own whole-second `updatedAt` with the
  provider's `meta.lastModified` and skips the update if the provider's value is later.
  Harmony therefore reports `lastModified` truncated to whole seconds, so a change made in
  the second a resource was created is not lost. Pocket ID also refuses to issue tokens to
  a disabled user, so a disabled user cannot complete an OIDC login at all.

- **Pocket ID's static API user.** Pocket ID pushes its internal API-key user over SCIM
  (`externalId` `00000000-0000-0000-0000-000000000000`, `userName` `static-api-user-*`).
  It is no person, so Harmony stores no actor for it. Creating or replacing it answers
  success (`201`/`200`) with a stand-in resource whose `id` is the all-zero UUID, and
  `GET`, `PUT`, `PATCH` and `DELETE` on that ID succeed too, so Pocket ID neither fails
  nor retries. Not checked against Pocket ID's source; the compose smoke test shows
  that no actor appears.
- **On-demand sync at login.** A user created at Pocket ID reaches Harmony only when
  Pocket ID pushes SCIM, on its own schedule. With the bundled Pocket ID, a login whose
  identity has no actor asks Pocket ID's API for a sync (`POST
  /api/scim/service-provider/{id}/sync`) and looks again for up to 8 seconds, before it
  ends with `access_denied`. Syncs are serialised and at most one per 3 seconds. The
  bootstrap also syncs after it created the administrator.
- **Pending to active (§6.5).** The first ID-Cert issued to an actor (the initial
  allowance of its session) moves the account from `pending` to `active`.

## §6.1, §6.3, §6.4, §6.6 Witnessed login, sessions, sensitive actions

The spec fixes no paths or payloads for these routes except the sensitive action
challenge body. Harmony's choices, all below `/.p2/core/v1/`:

| Method and path | Purpose |
|---|---|
| `GET /auth/authorize` | Public client starts the login: `response_type=code`, `redirect_uri`, `state`, `code_challenge`, `code_challenge_method=S256`, optional `client_hint`. Answers `303` to the IdP. |
| `GET /auth/oidc/callback` | The IdP's redirect to the server (the confidential client). Answers `303` to the client's redirect URI with `code` and `state`, or `error=access_denied`. |
| `POST /auth/token` | Form `grant_type=authorization_code`, `code`, `redirect_uri`, `code_verifier`. Returns `{access_token, token_type: "Bearer", session}`. |
| `POST /auth/oidc/backchannel-logout` | OIDC Back-Channel Logout 1.0 receiver (form `logout_token`). |
| `POST /auth/logout` | Revokes the calling session. |
| `GET /auth/passkeys`, `GET /auth/code/{code}` | `302` to the bundled Pocket ID's pages, for web clients, which cannot find its address (`docs/admin-api.md`). |
| `GET /sessions` | The caller's active sessions, `{sessions: [...]}`. |
| `DELETE /sessions/{id}` | Revokes one session by its record handle. |
| `DELETE /sessions[?keep_current=true]` | Revokes all sessions of the actor, `{revoked: n}`. |

- **No client registration.** Public clients are anonymous. Security rests on PKCE
  S256 (`plain` is refused) and on strict redirect URIs: exactly
  `<public URL>/auth/callback` (the web client), or `http://127.0.0.1:<port>/callback`
  and `http://[::1]:<port>/callback` with a port of 1024 or more (RFC 8252 §7.3, for
  native apps, which have no client secret). `localhost`, queries, fragments and
  credentials are refused. An invalid request is answered with `422`, never redirected.
- **Session handle.** The record's `session_id` is `null` while pending, so the
  response adds an `id` (UUID) that clients use to revoke, and a `current` flag.
- **Active sessions in the listing.** Sessions with an expired ID-Cert, revoked
  sessions and sessions without a delivered token are omitted. A pending session
  (no ID-Cert yet) is listed and usable for one day; the gateway only accepts
  sessions that have a bound ID-Cert (it needs the session ID).
- **Revocation does not need a sensitive action.** §6.6 lists ID-Cert revocation, not
  session revocation. Revoking a session closes its gateway connection. The
  Actor Certificate Invalidation event (opcode 4) carries a signature made with the
  revoked certificate's key, which a server cannot produce, so the session-revocation
  route does not send it; the ID-Cert revocation route (§9.2) does.
  The same holds for every server-side ending of sessions (SCIM deactivation or deletion,
  back-channel logout, certificate expiry): §6.4 says the server dispatches opcode 4 after a
  revocation, but §10.7.6 has clients verify a signature by the revoked certificate's key,
  and §11.2.1 relies on exactly that so a malicious home server cannot invalidate an actor's
  certificates. A server-made event would be rejected by every client, or, if clients accepted
  it, would defeat the baseline guarantee. Harmony therefore stays silent on opcode 4 here;
  the other sessions learn through the certificate status (§9.6, §9.7) and the closed connection.
- **IdP scopes (§6.3).** The server requests only `openid` and stores the scopes the
  IdP grants with the session record. `p2:core:fid:manage` and `...:persist` are not
  requested yet; the FID change route will read them from the session.
- **Mapping to the actor.** Bundled Pocket ID: SCIM `externalId` is the bare `sub`;
  other issuers: `percent(iss)|percent(sub)` (§6.2.1). A missing or deactivated actor
  ends the login with `error=access_denied`.
- **Code reuse.** A second use of an authorization code, and a wrong PKCE verifier or
  redirect URI, revoke the session the code created (RFC 6749 §4.1.2).
- **ID token checks.** Signature (JWKS, refetched at most every 10 seconds when a `kid` is
  unknown; HMAC and `none` refused), `iss`, `aud` (exactly the client ID, §6.6.3 also for
  login), `exp`, `iat` (30 seconds leeway) and `nonce`.
- **Sensitive action challenge (§6.6.1).** The 401 body is sent as `application/json`
  (not a problem document) because its shape is fixed. Nonces are 43 characters of
  base64url, valid for 5 minutes, bound to the session they were issued to, and kept
  forever after use. A nonce is consumed only after signature, `iss`, `aud`, `sub`,
  `exp` and `auth_time` (at most 120 seconds old) pass, so a failed proof does not
  burn it. The client leg (talking to the IdP with `prompt=login&max_age=0`) is left
  to the client application; `harmony-client` only provides the pieces for login.
- **Back-channel logout.** Revokes sessions matching `sid` (when present, and `sub` if
  also present), otherwise all of the subject's. `jti` is remembered for one hour.
  Answers `200` with `Cache-Control: no-store`, or `400`.
- **New session visibility (§6.11).** `NEW_SESSION` carries the new ID-Cert, so it cannot
  be sent when the HSAT is issued. `auth::announce_new_session` is called by the ID-Cert
  issuance route right after it consumes the initial allowance.

## §6.8 Foreign server authentication

- **Routes.** The spec names `GET /.p2/core/v1/session/auth` for the challenge
  (the diagram of §6.8); the key trial is `POST` to the same path. The challenge
  answer is the canonical JSON text of the challenge string, which is what the
  actor signs. The key trial body is the three members of §6.8 plus
  `challenge`: the challenge string text that was signed. The answer is 201 with
  `{ access_token, token_type, federation_id, session_id, expires_at }`. A
  challenge string is single use, whatever the outcome.
- **What the host checks.** It asks the actor's home server now, not its cache
  (§6.8 steps 8 to 10): the certificate with `serial` must be listed by
  `GET /idcert/actor/{fid}` (the active ones), or, if it is not, by the same
  request with a point-in-time `timestamp` a few seconds in the past, which
  also lists invalidated ones. It must verify against a server certificate of
  the home domain (itself fetched from `/idcert/server`, valid, and for
  exactly that domain, §5.2 point 5) and the cache validity information must
  carry the home server's signature and cover now. Then `KeyTrialRequest::verify`.
- **Tokens.** An FSAT is `fsat_` and 32 random bytes, stored as SHA-256. One per
  ID-Cert: a new key trial with the same certificate replaces the old token
  (§6.4: one active token per session). It lives until the certificate expires,
  at most 30 days. Every request re-evaluates the certificate from the cache,
  so a revocation ends the session within one cache window. A BSAT is never
  issued (§11.2 is not part of the first build), and the HSAT and FSAT
  authenticators dispatch on the `fsat_` prefix.
- **Unreachable home servers.** If the home server cannot be asked when the
  cache information has run out, requests get 503 and the session is kept, and
  signed writes get `CERT_UNVERIFIABLE`; only a definite answer (revoked, not
  valid, unknown) ends a session.
- **Clock skew.** The home server's cache window may start a few seconds in the
  host's future; it is judged at its start in that case (at most 5 s).

## §9.2 Early revocation

- **`POST /idcert/invalidate`** takes `{ federation_id, serial, invalidSince,
  signature }` (decimal text for the numbers, as in the examples of §10.7.6; the
  serial must fit 64 bits, which holds for every serial Harmony issues). The
  signature is by the revoked certificate's own key over `invalidSince`
  followed by `serial`, written one after the other without a separator (§10.7.6:
  "a string concatenation ... in that order"), hex encoded. Because that proves
  the actor's will, no token is needed. At the actor's home server the
  certificate and the whole session are invalidated and the actor's other
  sessions get the Actor Certificate Invalidation event (op 4). At any other
  server the foreign sessions using the certificate end and the certificate is
  treated as revoked.
- **Revoking a session** (logout, `DELETE /sessions/{id}`, back-channel logout)
  invalidates all ID-Certs of the session at that moment (§9.2: "the server MUST
  revoke the session associated with the revoked ID-Cert", and the reverse).
  Without the actor's signature the home server cannot send op 4 (clients MUST
  verify it against the certificate's key); other servers learn from the
  invalidation in the cache validity information, or from the actor's notice.
- **Rate limiting** of the unauthenticated notice route is left to the reverse
  proxy for now.

## §9.3 Server certificate changes

Every replacement of the server certificate (renewal with the same key included)
is recorded and sent as `SERVER_KEY_CHANGE` (opcode 6) to all connected sessions.
"Informed upon reconnection" is implemented by sending the changes of the last 30
days to each session that identifies (not when it resumes), so a client that was
away learns of them; a client that already has the certificate ignores the
event. `oldInvalidSince` is the time of the replacement.

## §9.6, §9.7 Certificate cache

- A foreign actor certificate is cached with the cache validity information of
  its home server until `cacheNotValidAfter`; after that it is fetched again.
  Revoked certificates stay revoked in the cache. Server certificates are kept
  per domain (up to four, newest first) and fetched again when the information
  of the newest has run out; a new key for a domain is accepted if the
  certificate verifies and names the domain (trust comes from TLS and DNS, as
  for the rest of §5.2).
- The state is the pure function `harmony_core::message::certificate_status`,
  the signature-less core of `verify_message` for a new action.
- The cache is in memory. After a restart the next use fetches again.

## harmony-chat §3.2 and §10.1 on the host

- A foreign actor's device is mapped from the FSAT to `(fid, session_id)` of
  the certificate. Signed writes use the real certificate store: local actors
  from the database (stored, not invalidated, unexpired, issued by this
  server's certificate), foreign actors from the cache.
- A foreign session whose certificate is revoked, invalid, or whose token expired
  is ended: the token is revoked, the gateway connection closed and the chat
  device retired, which takes it out of MLS groups at the next reconcile.
  The check runs on every request, when an invalidation notice arrives, and in a
  background task for every foreign device at least every
  `HARMONY_FEDERATION_RECHECK_SECS`.
- **Federation policy** violations answer `MISSING_PERMISSION` (403, name
  `FEDERATION`): the chat API has no code of its own for it. The invite preview
  stays available without a token, because the host cannot tell who is looking;
  with a token of an excluded server it is refused.

## harmony-chat §4.2.1 Post-quantum cryptography

- **Suite.** `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (`0x004F`) is the only MLS
  suite. The codepoints are provisional in draft-ietf-mls-pq-ciphersuites-06: `0x004F` is the
  AES-128-GCM/SHA-256 hybrid, `0x004E` the AES-256-GCM/SHA-384 one, `0x004D` X-Wing with
  ChaCha20. `0x004F` was available in the chosen openmls, so it is used; it keeps the
  128-bit AES profile of the old suite.
- **Versions.** openmls `0.10.0-rc.1` (the release candidate of 2026-11-23; there is no
  0.10.0 yet) with `openmls_libcrux_crypto` `0.5.0-rc.1` and `openmls_memory_storage`
  `0.7.0-rc.1`. They built for the host and for `wasm32-unknown-unknown` and needed three code
  changes only: the provider type, the `LastResort` extension in the leaf capabilities (0.10
  requires it for last-resort key packages) and `ExportedSecret::as_slice`. Fallback if the rc
  turns out to be unusable: openmls 0.9.2 with `openmls_libcrux_crypto` 0.4.0 (the PQ suites
  exist there too, behind the same feature). 0.10 changed `DeriveKeyPair` for the ML-KEM suites,
  so groups of the two versions do not interoperate; there is no deployed group, so no
  migration. Move to the final 0.10.0 when it is released.
- **Feature wiring.** The PQ suites are enabled with the features `draft-ietf-mls-pq-ciphersuites`
  of `openmls_traits` and `openmls_libcrux_crypto`, not of `openmls`: the feature of `openmls`
  names `openmls_sqlite_storage` as a weak dependency, which makes Cargo's lockfile pull
  `rusqlite`/`libsqlite3-sys` 0.39 and conflict with sqlx on `links = "sqlite3"`.
- **wasm32.** `harmony-e2ee` builds for `wasm32-unknown-unknown` with the libcrux provider;
  randomness comes from the browser through openmls' `js` feature (getrandom 0.4 `wasm_js`,
  no extra `--cfg`). The key package provider seeds its HMAC-DRBG from `getrandom`, so engine
  creation can fail without a secure random source (`E2eeError::Mls`).
- **Sizes.** A key package is about 3.5 KB (two ML-KEM-768 + X25519 public keys, 1.2 KB each,
  plus the credential). A group of 1000 devices has a 2.2 MB ratchet tree: a commit adding one
  device is 1.2 MB with a 2.2 MB GroupInfo and a 2.2 MB Welcome. The commit body limit is
  therefore 16 MiB (was 4 MiB), and the route body limit counts the base64 text.
- **Cost** (1000-device group, release build): adding a device commit 135 -> 366 ms, Welcome
  141 -> 185 ms, rotation commit 142 -> 478 ms, member processing a rotation 68 ms, encrypt
  34 -> 81 ms, decrypt 0.18 -> 0.19 ms.
- **ML-DSA.** Added the same day as hybrid signatures; see the next section.
- **TLS.** `rustls` uses the aws-lc-rs provider with `prefer-post-quantum`, which offers
  `X25519MLKEM768` first and keeps X25519, secp256r1 and secp384r1. Peers without ML-KEM
  (older servers) negotiate X25519. `ring` stays in the build only for sqlx's database TLS.

## harmony-chat §4.2.6 Hybrid Ed25519 + ML-DSA-87 signatures

Decided 2026-12-04 (project owner), after the NSA advisory of 2026-12-02: a signature is valid only
if the Ed25519 part and the ML-DSA part verify. The normative text is chat spec §4.2.6; this is the
reasoning.

- **Representation.** Chosen: option (b), a standard Ed25519 ID-Cert with the ML-DSA key and a
  co-signature in the non-critical X.509 extensions `subjectAltPublicKeyInfo`,
  `altSignatureAlgorithm` and `altSignatureValue` (ITU-T X.509 2019 §9.8), the "alternative
  signature" mechanism. polyproto core §4.2 requires Ed25519 and allows alternatives; an
  Ed25519-only peer sees a normal certificate and verifies the Ed25519 signature, and Harmony
  peers require both. Rejected: composite keys and signatures
  (draft-ietf-lamps-pq-composite-sigs, `id-MLDSA87-Ed25519-SHA512`): the certificate's key and
  signature algorithms become unknown to an Ed25519-only peer, which then cannot parse the key at
  all. The extension approach has a cost: ML-DSA bytes are only checked by peers that know them,
  and a downgrade (stripping the extensions) is prevented by the Ed25519 signature covering them
  and by Harmony peers refusing certificates without them.
- **Other signatures** (messages, key trials, challenges, cache validity, envelopes, the MLS
  credential): one field carries `Ed25519 (64) || ML-DSA-87 (4627)`, so no JSON or wire format gained a
  field. A peer that only knows Ed25519 reads the first 64 bytes. The coordinator's brief asked
  for the ML-DSA part "as an extra field next to every Ed25519 signature"; one field with a fixed
  length split was chosen instead because the fields are hex or base64 strings in a dozen
  formats and one choke point (`Signature::from_bytes` and `VerifyingKey::verify` in
  `harmony_core::keys`) is what guarantees that no path checks one half only.
- **Parameter set.** ML-DSA-87 (key 2592 B, signature 4627 B) over ML-DSA-65 (1952 B, 3309 B):
  CNSA 2.0 names ML-DSA-87, the advisory concerns the whole public-key stack, and the extra
  size (0.6 KB per key, 1.3 KB per signature) is small against a 7.7 KB certificate. The level
  is one `use` line in `harmony_core::keys::mldsa`.
- **Implementation.** `libcrux-ml-dsa` 0.0.12 (Cryspen, formally verified in part, already in the
  tree through the openmls libcrux provider, portable code on wasm32). Signing is deterministic
  (an all-zero `rnd` of FIPS 204) like Ed25519.
- **Independent seeds.** `SigningKey::generate` draws both seeds from the RNG. A key whose ML-DSA
  seed is derived from the Ed25519 seed would fall with Ed25519, so `from_test_seed` (which
  does exactly that) is for tests and fixtures only.
- **Credential.** The `harmony_idcert` credential no longer embeds the certificate DER, only its
  serial: embedded, a leaf cost 18 KB and a 1000-device Welcome 18 MB; without it a key package
  is 9.1 KB and the Welcome 7.8 MB. Validators already needed the certificate store (rule 5), which
  holds all certificates of a session.
- **MLS handshake signatures.** openmls 0.10-rc.1 has pure ML-DSA suites (for example
  `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`, `0x0907`) but no hybrid signature scheme, and no
  PQ suite that keeps Ed25519 next to ML-DSA. Taking a pure suite would trade the hybrid KEM and
  the hybrid signature for single algorithms. Kept: suite `0x004F`, Ed25519 leaf signatures,
  bound to the hybrid identity by the credential. Residual risk is in spec §4.2.6.
- **Cost** (1000-device group, release build): key package 3.5 -> 9.1 KB; Welcome and GroupInfo
  2.2 -> 7.8 MB; commit adding one device 366 ms -> 1.11 s, rotation commit 478 ms -> 1.15 s,
  Welcome 185 -> 491 ms, encrypt 81 -> 270 ms, decrypt 0.19 -> 0.52 ms. Limits raised: commit body
  32 MiB, peer responses 1 MiB (a bundle of renewed certificates).
- **Keys on disk.** The server key, device keys and the e2ee device record use the hybrid PKCS #8.
  An Ed25519-only key from before this change is refused with a message; there is no
  migration (pre-release, no deployed users), so an existing server key and its stored
  certificate must be removed.


## harmony-chat §4.4 Leases and stored state around a restart

- **Leases come again.** `ready` is followed by the live leases of the device, unchanged
  (`scope::resend_leases`). Their time is not extended, so a device that reconnects again and
  again cannot keep one. A new lease instead would void a commit that is on its way.
- **Turns.** `chat_leases.expired` marks leases that ran out. Their devices are asked last, the
  latest at the end, until they commit to the group.
- **Who is asked.** Connected devices come first. The gateway keeps a session for a while after its
  connection is lost (`resume_window`); a lease to such a device is kept for it, but the devices to
  add get `mls.join_needed` at once, also when the holder of a live lease goes away. If one joins,
  the lease is void.
- **After a restart** a pending commit is looked up in the host's log. If it is not there and a
  lease comes, a new commit is made with new key packages; the old one is not posted again. Should
  it still arrive first, the new one is refused and the group is joined again by resync.
- **Unknown answers.** A 408 from the server's own time limit counts like a lost answer or a
  5xx: the request goes on (`mls::detached`). A client that goes on without a restart posts the
  same commit again (after 1, 3 and 9 s) while the lease is live and the host's log lacks it.
  Not a new one: if the first request still arrives, either copy is merged from the log.
- **A store that fails.** A write that fails, or takes over 10 s, means nothing is posted and
  nothing deleted at the host. A Welcome's group is used from memory all the same. The only sign
  for the user is the error log.
- **Requests that change MLS state** run in a task of their own (`mls::detached`), as those of
  harmony-voice do: axum drops a handler when its client goes away, and the Welcome of a stored
  commit was then not sent until the added device reconnected.

## §7 Services and §9.8 Private key backups

The pinned spec fixes none of the route shapes; it points to the API documentation. Harmony's
reading follows the route paths of polyproto-rs 0.22 (read only, nothing copied) and the rules
below. Core defines no abuse-report route (chat has its own, §5.x of harmony-chat), so there is none.

**Services.** Routes under `/.p2/core/v1/services`. A service name is `[a-z0-9_-]{1,64}`
(`harmony-chat`); a provider is a normalized `http(s)` base URL without userinfo, query or
fragment. Every entry is `{service, url, primary}`.

- `POST /services` `{service: {service, url, primary}}` registers a provider (201, 409 if it is
  registered, 409 at 64 entries). The first provider of a service is primary whatever the body
  says (§7.3: keys are unique, the actor must pick a primary).
- `PUT /services/primary` `{name, url}` is always a sensitive action (§7.3) and answers with the
  service's providers. `DELETE /services?name=&url=` removes a provider; removing the *primary*
  one is sensitive (§7.3: "changing a primary service provider entry") and the oldest remaining
  provider takes over, reported as `[{service, newPrimary}]`. Registering with `primary: true`
  while another primary exists replaces it, so that is sensitive too. A non-primary change is not.
- `GET /services/discover/{fid}[/{service}]?limit=` is public (§7.2: the asking client has no
  account on the server). 200 with the primary first, 204 if nothing is registered. An unknown
  actor of the domain is also 204, so discovery is no account-existence oracle; a FID of another
  domain is 404.
- Only a session that already has its ID-Cert may change the table (sensitive actions are bound
  to a session, §6.6).
- **Default registration.** §7.2 says an actor "MUST add" the entry. Harmony's chat is a core
  feature, so the home server adds `harmony-chat` -> its public URL, primary, for the actor when
  the first ID-Cert makes the account active (§6.5), and once at start-up for accounts that were
  active before this existed. It does so once per actor (`actors.services_defaulted`); what the
  actor deletes later stays deleted, and a provider the actor chose first is not displaced.
  Rationale: without it nobody could start a DM, and the actor's own consent is preserved by
  letting them remove or move it (a sensitive action for the primary).
- **Client.** `harmony_client::services::discover` and `ServicesClient`; `ChatClient::start_dm`
  and `post_inbox` look up the peer's `harmony-chat` provider on the peer's home server (found
  by the address book or `https://<domain>`) and fail with "<fid> cannot receive DMs: ..." when
  none is registered or it is unreachable. The provider's domain is learned from its
  self-signed server certificate unless the URL is one the client already knows. Clients never
  replace a primary silently (§7.3); the application asks the user, then passes a `StepUpPrompt`.
  Limit: the actor's own chat connection is still its home server, so moving one's own
  `harmony-chat` provider elsewhere is not followed by the client yet.

**Key backups (§9.8).** Routes `POST|GET|DELETE /session/keymaterial` and
`GET /session/keymaterial/size`. An entry is `{keyData, serialNumber, encryptionAlgorithms}`
(camelCase, as polyproto-rs); `serialNumber` is a decimal string of the ID-Cert serial, which
must be one of the caller's certificates (422 otherwise); `keyData` is opaque text the server
never inspects. `POST` takes a JSON array of 1 to 64 entries, replaces by serial, and refuses
more than 16 KiB of `keyData` per request (413; the limit is also in the `X-MAX-PAYLOAD-SIZE`
header of the public `/size` route) or more than 1024 entries per actor (409). `GET ?serials=1,2`
(all without the parameter; 204 if none) and `DELETE ?serials=` (required, sensitive action,
204). Backups belong to the actor, not the session, and survive session revocation (they exist
for migration).

*Relation to the chat vault.* The vault (harmony-chat §4.9) stores chat history keys on the chat
provider; §9.8 stores identity keys on the home server, one per ID-Cert. They are separate stores
under one root secret: harmony-chat §4.9.1 already defines the identity backup key as
`HKDF-Expand-SHA256(VK, "harmony-chat.v0 identity backup", 32)`, and `keybackup::seal_identity_key`
takes exactly that key, with XChaCha20-Poly1305 and `keyData` = base64url(nonce || ciphertext
of the PKCS #8 hybrid key), associated data `harmony-core.v0 key backup:<fid>:<serial>`. A client
without chat passes any other 32-byte key. The server stores ciphertext only.

## §6.9 Automated actors and §6.10 device authorization

§6.9 has no routes yet ("TODO: provide APIs"), so these are Harmony's choices.

- **A bot is an account.** An `actors` row (external ID `bot:<uuid>`, hidden from SCIM listings)
  plus a `bots` row naming the owner, so ID-Certs, services, the gateway and the chat extension
  work unchanged. The owner picks the FID localpart; a deleted bot's account is a tombstone and
  its FID is never reused. Limits: 25 bots per owner, 10 live keys per bot, 50 live sessions per
  bot (a newer login ends the oldest).
- **Owner routes** are in `harmony-admin` ([admin-api.md](admin-api.md)): `/me/bots`. Making
  and deleting a bot and adding or revoking a key are sensitive actions (§6.6), and the person
  gets no challenge for somebody else's bot. Bots cannot call them (403).
- **API key = the long-lived opaque token of §6.9**, `bsat_` plus 32 random bytes, stored as a
  SHA-256 hash, shown once. `POST /.p2/core/v1/bot/token` with `Authorization: Bearer bsat_...`
  (optional `{ "client_hint" }`) returns the usual token response: a *session* token (HSAT format) of a new
  session with `oidc_iss = harmony:bot`. The bot then enrols its own key and gets its first ID-Cert
  through the initial allowance, as every session does, so MLS and signed writes work as for
  any device. Failed exchanges are limited to 20 per address per 10 minutes.
  Revoking a key or deleting the bot ends every session the key made.
- **No step-up for bots.** A bot session has no identity provider login, so it cannot do
  sensitive actions: it cannot rotate to a new key (it logs in again for a new session instead),
  make bots, or approve devices. Same-key certificate renewal (§9.1) works.
- **Device flow, approval on a trusted device.** Instead of the spec's visit to a verification
  URI with an OIDC login, the person approves on a device that is already signed in, which
  Henrik chose as a second option next to the login-link flow. Routes under
  `/.p2/core/v1/device/`: `authorize` (public; `{ client_hint? }`), `token` (`{ device_code }`),
  and for signed-in devices `preview`, `approve` (sensitive action) and `deny`, each with
  `{ user_code }`. Polling answers HTTP 400 `{ "error": ... }` with the four values of the spec's
  table, and a token response when approved. User codes are `XXXX-XXXX` from a 26 character alphabet
  without vowels and look-alikes (about 3.4e10 codes), valid 10 minutes, unique among the waiting
  ones; wrong codes are limited to 10 per person per 5 minutes; 20 starts per address per 10
  minutes; 5000 waiting at most. The device code is stored hashed and single use; polling faster
  than the interval answers `slow_down` and adds 5 seconds. The approved session copies the
  approving session's identity provider subject and scopes (so a back-channel logout of the
  person also ends it) and is a pending session record (§4.2.1); the device then follows the
  normal initial ID-Cert flow. `GET /device` is the verification page (it says where to enter
  the code). Bots cannot approve.

## harmony-chat §4.2.7 Device approval

Core lets a home server issue sessions for its actors (§6.4.1) and offers no way for an actor's
devices to say which sessions they trust. Without one, a server administrator who signs in as a
user (a one-time login link, a session made in the database) receives that user's device sync,
vault key and history. Harmony adds approval statements on top of core rather than changing it:

- **Session forgery stays possible; approval forgery does not.** The server still issues valid
  ID-Certs for any session, and core clients still accept them for core purposes. Only the chat
  E2EE layer asks for an approval chain, signed by keys the server never holds (device identity
  keys, the vault approver key derived from the vault key).
- **Newest root wins.** A user who lost every device and the recovery code must be able to start
  over, so a newer root replaces the old tree. Members pin roots, refuse older ones and surface
  newer ones as a reset. A malicious server can therefore still take over an account, but not
  silently: every device of the user and every contact sees the reset.
- **The step-up is the identity provider's.** "Approve" and "start fresh" are core §6.6 sensitive
  actions, which protect against someone at an unlocked device, not against the server.
- **Sign-in labels are the server's word.** `sign_in_method` (browser, device flow, new-device
  link, administrator link) is recorded by the server: a session made while a login link was
  outstanding is attributed to the link (an administrator's link wins). Clients show it as
  information only: the server can give a session it made the same labels.
- **Binding by what the server never sees.** An approval names a key the user checked: a
  six-digit code both devices show (commit-then-reveal nonces, so neither the server nor a
  device can grind keys to a matching code), or a proof over the new device's key made with a
  secret from the new-device link's fragment (no prompt). Typing a short code into a MAC would
  not do: whoever relays the MAC could try every code offline.
- **Email notices.** Pocket ID sends a sign-in email when SMTP is configured; Harmony sets its
  `emailLoginNotificationMode` to `always` at bootstrap.
- **Bots.** Bot sessions follow the same rules: a bot's first session is its root, a second
  session needs approval by the first (or the bot's vault).

- **Refused and held.** Two states, because one rule for both would lock people out. A *commit*
  that adds an unapproved device is refused and the group stays before it. A *tree* that already
  holds one is joined, and nothing is sent in it: somebody who started fresh is often alone with
  their old devices in the personal group or a DM, and must be a member to remove them. Joining
  gives the unapproved device nothing. If all members refused a commit, the host's lease to
  remove the device is what lets one of them join, held, to do it.
- **Members from before approvals.** The exemption is a list, written once: the leaves in the
  local groups at the first start of a version with these checks, and the leaves of an actor
  without a root whom the device has never met (trust on first use, no weaker than for a first
  root, which a server can forge as well). A new root of the actor empties it. It never applies
  to a device sync. A device added wrongly before the update stays on the list.
- **What is left of the migration.** A device that was approved before the update by a server
  that then answers "no approvals", and had never seen another device of its own, migrates once
  more; it approves only the leaves it already had.

### Which server may say what (chat §6.3)

- **First come, first kept.** An object's ID belongs to the first server that names it, for as long
  as the client runs, and across restarts for what has been used with encryption. IDs are random,
  so honest servers never collide. A malicious server that learns an ID before the user joins the
  real community can occupy it: the join then fails with an error, and nothing goes to the wrong
  server. That is a denial of service by a server the user has joined, not a takeover.
- **Notification settings** are not the home server's alone: every host keeps those of its own
  communities and channels, and tells the user's other devices. They count from the host of the
  community or channel they are for.
- **Messages** are checked by their channel; their own IDs are not kept.

### The group of a channel (chat §4.3.9)

- **The scope is computed, not pinned.** The client hashes the overwrites it shows for the channel
  into the scope id and compares it with the group's extension. Pinning the first scope would
  break every permission change; computing it means a host must show other permissions to move a
  channel. Clients have what they need: the community view and the events carry the overwrites of
  every visible channel and of its category (who sees an inheriting channel sees the category).
  The definition of the scope id has not changed since the first version of the server.
- **Order.** The overwrites and the new `group_id` arrive in separate events, and servers before
  this version do not announce the inheriting channels of a changed category at all. A mismatch is
  therefore a wait: the channel is read again after 0.2 s, then every 5 s, for 20 s in all (as
  long as a channel without a group is waited for).
- **Threads** have no group of their own; they use their channel's.
- **Keys whose group is not known.** A channel key is bound to the channel's id, not to a host or
  kind, so the id alone is not enough: a host can show a DM's id as a channel of a community, and
  two hosts can have the same id. Each group's home (host and community or DM) is therefore kept
  after the group is gone, and goes along in `device_sync` and vault records (`home`; older
  devices ignore it). A key from before that, whose group this device never was in, is shared
  only once the channel's own home is known here, which is when this device has written in it or
  read a valid message of a known group in it. What honest sharing loses: a device that has such
  keys and has not used the channel since does not answer; others do, or it does later.

## §12 Migrations

The pinned spec fixes the behaviour but names no routes (the API documentation does, and is not
pinned). Harmony's routes, all below `/.p2/core/v1/` unless noted:

| Method and path | Who | Purpose |
|---|---|---|
| `POST /redirect` `{target}` | source (HSAT) | Starts a redirect; answers `{challenge, keys}` (the serials of the source's active ID-Certs). The target must be a valid actor (an active ID-Cert at its reachable home server), else 422 or 503. |
| `PUT /redirect` `{target, challenge, trials}` | source | Completes the key trial for every listed key; a device holds only its own key, so the calling session's key is enough if that session passed a sensitive action check (§6.6, e.g. `POST /export`) in the last 10 minutes (a deviation from §12.1.1). Status `confirmedBySource` or `active`. |
| `POST /redirect/confirm` `{source}` | target (HSAT or FSAT) | The target's confirmation; the FSAT key trial of §6.8 is the proof. Any order of the two steps works. |
| `GET /redirect/{fid}` | public | `{source, target, permanent}` once both confirmed, else 404. |
| `DELETE /redirect` | source | Ends it. |
| `POST /resign/grants` `{new, allowedResigningKeys, serials?}` | old actor (HSAT or FSAT) | Lists the old certificates that signed re-signable messages and a challenge. |
| `PUT /resign/grants` `{new, challenge, trials}` | old actor | Key trial for each; the grant is active and answers `{expires}`. `DELETE /resign/grants/{new}` aborts. |
| `GET /resign/{old}[?limit&serial]` | new actor | Batches of not yet re-signed messages (204 if none); `X-P2-Return-Body-Size-Limit`. |
| `POST /resign/{old}` `{batches}` | new actor | Commits re-signed batches; 204 with `Retry-After`. |
| `POST /export`, `POST /import`, `DELETE /account` | actor (HSAT) | §12.5 and §12.7. |
| `POST /.p2/core/resource`, `GET\|DELETE /.p2/core/resource/{id}`, `PUT .../{id}/access` | actor / reader | RawR (§12.6). |

- **Redirects (§12.2.1).** One redirect per source, valid for one target; naming a new target
  resets both confirmations. 307 is answered for `GET /services/discover/{fid}[/{service}]`, the
  one route that is "information about the redirection source". ID-Cert routes are not
  redirected, because other actors need the old certificates to verify old messages (§9.6). The
  `Location` for a foreign target is its API base as that server publishes it (`.well-known`,
  §5.2; else `https://<domain>/.p2/core/v1`) followed by `/services/discover/{target}[/{service}]`. After
  account deletion the redirect stays and answers 308 (the spec allows 308 or removal).
- **Key trials.** The challenge is a §4.6 challenge string, single use whatever the outcome; the
  trial body members are those of §6.8. A missing or wrong signature for any listed key is 403.
- **Moving communities (harmony-chat §8.4).** `PUT /redirect` takes an optional `statement`,
  checked for its `from`, `to` and size only and kept in `redirects.statement`. The hosts do the
  checking (`chat/migration.rs`). The client is `ChatClient::bring_communities`.
  - Timeouts are copied to the new account and kept by the old one. That a membership has moved
    is read from the `member.move` audit entry, so that a lifted copy is not made again; with an
    audit retention shorter than the 30 days of a statement, asking again could make it again.
  - Not stored with an approval: whether the host knew the signing key before. The approval
    check covers it, and a server that has the key could make a session first and sign after.
  - **What remains.** A home server that resets its user to a new root (a root of its own) can
    sign a move in its user's name at any host: a root's date is pinned only once the actor has
    revocations (`chat/approvals.rs`), and a newer root is accepted even then. It can sign in as
    that user elsewhere today as well. Ways to narrow it, not built (the owner decides): a host
    pins the root it first saw for a foreign actor and refuses a move signed under a newer one;
    or it requires the signing device in `chat_devices` for some days (`created_at`).
  - A device that is signed out and revoked before the other side finishes makes its statement
    useless: the move has to be started again.
- **Re-signing (§12.3).** The "list of keys to verify" is every certificate that signed a
  re-signable message of the old actor (a server cannot know more). `allowedResigningKeys` are
  lowercase hex SHA-256 fingerprints of the hybrid public key, so a grant stays small. The new
  actor may be of another server: it authenticates with an FSAT, and its certificate is checked
  with its home server (fresh). The server verifies per batch: signatures, the new certificate
  (valid, of the caller, issued by its home server), the key on the allowed list, the old
  certificate covered by the grant, and that only `author`, `session_id` and `cert_serial`
  changed. One failure rejects the whole request with 422 listing message ids, and stores nothing.
  A re-signed message is a new row beside the original (variant, not overwrite). Limits:
  `HARMONY_MIGRATION_RESIGN_WINDOW_SECS` (the `expires` time, 7 days), `..._RESIGN_INTERVAL_SECS`
  (`Retry-After`, 0 = none; a batch sent too early gets 429 with the remaining wait) and
  `..._RESIGN_BODY_LIMIT` (`X-P2-Return-Body-Size-Limit`, 413 over it, 0 = none).
- **Who stores messages.** Core has none. `harmony_server::migration::MigrationHooks` (the
  `ServiceHooks` pattern) is what an extension implements for pending messages, applying
  variants, export, import, erasing and "redirect confirmed". The built-in `MessageStore`
  (`migration_messages`) holds what actors import, and is exported and re-signable like any
  other. The batch message has an `id` member besides `signature` and `content` (the spec says
  "at least").
- **Export and import (§12.7).** The archive is `.tar.gz` with `messages.p2mb`, `rawr/` with
  `access_properties.p2al`, `certs/NNNNNN.pem` and `crypt_certs.p2epk`; the download is named
  `export<20 digits>-<fid>` (Content-Disposition). Export is a sensitive action: it takes the
  actor's data and encrypted key material out. Import is not: the server verifies every batch
  (signatures, and a valid certificate of the caller) before it stores anything, skips ids it
  has, and ignores `certs/` and `crypt_certs.p2epk` (they belong to the old actor). Unpacked
  size is capped (`HARMONY_MIGRATION_IMPORT_MAX_BYTES`, 256 MiB).
- **Account deletion.** `DELETE /account` is a sensitive action: stored messages of the account,
  RawR, services, key backups and grants are erased, sessions end, the actor is deleted, a
  confirmed redirect turns permanent. ID-Certs stay so earlier signatures keep verifying
  (§9.7.2). The person's user at the bundled Pocket ID is deleted first, through the admin API
  (a failure there, other than "no such user", answers 503 and erases nothing, so the request can
  be repeated); otherwise they could sign in again and would get a fresh account. Chat communities
  the account owned go to their oldest admin, else oldest member (harmony-chat §3.5). The last
  server administrator is refused (409), before anything is erased.
- **RawR (§12.6).** The id is `hex(SHA-256(nonce || SHA-256(content)))` with a 32-byte random
  nonce, so equal content gets different ids. Private resources are readable by the uploader and
  the allow list; the deny list wins, and anonymous readers match neither list. An unreadable
  resource is a 404. Content is served with `nosniff`, a sandbox CSP and only known media types
  (anything else is `application/octet-stream`), since the origin also serves the API. Disabled
  with `HARMONY_RAWR_ENABLED=false` (then 404 everywhere, as §12.6 requires).

*Chat.* Chat messages are E2EE envelopes stored by the community host (harmony-chat §8): they are
"dynamic" resources (§12.5), so they are not moved with the account; they stay, signed by the old
actor's certificates, and keep verifying through the old certificates, which the old home server
keeps serving. A migrated actor's memberships move through `POST /migration/memberships` of
harmony-chat §8.4 (requires the confirmed redirect). Not built yet: re-signing chat envelopes.

## §10.7.10 and §11 Continuity

- **When a home server is unreachable (§11.2.2).** Per home server domain, a failed request to it
  is an attempt; attempts less than `HARMONY_CONTINUITY_ATTEMPT_GAP_SECS` (60) after the last
  counted one do not count; three counted attempts make it unreachable, one answer resets the
  count (`harmony_core::continuity::Reachability`). Every request to a home server, a key trial
  or cache refresh included, is an attempt. A background task re-evaluates all foreign sessions
  (`federation::continuity::sweep`) and probes at least every `HARMONY_CONTINUITY_PROBE_SECS`
  (300). The spec's TODO (a server could just claim a home server is down) is not solved;
  it only reads what this server itself observed.
- **Limits on starting.** `GET /auth/authorize` and `GET /session/auth` store a row for anyone,
  and `POST /session/auth` and `POST /idcert/invalidate` make this server ask another one for
  anyone, so each takes 60 requests per client address in 5 minutes, 1200 for a private address
  (`docs/configuration.md`, "Client addresses"); the /64 networks of one IPv6 /48 together take 10
  times that. Expired rows are swept every minute. At most 500,000 sign-ins and 10,000 unused
  challenges are open on the server: rather than new ones being refused, the oldest are forgotten
  (sign-ins by the sweep, challenges at once), so a flood stops a real sign-in only if it replaces
  all 500,000 while that person is still signing in. A forgotten challenge or state only makes
  that one attempt fail.
- **Places for fetches.** At most 4 fetches run at once to one domain (all its ports together) and
  64 to all servers. 16 of those are kept for servers this server has held a session or saved a
  certificate of, so that made-up names cannot take them all. A fetch that gets no place in 10
  seconds answers `503` and is not an attempt against that home server.
- **State machine.** `ContinuityState::next` is the table of §11.2.2/§11.2.3: normal to restricted
  when the cache information ran out and the home server is unreachable; restricted and
  availability back to normal when cache information is valid; to baseline when the certificate
  expired or was revoked or the FSAT expired. A revocation notice (§9.2) that reaches a session in
  continuity mode downgrades it instead of ending it; without continuity mode it still ends the
  session as before. The downgrade invalidates the FSAT, the gateway connection stays.
- **Mode change events (opcode 13).** Sent on every transition through the hub (so they are in the
  replay buffer), first after the Identify ACK on a fresh connection (`Greeter`), and on resume
  after the replayed events as a new event: the replayed set is not re-numbered, so "part of
  the replayed set" is read as "delivered with them". The optional `reason: "recovered"` of
  `left` (§11.2.1 names it, §10.7.10 has no such member) is sent only when a baseline
  session ends, which also closes its connection with 4003.
- **When there is no BSAT.** §11.2.1 gives one for any certificate this server knows and the home
  server cannot vouch for. Harmony refuses it (401) where it would let an old key act against the
  actor: the device has a session, full or baseline, made with a newer certificate of the same session ID (a BSAT
  would replace it), or the actor's own signed notice (§9.2) invalidated the certificate. A notice
  that downgraded a session in continuity mode (§11.2.2) is the exception, so that the actor can
  still migrate its content.
- **BSAT.** `fbsat_` and 32 random bytes (`bsat_` is taken by bot keys). It is issued by
  `POST /session/auth` instead of an FSAT when the home server cannot vouch for the certificate
  (unreachable, revoked or expired) and this server holds a copy of it from an earlier key trial
  (`foreign_certs`); the answer has `"profile": "baseline"`. The signature is checked against the
  copy without judging its validity (`KeyTrialRequest::verify_key_proof`). Only the gateway and
  the old-actor re-signing routes accept it; chat and everything else answer 401. It ends when
  the certificate validates normally again (`left`, `recovered`), when a new FSAT is issued, or
  after 30 days. "Known" means a stored copy from an earlier key trial: content signed with a
  certificate is not enough, since a copy is needed to check the key.
- **Availability upgrade.** `POST /session/upgrade` with the FSAT as bearer and a key trial body
  (`challenge` from `GET /session/auth`, `signature`, `federation_id`, `cert_serial`) for the
  session's own certificate, checked against the copy. Allowed only in restricted (the call is
  repeatable in availability). A session in availability stays there until normal or baseline.
- **Degraded messages (§11.2.3, §11.4).** Under availability, chat accepts a message whose
  author's status is unverifiable but whose certificate copy is valid now and belongs to the
  session. It is stored with `verification = degradedContinuity` and a row in
  `continuity_resolutions` (certificate serial, send time = acceptance time in seconds) in the
  same transaction. Resolution asks the home server for a point-in-time window covering the
  newest send time, applies it to every record it covers, and repeats for the rest. The
  window's signature and coverage are checked; `invalidatedAt <= sent` gives `revoked`, else
  `currentVerified`; no evidence leaves the message degraded, and it is retried at every probe.
  Viewers hear of it with the chat event `message.verification` (the spec asks services to
  define one); clients also learn it when they read the message.
- **Not built.** Relaying degraded messages to other servers (chat has no relaying), the
  availability profile for extensions other than chat, and baseline re-signing of chat envelopes
  (see §12).

## Interop with polyproto-rs

Tests: `interop/polyproto-rs/` (`make interop`), against `polyproto =0.22.0-alpha.3` (2026-11-19,
MPL-2.0, used as a library only). The newest stable, 0.21.0, targets core beta.13 and has no
Ed25519 backend; neither release tracks beta.16. Where the two sides disagree, "right" below
means "matches the pinned beta.16 text"; where the text is silent, no side is wrong.

- **Hybrid certificates and Ed25519-only peers.** The Ed25519 subject key and signature are plain
  RFC 8410, and the ML-DSA material sits in non-critical extensions, which §3.3 allows. A generic
  X.509 reader (verify over the received TBS bytes, ignore unknown non-critical extensions)
  verifies every Harmony certificate and CSR. polyproto-rs *parses* them but cannot *verify*
  them: it converts to typed structs and checks the signature over a re-encoding, which drops
  every extension it does not model (`subjectKeyIdentifier`, `authorityKeyIdentifier` and the
  three alternative-key extensions) and rewrites the subject RDNs in its own order. So the claim
  "Ed25519-only polyproto peers can verify Harmony certificates" holds for X.509 stacks and is
  false for polyproto-rs. Spec: Harmony is right (extra non-critical extensions are allowed, §3.3;
  the RDN order is unspecified), polyproto-rs is non-conformant. Isolated with polyproto-rs-made
  certificates in `harmony_to_polyproto.rs`. A polyproto-rs peer needs a fix upstream (verify the
  received bytes); Harmony does not add a non-hybrid profile for it.
- **RDN order.** polyproto-rs writes `dc..., UID, cn, uniqueIdentifier`, Harmony
  `dc..., uniqueIdentifier, UID, cn`. Both read either order. Unspecified in the spec.
- **polyproto-rs certificates in Harmony.** Rejected with `CertError::MissingPostQuantumPart`
  (CSRs too), not a parse error, by design. `keys::verify_ed25519_only` (added for this) checks
  plain Ed25519 signatures of foreign peers and agrees with polyproto-rs on certificate, CSR,
  message and challenge signatures.
- **Signatures.** The first 64 bytes of a Harmony signature verify in polyproto-rs for messages
  (JCS bytes), challenge strings and key trials; polyproto-rs signatures verify with the helper.
  A bare 64-byte signature is a `MalformedSignature` for Harmony's hybrid type.
- **Key trial wire format.** §6.8: `{ signature, federation_id, cert_serial }` (Harmony, right).
  polyproto-rs `KeyTrialCompleted`: `signature`, `fid`, `serialNumber`. polyproto-rs also has
  no beta.16 challenge string (only `trial` + `expires`), and its
  `KeyTrialResponse::verify_response` has the expiry check inverted (a response before `expires`
  is refused, one after it accepted).
- **JCS.** Identical output on the RFC 8785 vectors (both use `serde_json_canonicalizer`).
  Harmony additionally rejects duplicate member names and integers beyond 2^53 (RFC 8785 §3.1,
  I-JSON); polyproto-rs accepts and rounds or takes the last value. Harmony is right.
- **FIDs.** polyproto-rs rejects upper case (spec: case-insensitive; Harmony right), accepts
  port 0, labels starting or ending with `-`, labels over 63 and domains over 253 characters (the
  spec's regex does not forbid these; Harmony applies DNS rules, stricter, see §3.1 above). All
  other edge cases agree.
- **Session IDs.** Same on all cases (1 to 32 ASCII characters).
- **pDNs.** Same on structure (missing, duplicate and extra attributes, home server pDNs without
  `cn`, `UID`, `uniqueIdentifier`). polyproto-rs never compares `dc` with the `UID` domain, so it
  accepts a wrong `dc` or a reversed order; Harmony rejects both (see §3.3 above; the spec is
  silent).
