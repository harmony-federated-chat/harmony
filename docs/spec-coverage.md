# Specification coverage

Conformance status against polyproto core v1.0-beta.16.

| Spec section | Status | Tests |
|---|---|---|
| §3.1 Federation IDs | Implemented | `crates/harmony-core/src/fid.rs` (unit tests) |
| §3.2 Session IDs | Implemented (uniqueness/reuse rules are server state, not enforced by the type) | `crates/harmony-core/src/session_id.rs` (unit tests) |
| §3.3 polyproto Distinguished Names | Implemented | `crates/harmony-core/src/dn/tests.rs` |
| §3.4 Persona identifiers | Not started | |
| §3.5 Extension namespaces | Implemented (collision with endorsed extensions is a registry concern, not checked) | `crates/harmony-core/src/namespace/tests.rs` |
| §4.1 ID-Certs and ID-CSRs | Implemented | `crates/harmony-core/src/certs/` (unit tests), `tests/fixtures/` |
| §4.2 Cryptographic specification | Implemented (Ed25519 only) | `crates/harmony-core/src/keys.rs` (unit tests) |
| §4.3 ID-CSR and ID-Cert structure | Implemented (unique serials and session IDs are server state) | `crates/harmony-core/src/certs/` (unit tests) |
| §4.4 X.509 extensions and constraints | Implemented | `crates/harmony-core/src/certs/` (unit tests) |
| §4.5 JSON and canonicalization | Implemented (RFC 8785 JCS, I-JSON checks, canonical-form verification) | `crates/harmony-core/src/canonical_json.rs` (unit tests, RFC 8785 vectors) |
| §5.2 Well-known discovery | Implemented | `crates/harmony-server/tests/` |
| §5.4 HTTP | Implemented (HTTP/1.1 and h2c) | `crates/harmony-server/tests/` |
| §5.5 IP | Implemented (IPv4 and IPv6 listen addresses) | `crates/harmony-server/src/config.rs` (unit tests) |
| §5.6 Compression | Partial (zstd on HTTP; the section is unfinished in the spec) | `crates/harmony-server/tests/` |
| §5.7 Capabilities | Partial (route and payload shape are Harmony's own, see spec-notes) | `crates/harmony-server/tests/` |
| §6.1 OpenID Connect | Partial (IdP client set up automatically: confidential, PKCE; server-side flow not built yet) | `crates/harmony-server/src/idp/` (unit tests), `scripts/smoke.sh` |
| §4.6 Challenge strings and key trials | Implemented | `crates/harmony-core/src/challenge.rs` (unit tests) |
| §6.2 SCIM provisioning | Implemented (externalId stored as plain `sub`, see spec-notes) | `crates/harmony-server/tests/scim.rs`, `scripts/smoke.sh` |
| §6.3.1 Localpart mutability | Partial (SCIM side via `localpart_persist`) | `crates/harmony-server/tests/scim.rs` |
| §6.5 Account creation | Partial (pending status; activation on first ID-Cert pending) | `crates/harmony-server/tests/scim.rs` |
| §9.1 Key rotation | Implemented (rotation invalidates old certs) | `crates/harmony-server/tests/idcert.rs` |
| §5.3 WebSocket transport | Implemented (server and client) | `crates/harmony-server/tests/gateway.rs` |
| §6.7 ID-Cert issuance | Implemented (server cert; actor issuance pending the real HSAT authorizer) | `crates/harmony-server/tests/idcert.rs` |
| §6.11 New session visibility | Implemented (NEW_SESSION on initial issuance) | `crates/harmony-server/tests/gateway.rs` |
| §10.1–10.6 Gateway operation | Implemented | `crates/harmony-server/tests/gateway.rs`, `crates/harmony-core/src/gateway/` |
| §10.7.1–10.7.9 Gateway payloads | Implemented (see spec-notes) | `crates/harmony-core/src/gateway/` (unit tests) |
| §10.7.10 Continuity mode change | Payload type only | |
| §9.4 Message signing | Implemented | `crates/harmony-core/src/message/` (unit tests) |
| §9.5 Message verification and states | Implemented (degradedContinuity represented only) | `crates/harmony-core/src/message/` (unit tests) |
| §9.6 ID-Cert caching | Implemented (in-memory cache) | `crates/harmony-server/tests/federation.rs` |
| §9.7.1 Cache validity | Implemented (server signs cache info) | `crates/harmony-core/src/message/` (unit tests) |
| §9.7.2 Point-in-time cache validity | Implemented | `crates/harmony-server/tests/idcert.rs` |
| §6.1 Witnessed authorization code flow | Implemented | `crates/harmony-server/tests/oidc_login.rs`, `scripts/smoke.sh` |
| §6.4 Sessions, HSATs and FSATs | Implemented | `crates/harmony-server/tests/sessions_repo.rs`, `oidc_login.rs` |
| §6.6 Sensitive actions | Partial (server side; client IdP step-up not built) | `crates/harmony-server/tests/oidc_login.rs` |
| OIDC Back-Channel Logout | Implemented (fake IdP only) | `crates/harmony-server/tests/oidc_login.rs` |
| §6.8 Foreign server authentication | Implemented | `crates/harmony-server/tests/federation.rs`, `scripts/fed-smoke.sh` |
| §9.2 Early revocation | Implemented (op 4 only on an actor-signed notice) | `crates/harmony-server/tests/federation.rs` |
| §9.3 Server certificate changes | Implemented | `crates/harmony-server/tests/gateway.rs`, `server_identity.rs` |
| §9.7 Freshness | Implemented | `crates/harmony-server/tests/federation.rs` |

Places where the specification is ambiguous and the stricter reading was
implemented are listed in [spec-notes.md](spec-notes.md).

## Harmony chat extension (docs/spec/harmony-chat.md)

| Section | Status | Tests |
|---|---|---|
| §4.2–§4.11, §4.14 Client E2EE (MLS groups, history, device sync, envelopes, attachments, vault) | Implemented in `harmony-e2ee` (recovery code behind the `recovery-code` feature); host-side commit validation (§4.4.4) pending | `crates/harmony-e2ee/tests/sim.rs` |
| §2, §3, §5 Communities, permissions, HTTP API | Implemented (host) | `crates/harmony-server/tests/chat_*.rs` |
| §4 Delivery service (host side) | Implemented: epoch, ordering, leases, entitlement, openmls commit/key package/stale-leaf validation (§4.4.4, §4.2.5) | `crates/harmony-server/tests/chat_mls.rs` |
| §6 Gateway events and commands | Implemented (events); commands via `ChatHandle`, gateway glue pending | |
| §7 Limits | Implemented | |
| §8 Migration routes | Not implemented | |
| §3.2, §10.1 Members from other servers, federation controls | Implemented (host side) | `crates/harmony-server/tests/chat_federation.rs` |
| §5.12 Public images | Implemented (re-encoded to WebP, no GIF per spec) | `crates/harmony-server/tests/` |
| §5.14 `DELETE /vault` sensitive action | Implemented | `crates/harmony-server/tests/` |
| §3.3 Cross-server DMs, tie-break | Implemented (SDK `start_dm`, `all_dms`; peer found by §7.2 discovery) | `crates/harmony-server/tests/chat_federation_e2e.rs` |
| §5.6 `POST /dms` atomic per pair | Implemented | `crates/harmony-server/tests/chat_misc.rs` |
| §5.13 Inbox | Implemented (server and SDK) | `crates/harmony-server/tests/chat_federation_e2e.rs` |
| Core §7.1–§7.3 Services | Implemented (route shapes per spec-notes) | `crates/harmony-server/tests/services.rs`, `crates/harmony-client/tests/services.rs` |
| Core §9.8 Private key backups | Implemented | `crates/harmony-server/tests/keymaterial.rs` |
| Chat §5.2 Space folders | Implemented | `crates/harmony-server/tests/chat_misc.rs` (`space_folders`), desktop `real::tests` |
| Chat §6.3.4 `profile.update` | Implemented (own devices only) | desktop `real::tests`, SDK events test |
| Chat §2.7, §5.7 Invite kinds (`dm`), `/me/invites`, signup via invite | Implemented | `crates/harmony-server/tests/invite_signup.rs`, `chat_dm_invites.rs`, `chat_federation_e2e.rs` |
| Chat §3.1 Creation policy, `GET /server`, creating on another host | Implemented | `crates/harmony-server/tests/chat_communities.rs`, `chat_federation_e2e.rs` |
| Chat §6.3.1 `ready.server` | Implemented | `crates/harmony-server/tests/` |
| Core §13.3 Versioning and yanking | Implemented | `crates/harmony-server/tests/extensions.rs`, core `extension/tests.rs` |
| Core §13.4 Dependencies | Implemented (core-namespace dependencies not checked) | same |
| Core §13.5 Extension routes | Implemented (base paths validated, no overlap) | same |
| Core §3.4 Persona identifiers | Implemented | core `persona` tests |
| Core §8.1 Persona model | Partial (signed persona statements; the spec defines no persona certificates) | `crates/harmony-server/tests/chat_personas.rs` |
| Core §8.2 Persona data | Implemented (secret-guarded) | `crates/harmony-server/tests/personas.rs` |
| Core §6.9 Automated Actor Authentication | Implemented (Harmony's own routes; the spec leaves them open) | `crates/harmony-server/tests/bots.rs`, `crates/harmony-client/tests/bots_devices_e2e.rs` |
| Core §6.10 Input Constrained Device Authentication | Implemented (approval on a signed-in device) | same |
| Core §12.2–§12.7 Migrations | Implemented (Harmony-defined routes, see spec-notes) | `crates/harmony-server/tests/migration.rs`, `crates/harmony-client/tests/migration.rs` |
| Chat §8 Migration routes | Partial (communities, roles and ownership move, proven by a device-signed statement; envelopes are not re-signed or exported) | same, `tests/chat_federation_e2e.rs` |
| Core §10.7.10 opcode 13, §11 Continuity | Implemented for chat (profiles, mode changes, §11.4 resolution); relaying degraded messages and non-chat availability not built | `crates/harmony-server/tests/continuity.rs`, `chat_federation_e2e` |
| Core §3.1 port in FIDs and server names | Implemented end to end; pDN `dc` carries the domain only (reading in spec-notes) | `chat_federation_ported_e2e`, `tests/federation.rs`, continuity with `HARMONY_TEST_PORTED=1` |
| Core §12.5 account deletion (Pocket ID user, community hand-over), §12.2.1 redirect Location | Implemented | `tests/migration.rs`, `tests/peers_redirect.rs` |
| Chat §3.5 owner hand-over | Implemented | `tests/migration.rs` |
| Chat §4.2.7 device approval, §5.10.7 approval routes | Implemented (code comparison, link fragment proof, recovery, reset) | `chat_e2e` approval tests, `tests/approvals*`, e2ee pairing tests |
| Chat §2.9.6 Markdown (v0.2) | Implemented in `harmony-markdown` and the desktop; web (F2) and Android rendering pending; role and channel mentions shown as `@role` / `#name` | `crates/harmony-markdown/tests`, `docs/spec/markdown-vectors.json`, desktop state tests |
| Chat §2.10.1 read receipts (v0.2) | Implemented (server, SDK, desktop); not shared while a DM is a request once x3-dm-requests lands | `tests/chat_read_receipts.rs`, `chat_e2e`, `chat_federation_e2e` |
| Chat §2.11 profile pages and personas (v0.2) | Implemented (server, SDK, desktop); persona hides the root profile, not the FID (core §8.1) | `tests/chat_profiles.rs`, `tests/chat_personas.rs`, `chat_federation_e2e` |
| Chat §2.11.7 signed profiles, §2.11.8 pictures with a hash | Implemented (server, SDK, web bindings) | `tests/chat_signed_profiles.rs`, `signed_profiles_e2e` |
| Chat §2.12–2.15 audit log, slow mode, timeouts, auto-moderation (v0.2) | Implemented (server, SDK, desktop); content rules are client-enforced; new-member rule counts community time only for foreign actors | `tests/chat_moderation.rs`, `chat_e2e`, `chat_federation_e2e`, desktop `real::tests` |
| Chat §3.3.1 DM message requests, §4.3.8 DM request key (v0.2) | Implemented (server, e2ee, SDK, desktop); `friends` value of `dm_from` reserved, not implemented | `tests/chat_dm_requests.rs`, e2ee `tests/dm_request.rs`, `chat_e2e`, `chat_federation_e2e` |

## Harmony voice (harmony-voice, spec branch `v1a`): §11.1 coverage matrix

Every case id of §11.1 and the test that covers it (filled in by V1l, 2026-12-14). Test names start with the case id
(`sNN_...`, `cN_...`); the files are in `crates/harmony-server/tests/` unless a path is given. Server cases need
`HARMONY_TEST_DATABASE_URL` (`make test-db-only T="-p harmony-server --test voice"`).

| Case | Covered by |
|---|---|
| S-1 .. S-21 | `voice.rs`: `s1_` .. `s21_` (one test per id; S-1 also `chat_communities.rs`). S-16 and S-18 run with short test timers (5 s, grace) |
| S-30 .. S-39 | `voice_calls.rs`: `s30_` .. `s39_` (S-37 with a fake push service; S-33, S-38 with short timers) |
| S-50 .. S-59 | `voice_media.rs`: `s50_` .. `s59_`, real SFU (str0m) with str0m clients on loopback; S-59 is ICE-TCP only |
| S-60 | `voice.rs`: `s60_ice_servers_carry_turn_credentials_when_configured` (HMAC and expiry), `..._are_rate_limited_per_session`, `s60_without_turn_the_list_is_empty`; `scripts/turn-smoke.sh` (coturn accepts them) |
| S-61 | `scripts/turn-smoke.sh` (coturn `denied-peer-ip`, 403 Forbidden IP); no in-process test, the rule is coturn configuration |
| C-1, C-2, C-3 | `crates/harmony-sframe/tests/conformance.rs`: `c1_`, `c2_`, `c3_` (two tests) |
| C-4 | `crates/harmony-sframe/tests/conformance.rs`: `c4_` (two tests); end to end `crates/harmony-client/tests/chat_e2e.rs` `voice_media_keys_follow_the_scope_group_epochs` |
| C-5, C-6 | `conformance.rs`: `c5_`, `c6_` |
| C-7 | `crates/harmony-e2ee/tests/sim.rs`: `c7_media_secret_is_shared_per_room_and_epoch_and_lost_on_removal` (the key half); `crates/harmony-server/tests/voice.rs`: `c7_kicking_a_member_during_a_call_ends_their_voice_connection` (the connection ends) |
| C-8 | engine side (no keys: nothing sent, nothing decrypted) in `c6_` and `conformance.rs`; the "connecting" state shown by the clients: desktop `voice.rs` `call_phase` test (transport up, no keys: `Connecting`), web `src/lib/state/voice.spec.ts` "stays on connecting while the transport is up but the epoch secret has not arrived (C-8)" |

Beyond §11.1, V1l added (see the V1l task): `voice_media.rs` `an_ice_restart_keeps_the_media_flowing` and the on-demand
`load_a_full_room_and_two_more_rooms_all_receive` (25 + 2x8 in three rooms: 41 participants connected in 1.4 s, whole run 2.4 s CPU
including the 41 clients); the desktop's `real::fedstack` voice phase (`scripts/desktop-fed-smoke.sh` in harmony-desktop): bob of
server B in alice's voice channel on A, camera and screen both ways, and a DM call across the servers with ringing; the continuity
rule (restricted profile ends voice) in `voice.rs` `entering_the_restricted_continuity_profile_ends_the_connection`.
Web, two servers (V1l part 2; harmony-web `scripts/e2e-fed.sh`, `e2e-fed/`, a fed stack of this repo's `scripts/fed.sh` plus
`deploy/federation/coturn.yaml`; Chromium with fake devices): `voice.spec.ts` a user of b in a voice channel of a community
hosted on a (SFrame audio both ways, camera, screen share, TURN credentials from a's coturn in the peer connection);
`calls.spec.ts` a DM call across the servers (ring, decline, second call accepted, audio both ways); `voice.spec.ts` cutting
every gateway socket of either side mid-call (the call keeps decrypting and the app resumes: the other side's mute shows
again); TURN-only (`iceTransportPolicy: relay`, test-side init script) over UDP and over TCP (the TURN URLs filtered to
`transport=tcp`), audio and camera through the coturn. Mixed web A + desktop B room: `e2e-fed/mixed.spec.ts` together with
harmony-desktop `real::fedstack::bob_on_b_is_in_a_voice_channel_with_a_web_user_of_a` (`desktop-fed-smoke.sh`, FED_SMOKE_MIXED_WEB=1).
Not covered end to end: the rejoin after a lost connection that outlasts the resume window (unit tests in `harmony-client`
`session_tests.rs`, server-side S-18), PeerConnection reuse on move (client rejoins with the same media factory, `host.rs`;
S-15 on the server; a browser pc is never reused, the engine makes a new one per join), the screen-share limits of §10
(1080p, 60 fps, 6 Mbit/s are encoder settings of the clients, unit-tested there, not checked against a real capture; the
browser's fake screen is a canvas) and the `rtc.layers` hint.
Cross-server call push (V1l part 3): `voice_calls.rs` `s37b_` (a foreign callee whose subscription is registered at the
DM host gets the `call` push; the server needs nothing special), and harmony-client `chat_federation_e2e.rs`
`a_push_subscription_anchored_on_a_dm_of_another_server_lands_at_that_server` (the web's per-host registration, anchored on
the DM, lands at the DM host, not at the home server). The web's choice of hosts (`pushTargets` takes DM spaces) is
unit-tested in harmony-web `push.spec.ts`; an actual push to a headless browser is not tested.
Web invites across servers (V1l part 3): the invite link names the community's own server (`inviteLink`); "Join with an
invite" takes a link of another server and previews and joins it there (`previewInviteOn`/`acceptInviteOn`); the federated
web e2e (`voice.spec.ts`, `calls.spec.ts`) joins a community of a from b that way.
