# Changelog

Libraries, server and federation test setup. The desktop app and the web client keep their own changelogs (harmony-desktop, harmony-web); entries before the repository split (2026-12) were divided between them.

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Server: administrators have an inbox of reports (`/admin/reports`): reported messages, message requests and servers. People can report another server to them (`POST /server-reports`).
- Server: administrators can close a community, so that nobody is served anything of it, open it again, or delete it (`/admin/communities`).
- Client library and web bindings: report a server, read and settle reports, and close, open and delete communities.
- Server: administrators can block other servers while the server runs (`/admin/servers`). A block works at once and shuts the server's people out of sign-in, communities, DMs, calls, push, webhooks and invite links. The configuration's lists now cover all of these too.
- Client library and web bindings: list, block and unblock servers, and set which servers may take part in a community.
- Server: `/download` also hands out `update.json` and `update.json.sig` from the downloads folder, from which the desktop app updates itself.
- Server: `ADMIN_USERNAME` and `ADMIN_DISPLAY_NAME` choose the first administrator's username and display name.
- Server: you need a passkey to sign in. An account without one is asked to add it first (`HARMONY_REQUIRE_PASSKEY=false` turns this off).
- Client library and web bindings: ask whether the account still needs a passkey, and get a link to add one.
- Server: an account without a passkey gets a one-time link to add one, also when its sign-in at Pocket ID has run out.
- Client library and a small new WebAssembly package (`harmony-push-wasm`): read what a push is about while the app is closed, with the keys already on the device and the same checks as in the app. It changes nothing on the device or the server, and says nothing where something is in doubt. Commits that the app has not seen yet are followed on the copy, so a new device in the conversation does not stop it.
- Server: when messages are held back because a push for the channel has just gone to the device, one more push follows at the end of the 30 seconds, by the rules as they are then, for what is neither deleted nor read meanwhile. So the last messages of a burst are told too. What waits is lost when the server restarts.

### Changed
- The WebAssembly modules are built for size with the `wasm` cargo profile (about half as big; the cryptography stays optimised for speed).
- Server: the web client's hashed files are sent as cacheable for good, its pages and service worker as `no-cache`; a hashed file that is not there is a 404.
- Client library: the start asks for the key package count and the device approvals at once.

### Security
- Client library and web bindings: unencrypted server addresses are refused (`http://` and `ws://`), unless the host is `localhost` or ends in `.localhost`; `127.0.0.1` and home network addresses need `https://` too. So are addresses with a user name or password. This also holds for addresses a server names and for redirects. **Anything that reached a server over plain HTTP by another name has to use `https://` or a `.localhost` name.**
- Server: requests to other servers no longer reach loopback, private, link-local, CGNAT or unique-local addresses. **A setup whose servers reach each other that way (one host, one home network, split DNS) needs `HARMONY_FEDERATION_ALLOW_PRIVATE_ADDRESSES=true`.**
- Server: requests to other servers and push notifications no longer use an HTTP proxy from the environment (`HTTPS_PROXY`), with a warning at the start. **A server that needs one has to set `HARMONY_FEDERATION_ALLOW_PRIVATE_ADDRESSES=true` (federation) and `HARMONY_CHAT_PUSH_ALLOW_LOCAL_ENDPOINTS=true` (push), which also drops the address check.**
- Server: withdrawn IdP keys stop being trusted; a replayed authorization code and an expired ID-Cert close the gateway connection; a session revoked while it identifies is not connected; stuck and oversized gateway connections are dropped; invalidation notices outlast a restart; a stranger's redirect confirmation no longer replaces a pending one; federation caches are bounded.
- Server: webhook tokens, invite codes and login-link tokens are left out of the log.
- Server: no presence after a ban, a join cannot overtake a ban, limits on refused messages, moderator alerts and reports, ownership passes to admitted members, and at most 6 MiB of device approvals (about 600) is kept per actor.
- Server: the web client is served with a Content-Security-Policy, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
- Web bindings: a group conversation can be given a name.
- Client library and web bindings: leave a community, list, block and unblock people, and count the other approved devices (for the question before logging out).
- Client library: a newcomer on a slow server or phone can write at once; the message waits up to about 12 seconds for the device to be in the group instead of failing after 2.
- Client library: a DM item that names a third server is shown as a message request; nothing connects there before the user accepts.

### Fixed
- Server: a new member's device, or that of an account that has just moved, joins the encryption groups by itself when no other member is connected. It waited up to some minutes for a member whose app was closed a moment ago, and messages failed meanwhile. A connected member is also asked before one that is gone.
- Client library and web bindings: reading a page of messages copied all keys of the device for every message, and kept every copy until the page was read. With many keys a phone was busy for seconds or ran out of memory; after that nothing more could be sent or read until the app was started again. The keys are copied once per write, and the page can be used while messages are read.
- Client library: a message is sent only once the key that it used is stored, and a send that cannot get at the keys for 20 seconds fails instead of waiting for ever.
- Client library: the key file is not written again when nothing in it has changed.
- Client library: the prompt to approve a new device comes back when that device asks again, and after a time without a connection. It was only shown at the app's start and at the sign-in itself.
- Server: a DM whose encryption group was not made is asked for again (on connect, on accept and by the sweep), instead of staying unusable for good.
- Server: a second message request for the same conversation takes the place of the first instead of showing up beside it, and accepting or ignoring one does the same to older duplicates.
- Client library: servers whose web address differs from their domain work: the app goes by the domain and finds it through `/.well-known/polyproto-core`, also for DM requests that name the web address.
- Server: a sign-in or confirmation whose return address the browser opens twice at once, as phones do, no longer ends with "This sign-in has expired".
- Client library: a message written while people come and go, or right after joining, waits up to 45 seconds for the conversation's keys instead of failing after about 12.
- Server: somebody who joins a community, or is let into a voice channel, now sees at once who is already in it, instead of only after reconnecting.
- Client library: a device added to a conversation while the server was busy, or the network was gone, tries again until it can read; it stayed at "Waiting for the keys" until the next connection.
- A reaction that could not be read when it arrived (just joined, or the key or a certificate
  still on its way) is shown once it can be, instead of only after the conversation is loaded
  again.
- Client library: a new member whose certificates of the others could not be fetched for more than about 8 seconds gets into the group by itself once their server answers again, instead of at the next connection.
- A server says its attachment limit in `ready` (`limits.attachment_bytes`), and the client keeps it per server (`ChatClient::limits`, `fileLimit` in wasm). The upload of an attachment is no longer cut by the request timeout, and a download stops at 256 MiB.
- Server: a device that signs out before it was added to its groups no longer delays the removal of other devices there by up to 40 seconds.
- Client library: opening a community of another server right after the start connects that server, instead of asking the home server and failing with "not found".
- Server: the answer to `focus` also names, as offline, the members who left since the device's session began, so someone who left while the community was not in view no longer shows as online.
- Client library and web bindings: the client holds the wished presence status (`ChatClientConfig::status`, the fourth argument of `ChatClient.start`), and sends it to every host after each `ready` and resume. The community focused is sent again the same way; apps need not do it.
- Server: a connection has no status until its first `presence.set`, so an invisible person is no longer shown as online while a device connects; the same holds after a resume, which now keeps the focus so that missed presence events are replayed. Bots count as online at once. **A client has to send `presence.set` after `ready` and after a resume, also for `online`.**
- Web bindings and core: a group (`create_group`, `createGroup`) is only made when everyone in it can be asked, and returns who could not be asked afterwards.
- Client: joining a group again while somebody else changes it is tried again instead of failing with a commit conflict; a send waits longer for a group that keeps changing; a voice channel that was just made can be joined before its group is there.
- Client library: a DM request key is taken only when its statement verifies and never deletes a published key; old encryption signing keys are deleted once unused for 90 days; the device approvals read and cached are bounded; accepting a message request also remembers the consent when the inbox is read meanwhile.
- Server: a forum post sent again after a lost answer is not posted twice; an inbox item whose host is no address is deleted.
- Server: on a server without its own identity provider, the passkey and one-time code addresses show a short page that says so, not a problem document.
- Client library: somebody added to a group DM on another server is told the server the group is on.
- Web client library: webhook messages carry the webhook's name; a refusal of the server is a sentence, with its `status` beside it; a store write that went in with an error is no longer taken for another tab's.
- Server: pending direct inbox items are capped like requests, each kind for itself, the host of an inbox item must be a domain with an optional port, and the protocol routes send `nosniff`.
- Client library: the space list is read once per pass over the inbox, accepting a request works when its item has just gone, and an answer without a text (such as a proxy's 502) is a sentence.

### Changed
- Client library: `ChatEvents::next_from_host` gives each event with the server it came from (`HostEvent`); in wasm every chat event has a `host`.
- Server: `GET /auth/passkeys` and `GET /auth/code/{code}` redirect a browser to the identity provider's passkey page and one-time sign-in. A web client could not find the provider itself (CORS), so "Add or rename passkeys" and pasting a code on the sign-in page did not work there. The request log leaves the code out.
- Client library: `login::passkeys_page` and `login::one_time_page` give these addresses; the apps open the passkey one instead of a login link, which now asks for a passkey. wasm `oneTimeLink` returns a string at once and no longer checks the host of a pasted link.
- Server: listing the encryption groups (`GET /mls/groups`, `ready`) and serving one no longer loads every member of the community to check the one who asks.

### Security
- Server: each person has 1 GiB of attachment storage (`HARMONY_CHAT_MAX_ATTACHMENT_STORAGE_BYTES`, `0` for no limit; `QUOTA_EXCEEDED`), and upload slots and public images are rate limited. A person may store 200 public images, not counting replaced ones. Once an hour the server looks for images nothing refers to, and deletes those unused for 30 days (migration 0248). An upload slot without content stops counting and is deleted after an hour.
- Server: a message keeps at most 100 edits (the first and the latest), and `GET /channels/{cid}/messages/{mid}/edits` is paged (`limit`, `after`, `next`).
- Server: the events kept for a gateway session to resume, and those waiting for a slow connection, are limited to 8 MiB (`HARMONY_GATEWAY_REPLAY_BUFFER_BYTES`; half of that waits for a slow connection, so that it can resume, and one large event such as `ready` still arrives), and sending an event no longer looks at every session once per recipient or copies it for each.
- Server: changing a member that changes nothing does nothing, a nickname no longer recomputes who sees which channel, member changes are rate limited (60 a minute, 600 with `MANAGE_ROLES`), and who sees the channels of a community is computed from one load of its members.
- Server: a change of channel overwrites may only change permissions the caller holds in the channel, and to deny one or take an allowance away the role or member must be below them (`ROLE_HIERARCHY`); the owner may do everything. A channel has at most 100 overwrites.
- Server: a timeout stays when a member leaves; joining again does not end it (migration 0247). The owner is never held by a timeout, and a lifted one does not come back when an account is moved again.
- Server: edits obey the thread's permission and lock, the host rules on attachments and the limit of a pending DM request; a timed-out member can neither start nor rename a thread, and renames are rate limited.
- Server: a change of channel or role permissions is carried through when the client goes away, scopes change together with the overwrites, and the sweep repairs what an error left.
- Server: a community's federation policy can no longer shut out its owner's server, and two edits of a community at once no longer undo each other.
- Web client library: the saved session and the encryption state could be stored empty, when the WebAssembly memory grew while a record was encrypted.
- Client library: a `FileStore` locks its file while it lives and writes, so that a second program cannot overwrite the encryption state of the first (`FileStore::IN_USE`).
- Web client library: a second browser tab can no longer overwrite the newer encryption state of the first. The engine record has a counter; a refused write stops the store and the app gets `storeTaken`. `ChatClient.close` now returns a promise that resolves once everything is stored.
- Web client library: signing out, or a session the server ended, deletes the session's keys from the browser.
- Client library: the keys of a session that the user did not sign out of go only after the server itself has said twice, at least 30 seconds apart, that the session is over (`EndCheck`, `SessionsClient::ask`; wasm `WebKeyStore.checkEnded` in place of `end`). The date of the certificate, a wrong clock or the error page of a proxy only make it ask. A session that was ended while the browser was closed is noticed at the next start.
- Client library: signing out takes at most some seconds, also when the server accepts the connection and does not answer.
- Encryption: a server at the limit of unused groups no longer stops a key import or sync, and notes of groups the device is not in any more make room for new ones.
- A server can pile up only so much on a device: IDs it names, waiting history requests and groups nothing was read in.
- The id of a new encryption group names its server, so another server cannot claim the group.
- Server: devices can revoke the keys of a device or backup key (`POST /me/approvals` takes signed revocations, §4.2.7). Storing one ends the sessions of those keys. One that takes nothing away, leaves the caller without approval or does not keep an earlier revocation (`STALE_APPROVALS`) is refused, all statements of a request are stored or none, and none may be dated more than 24 hours ahead.
- Server: whether approving a device needs a confirmation at the login page is decided by who signed it and by the server's own records, no longer by the `via` the caller writes. A script in the web client could approve a session of its own with `via: "recovery"`. A second backup key needs it too.
- Server: approvals of members from other servers are asked for again every 10 minutes and after one of their certificates was invalidated, not only until they are approved. Revocations seen once stay in force here even if their server leaves them out later. If it does not answer, nothing changes.
- Encryption: a personal group (the one that carries a user's keys to their other devices) is accepted only on the user's own home server, for the user, with only their own devices in it. Another server could offer a false one and get all history keys and the backup key. The keys are sent only while every member is an approved device of the user, and wait until then.
- Encryption: approvals are checked for every member when a device enters a group by a Welcome or on its own, not only for devices added later. A commit that adds a device without approval no longer makes the client join again with that device inside: it stays where it was, sends nothing in the group, reports `Event::DeviceRefused` (wasm: `deviceRefused`), and goes on by itself once the device is approved or removed.
- Encryption: nothing is encrypted for a channel (messages, edits, reactions, content rules, call keys) in a group that does not belong to it: the host, and the DM or the community and the scope computed from the permissions the channel shows, must match the group's own record. A host could name a community's group for a DM and so let every member of the community read it. `E2eeEngine::encrypt`, `react`, `media_secret` and `answer_history_request` require the expected group (`ChannelGroup`).
- Encryption: a request for history keys is answered only in the channel's own group, to a current member of it, and only with keys of groups of the same host and community or DM. A host could ask for a DM's keys in a community's group. Where each group belongs is kept with the keys, also in the backup and for new devices.
- Encryption: nothing is sent in a community's group while somebody is in it who is not a member of the community. The people in a group are compared with those the host named as members, and it is asked about the others; "not a member" holds the group (`HoldReason::NotMember`), after somebody left quietly for 10 seconds. `ChatClient::all_members` (wasm `allMembers`) gives the member list to show, with everybody who is in the encrypted groups.
- Server: a history request passes on only the groups the channel has or had; the others are `denied`.
- Client library: a server can no longer touch or take over what belongs to another server, the home server included: an event that names another server's community, channel, role, thread or encryption group in any ID field is ignored, entries of a snapshot likewise, and an API answer that does so is an error. The first server to name an ID keeps it; what is known from the encryption keys and the home server's space list counts from the start. Events about the account (`profile.update`, `spaces.update`, `status.update`, `device.*`) count from the home server only. Before, any server a user had joined could delete or change communities of other servers on screen, or draw messages for them to itself.
- Encryption: the migration of accounts from before device approval runs once, takes only devices that were there before the update, and never runs again after a root was seen; an answer without approvals counts as a rollback.
- Server: a device from before device approval leaves the encryption groups once its user has an approved device, and waits for approval like a new one.
- Server: fetches to servers this one knows take open places first, so the places kept for them are still there when strangers fill the rest.
- Server: `compose.yaml` and `.env.example` pass `HARMONY_TRUSTED_PROXY_HOPS` on (a value in `.env` had no effect); proxies connecting from 100.64.0.0/10 or a link-local IPv6 address count as private.
- Server: two administrators disabling or deleting each other at the same moment can no longer leave the server without one; a disabled administrator is refused on the admin routes.
- Server: a flood from many IPv6 networks can no longer easily stop all new sign-ins: the /64 networks of one /48 share a limit of 10 times that of one, and 500,000 sign-ins (not 10,000) may be open, the oldest above that removed once a minute.
- Server: a kicked, banned or departed member whose device is still in an encryption group can no longer commit to it or send application messages (which kept the removal and the new keys from ever happening), and is served nothing of the group apart from the commit that removes it.
- Server: a kick or ban voids the pending leases of the community, so the MLS removal, and the group of a new channel, are asked for at once instead of after the old lease runs out; a removed holder of a lease can no longer create the group with it.
- Server: two last administrators deleting their accounts (or dropping the role) at the same moment can no longer both pass the check and leave the server without one.
- Server: a removed member's unapproved device from before device approval no longer keeps its place in the encryption groups; it did, while approval was enforced, until the device was retired.
- Server: an old certificate can no longer replace a device's baseline token made with a newer one either; only sessions with a newer certificate hold an older one back.
- Server: a user who signed up at the identity provider with a name Harmony never gives out again is no longer stuck: the sign-in error (`error_description`) and the user list (`problem: "username_reserved"`) say why, and an administrator can change the username (`PATCH /admin/users/{id}`, step-up) of any user without an ID-Cert.
- Server: when a SCIM change is refused because of its new name (`409`), its other attributes are stored all the same, so a user disabled at the identity provider is still deactivated here.
- Server: the address limits take a `HARMONY_TRUSTED_PROXY_HOPS` setting (default 1) for chains of proxies, or 0 to ignore `X-Forwarded-For`; a private address, which may stand for all users, may start 1200 sign-ins or key trials in 5 minutes instead of 60, with one warning in the log. IPv6 clients count by their /64. At most 10,000 key trials are open on the server, the oldest making room (sign-ins: see above), and each rate limiter holds at most 50,000 keys.
- Server: blocking a server in a community now stops its members who are already in: they get no more events or notifications, are not shown as present, leave voice rooms, and their devices are removed from the encryption groups. They stay members, so lifting the block brings them back (`community.create` to those connected). `ready` and `GET /me/read-states` leave such a community out instead of failing.
- Server: moving a channel to another category needs `MANAGE_ROLES` as well when that changes its effective overwrites. `PUT .../channels/positions` treats channels the caller cannot see as unknown and needs `MANAGE_CHANNELS` in every channel it moves.
- Server: creating a webhook needs to view its channel; webhooks of hidden channels are left out of the list and events, and changing or deleting them answers `404`.
- Server: a key trial with an old certificate no longer gets a baseline token that replaces the device's session made with a newer one (after a key rotation). A certificate the actor's own signed notice invalidated gets no baseline token either, unless the notice moved a session in continuity mode to the baseline profile.
- Server: starting a sign-in (`GET /auth/authorize`) or a key trial (`GET /session/auth`) is limited to 60 per client address in 5 minutes (`429`). Once a minute the server deletes expired login attempts (with the identity provider's code verifier), key-trial challenges, unused sensitive-action challenges, authorization codes (used ones after a day) and dead sessions (never collected, or revoked or expired for 30 days with a later one of the same account).
- Server: an answer from another server is read only up to 1 MiB, also without a `Content-Length`; before, one could stream without limit. At most 4 fetches run at once to one domain (ports together) and 64 in total, 16 of them kept for servers this one already has dealings with, waiting up to 10 seconds for a place; a fetch that gets none answers `503` without counting against the other server. `POST /session/auth` and `POST /idcert/invalidate` are limited per client address like the other starts.
- Server: an attachment upload is checked (slot, caller) before its content is read, and streams to a temporary file in `chat_storage_dir/attachments/tmp/` with the announced size as the limit; downloads stream, seeking for `Range`. Temporary files a crash leaves are removed after an hour. An upload that cannot be written (a full disk) fails and leaves the slot open; it could be confirmed with the content lost.
- Server: the upload routes (data import, re-signing commit, RawR upload) check the caller before they read the body, and each stops at its own limit, counted after decompression; before, anyone could make the server hold hundreds of MiB per small request. `POST /import` refuses `Content-Encoding` (`415`), and an actor runs one import at a time (`429`). The RawR access route is back under the general body limit.
- Server: a renamed user's old name can no longer be taken by somebody else. A federation ID is fixed from the first ID-Cert on (a later rename at the identity provider only changes the SCIM `userName`), and no localpart that ever belonged to an account is given to another (`409`). Deleting an account deletes only that account's Pocket ID user. Pocket ID's "users may edit their own account" is turned off. On upgrade, names found in old sessions and certificates are reserved, and leftover sessions under a name another account holds are revoked, with their ID-Certs and chat devices (bundled Pocket ID only).
- Server: having the `ADMIN_EMAIL` address no longer makes a user administrator. The address appoints the first administrator once, whose Pocket ID user ID is stored (existing servers: at the first start, from the one user with the address, and nobody if none has it); after that only the ID or Pocket ID's administrator flag counts. A changed `ADMIN_EMAIL` appoints that user, or creates one. Nobody else can take the address through `PATCH /me` or the admin API (compared as Pocket ID stores it, in NFC). A stored administrator who no longer exists is reported in the log, and the last administrator cannot delete their account (`409`).
- Server: login links (own and another user's), changing an e-mail address, granting the administrator role and creating an administrator now need the step-up. Client library and wasm: `update_profile`, `login_link`, `update_user`, `set_user_admin` and `user_login_link` take a step-up prompt (wasm: `updateAccount`, `loginLink`, `adminUpdateUser`, `adminSetAdmin`, `adminUserLoginLink` take a `proof`).

### Added
- Server, client library and web bindings: signed profiles. The client signs its user's display name, bio, avatar and banner, and readers check that (`Profile::state`: verified, unsigned, invalid or unchecked), so a server can no longer change a profile unnoticed; an older copy than one already seen is shown as the newer one and marked `outdated`. `PUT /me/profile` takes the signed form. Profiles of existing accounts, older clients and bots stay usable and count as unsigned. **An app has to call `ownProfileShown` (`own_profile_shown`) when it draws the user's own profile: an existing profile is signed only once its user has seen it.** Values that a device signed that is revoked now are never signed for having been shown: they are in `Profile::to_confirm`, and the app asks the user and calls `confirmProfile` (`confirm_profile`).
- Server, client library and web bindings: a picture can be named with the hash of its bytes, in signed profiles and in personas; `downloadActorImage` fails with `WrongPicture` for other bytes. `uploadPicture` returns the picture as everybody gets it. `editProfile` changes several fields at once, and the event `profileUpdated` carries the user's own profile.
- Server: a page at `/download` offers the desktop app from the files the administrator puts in `<data folder>/downloads` (`HARMONY_DOWNLOADS_DIR`), with size, SHA-256 and install instructions; `/download/index.json` lists them for clients.
- Server: a community invite link pasted into a chat service shows a card with the community's name, description and picture. `HARMONY_INVITE_PREVIEWS=false` turns it off.
- Server: `HARMONY_VOICE_PUBLIC_IPS` takes host names beside IP addresses, looked up again while the server runs, so voice keeps working when a home connection gets a new address.
- Client library and wasm: joining or creating a community on another server writes it into the account's space list (and leaving takes it out), retried until it works. A server that does not answer is reported with its communities (`hostUnavailable`, `hostAvailable`, `unavailable_hosts`) and tried again. `connected`, `disconnected` and `ready` name their server.
- Server: TURN credentials for voice (V1d, harmony-voice §5.3): `GET /ice-servers` (10 per minute per session) and the join response carry a TURN REST credential (`username` `<expiry>:<random id>`, `credential` base64 HMAC-SHA1 with the shared secret, 1 hour by default, at most 24) when `HARMONY_VOICE_TURN_URLS` and `HARMONY_VOICE_TURN_SECRET` are set (`HARMONY_VOICE_TURN_TTL_SECS`); the list is empty otherwise. `scripts/turn-smoke.sh` checks a coturn configured as the spec asks (S-60, S-61). The federation dev stack publishes each server's media port (7882, 7883) and can take a TURN server (`FED_TURN_URLS`, `FED_TURN_SECRET`).
- Media encryption for voice (V1f, harmony-voice §6): new crate `harmony-sframe` (SFrame, RFC 9605, `AES_128_GCM_SHA256_128`, no I/O): sender base keys and KIDs from the room's MLS exporter secret, VP8/Opus clear prefixes as authenticated metadata, a per-sender counter, epoch switching (past epochs kept 10 s, at most 3; the old group's 10 s after a scope change; future epochs reported for catch-up, `FutureBuffer` for 500 ms), and the KID leaf checked against the track's source. Conformance cases C-1 to C-6 and the RFC 9605 vectors run native and on wasm (`wasm-bindgen-test`, Node). `ChatClient` hands the media engine the keys on joining and on every epoch of the scope or DM group (`PeerMedia::set_media_keys`, `voice_media_catch_up`; wasm `setMediaKeys`, `voiceMediaCatchUp`). New crate `harmony-sframe-wasm`: `SframeContext` for the web client's transform worker, a module of its own (`make wasm-pkg`, image `src/lib/wasm-sframe`).
- Client library and wasm API: voice (V1e). `ChatClient` joins and leaves voice rooms, keeps the voice state cache (`voice.ready`, `voice_state.*`, speaking, calls), does server mute/move/disconnect and the DM call routes, and drives the `rtc.*` signalling of the media engine behind the `PeerMedia` trait (perfect negotiation with the client polite, rollback, resume, ICE restart, msid rewrite). The wasm client exports it (`joinVoice`, `voiceRoom`, ...), the browser owns the `RTCPeerConnection`.
- Server: the harmony-voice media server (V1c), an SFU built on str0m: one UDP and one TCP port for all rooms (ICE-lite, passive ICE-TCP), Opus and simulcast VP8 only, forwarding without touching payloads, per-receiver layer choice from `rtc.subscribe` and the TWCC estimate with keyframe-only switches, mute/deafen/VIDEO enforcement, `voice.speaking` with the active speaker. Configured with `HARMONY_VOICE_MEDIA`, `HARMONY_VOICE_MEDIA_BIND`, `HARMONY_VOICE_MEDIA_PORT` (default 7882) and `HARMONY_VOICE_PUBLIC_IPS`; compose publishes the port.
- Server: harmony-voice v0.1 without media (V1b): `voice` channels (scope group like text), `CONNECT | SPEAK | VIDEO` for `@everyone` (new communities, and once for existing ones), in-memory voice state bound to the gateway connection, the HTTP routes of voice §7 (join, leave, self state, moderation with stored server mute and deafen, move, audit entries), the `harmony-voice` gateway channel (`voice.ready`, `voice_state.*`, `voice.disconnect`, `voice.speaking`) and `rtc.*` signalling routed to an `Sfu` trait. 30-second setup and gateway timeouts; permission loss disconnects within 5 s. Calls in DMs and TURN credentials come later. Gateway: several extensions can install hooks (`GatewayState::add_hooks`). `HARMONY_VOICE=false` turns it off.
- Build: one cargo cache volume for all checkouts (`harmony-cargo-target`), removed at 30 GB and rebuilt after a switch of checkout; no debug info or incremental builds in the containers. The server image scripts remove the nameless images of earlier builds, and the tests leave no anonymous volumes.

- harmony-wasm: `startDmAs`, a DM started as a persona carries it in the request; `commandsUpdated` event.
- Server: CORS (any origin, no credentials) for exactly the routes a browser needs to finish an account move on the old server: `GET` and `POST /session/auth` and `POST /redirect/confirm`.
- harmony-wasm: personas (list, create, edit, picture, delete, present in a community or DM, verify, renew), bots and their keys, the server administration (users, signup links, settings, login links), moving the account, and `sendCommand`, for the web client. `PersonasClient` and the bot calls of `AccountClient` now build for wasm32.
- harmony-wasm: thread and forum-post methods (list, start, post, send, update, delete, read state) and live thread events, for the web client.
- Chat spec split into `docs/spec/chat/`, one file per part; `harmony-chat.md` is the index.

- DM message requests (chat spec §3.3.1, §4.3.8, v0.2): a DM from someone new waits as a request
  (Accept, Ignore, Block, Block and report); the recipient's devices join the DM's MLS group only
  on accept; the first message is sealed to the recipient's hybrid (X-Wing) request key and shown
  as unverified; "who can message me" settings with a per-community toggle, enforced by the
  provider with rate limits; no read receipts while a DM is a request.
- Moderation (chat spec §2.12–2.15, v0.2): audit log with `VIEW_AUDIT_LOG`, per-channel slow mode,
  member timeouts, host auto-moderation on metadata (mentions, rate, attachments, new members),
  encrypted keyword rules enforced by members' apps, and a desktop moderation screen for reports,
  the audit log, rules and slow mode.
- Visible read receipts in DMs, group DMs and community channels (chat spec §2.10.1, v0.2), with a
  one-way opt-out (global and per DM): the `read.update` event and `GET /channels/{cid}/read-positions`.
- Profile pages and personas (chat spec §2.11, v0.2): bio, banner, community banners, account
  creation date, per-persona profiles with certificate expiry and re-issue, persona choice when
  joining, creating or opening a DM (`dm:<id>` scope), and nicknames before persona names.
- Markdown message formatting (chat spec §2.9.6, v0.2): the dependency-free `harmony-markdown`
  parser with 130 normative vectors, desktop rendering (spoilers, highlighted code blocks with a
  copy button, quotes, lists, headings, links with visible targets), Ctrl+B/I/E in the composer,
  plain-text previews, and WASM bindings for the web app.
- Project skeleton: Cargo workspace (`harmony-core`, `harmony-client`,
  `harmony-wasm`, `harmony-server`), SvelteKit web client, dev container,
  Makefile and REUSE-compliant licensing.
- `harmony-server` serves `GET /healthz`.
- Postgres support with embedded migrations, `GET /readyz`, static web client
  serving with single-page-app fallback, and a `healthcheck` subcommand.
- Server `Containerfile`, `compose.yaml` (server, PostgreSQL, Pocket ID),
  `.env.example` and an end-to-end `make smoke` test.
- `harmony-core`: federation IDs (`fid`, §3.1), session IDs (`session_id`, §3.2),
  polyproto Distinguished Names (`dn`, §3.3), extension namespaces (`namespace`,
  §3.5) and RFC 8785 JSON canonicalization with verification (`canonical_json`, §4.5).
- `docs/spec-notes.md`: ambiguities in the specification and how they are read.
- Server: typed configuration (env and TOML), structured logging with request IDs,
  problem+json error model, extension route layout, `/.well-known/polyproto-core`,
  capabilities registry and endpoint, zstd compression, body limit and timeout.
- `harmony-core`: Ed25519 identity keys (`keys`: generation from a caller RNG, PKCS#8/SPKI,
  strict verification), ID-CSR and ID-Cert (`certs`: issue, strict decode, chain verification,
  §4.1–4.4), `test-utils` fixtures and golden DER/PEM vectors.
- `harmony-core` gateway payload types, opcodes and close codes (§10.6, §10.7); server WebSocket
  gateway at `/.p2/core/v1/gateway` with heartbeats, service channels, guaranteed delivery, resume
  and new-session events (`HARMONY_GATEWAY_*` settings); `harmony-client` `GatewayClient` with
  automatic heartbeat, resume and exponential backoff.
- `harmony-core`: challenge strings and key trials (§4.6); message signing, verification and
  verification states, and cache validity information (§9.4, §9.5, §9.7.1).
- Server: SCIM 2.0 service provider (Users, Groups, discovery, filters, PATCH, ETag) and the
  `actors` account model; end-to-end smoke check of the Pocket ID → Harmony SCIM sync.
- Server: home-server identity key (file in a data volume, or from env) and self-signed ID-Cert,
  renewed automatically; `/.p2/core/v1/idcert/{server, actor/{fid}[/{session_id}], generate, renew}`
  with signed cache validity information (§9.7.1) and point-in-time lookup (§9.7.2);
  `IssuanceAuthorizer` seam; `NEW_SESSION` on initial issuance.
- `harmony-e2ee`: client-side MLS end-to-end encryption engine for the chat spec §4 (openmls 0.9):
  scope/DM/personal groups, history keys and shares, device sync, encrypted envelopes and
  attachments, vault with passkey-PRF wrapper; multi-device simulations and a 1k-member benchmark.
  `make build` also builds it for wasm32.
- Server: harmony-chat extension at `/.p2/harmony-chat/v0` (communities, channels, roles, members,
  invites, DMs, encrypted message storage, attachments, MLS delivery service, vault, reports) with
  `HARMONY_CHAT_*` and `HARMONY_ALLOW_INVITE_SIGNUPS` settings.
- Server: witnessed OIDC login for public clients (PKCE S256, loopback and web redirects), HSATs
  with hashed storage and session records, session listing and revocation, OIDC Back-Channel
  Logout, sensitive-action challenges, session-based ID-Cert issuance, and HSAT authentication for
  the gateway and chat. Deactivated actors cannot log in and lose their sessions.
- Client: `harmony-client::login` with `LoopbackLogin`, `PendingLogin` and `SessionsClient`.
- Smoke test: scripted login through Pocket ID.
- Server: federation: key trials and FSATs, HTTPS certificate fetching and caching, signed ID-Cert
  invalidation, server-wide (`HARMONY_FEDERATION_ALLOW`/`_BLOCK`) and per-community federation
  lists, periodic foreign-device re-checks; real ID-Cert store behind chat writes; key rotation and
  session revocation invalidate ID-Certs; `SERVER_KEY_CHANGE` broadcast and greeting on identify.
- `harmony-core`: `certificate_status`, signed Actor Certificate Invalidation, decimal serials.
- `harmony-client`: `federation` module and `tls` helper.
- Two-stack federation test setup (`make fed-up`, `make fed-down`, `make fed-smoke`) and
  `docs/federation-testing.md`.
- `harmony-client`: chat SDK (`ChatClient`, event stream, end-to-end encryption handled invisibly,
  file-backed key storage, multiple hosts with FSATs); gateway `send`; `wss://` trusts
  `HARMONY_EXTRA_CA_FILE`.
- Server: gateway service hooks; the chat extension wires subscriptions, commands and presence into
  the gateway.
- `harmony-client`: `HttpCertResolver`, `login::enroll`; welcomes and commits wait for
  certificates. Session records carry the `fid`. Chat housekeeping sweeps every 10 seconds.
- `docs/testing-guide.md`; `make desktop-smoke` and `make desktop-fed-smoke` (desktop backend
  across two servers).
- Post-quantum: chat MLS groups use the hybrid suite ML-KEM-768 + X25519 (0x004F, provisional
  codepoint) on openmls 0.10 (release candidate) with libcrux; native TLS (client HTTP, wss,
  federation, OIDC) uses rustls with aws-lc-rs and prefers X25519MLKEM768. The commit body limit is
  16 MiB because ML-KEM key material makes ratchet trees larger.
- Post-quantum: all signatures are hybrid Ed25519 + ML-DSA-87 (certificates, CSRs, key trials,
  messages, envelopes, cache validity, MLS credential) and are valid only if both parts verify.
  ID-Certs keep Ed25519 as subject key and signature and carry the ML-DSA key and signature in
  X.509 alternative-key extensions, so Ed25519-only polyproto peers can still read them. The MLS
  credential references the certificate by serial. Commit body limit 32 MiB; peer certificate
  responses 1 MiB. Existing Ed25519-only server and device keys are refused (no migration).
- `harmony_core::keys::verify_ed25519_only` for reading foreign Ed25519-only polyproto peers;
  `interop/polyproto-rs` test crate and `make interop` (29 tests against polyproto-rs 0.22.0-alpha.3).
- Server: host-side MLS validation of commits, key packages and stale-leaf reports with openmls
  (chat spec §4.4.4, §4.2.5); `DELETE /vault` requires the sensitive-action check; public images are
  re-encoded to WebP (at most 1024 px, metadata stripped); SCIM deactivation or deletion ends the
  actor's sessions at once and retires their chat devices, and known inactive logins are denied
  without the sync wait.
- Client: session ID-Certs renew automatically and the gateway reconnects with the current token.
- Sensitive actions (core §6.6.2): server route `auth/step-up` and a browser-based client flow; the
  desktop confirms signing out other devices and deleting the key backup.
- SDK and desktop: key backup with an optional recovery code (one-time nudge after 7 days), message
  reports, avatar and community icon upload.
- DMs with people on other servers: inbox items, `ChatClient::start_dm` and `all_dms`, FSAT
  connection to the DM host; chat spec §3.3 gains the inbox flow and a canonical-DM tie-break
  (smallest id wins).
- Services and discovery (core §7: register, delete, primary, discover; `harmony-chat` registered
  for actors on activation) and encrypted identity key backups (§9.8), with SDK support and a
  read-only services list in the desktop. `ChatClient::start_dm` finds the peer's chat provider by
  service discovery.
- Invite links can create an account: `/invite/<code>` offers "Create an account" through a
  single-use Pocket ID signup token (`HARMONY_ALLOW_INVITE_SIGNUPS=false` turns it off). Personal DM
  invite links (expiry, max uses, revoke) work across servers and for people without an account.
  Desktop: "Join with an invite" works signed out; "Invite to DM" in Settings → Account.
- Portability: the desktop opens files and links through the `open` crate, finds folders through
  `dirs`, uses the native keychains on macOS and Windows, and `make check` cross-checks the clients
  for Windows (`make check-windows`). See `docs/portability.md`.
- Extensions framework (core §13): registry with semver versions, yanking, dependencies and route
  mounting; chat and admin run on it. SDK: extension and capability discovery; the chat client
  refuses servers without a compatible `harmony-chat`.
- Personas (core §3.4, §8): persona IDs and references, secret-guarded persona data routes,
  hybrid-signed persona certificates, per-community personas in chat, SDK client and a Personas
  section in desktop Settings. `FED_IMAGE` override for parallel `fed-smoke` runs.
- Bots (core §6.9): automated actors with API keys, made and deleted by their owner with step-up,
  signing in to the gateway and chat like any device; Settings → Bots in the desktop.
- Device authorization flow (core §6.10): a new device shows a code and QR code, a signed-in device
  approves it in Settings → Approve a sign-in; "Sign in with another device" on the sign-in screen.
- Device approval (chat §4.2.7): a new device gets no message keys until an existing device
  approves it after comparing a 6-digit code (commit-reveal), a new-device link proves itself with a
  secret in the URL fragment the server never sees, or the recovery code approves it; "start fresh"
  needs step-up. Server sign-in labels are informational only.
- Every new sign-in is shown on all of the user's devices with "This wasn't me"; Pocket ID emails a
  notice when SMTP is set up. Login links made by administrators are recorded and shown in
  Settings, Sessions.
- Deleting an account also deletes its Pocket ID user; owned communities pass to the oldest admin,
  else the oldest member (deleted if empty). A foreign redirect's Location uses the target's
  published API base. Desktop: "Move my account" and "Finish a move" in Settings, Account.
- Chat: a channel's encryption group is requested again when a device connects (a lost
  `mls.group_needed` left the channel without a group).
- Servers may be named with a port (core §3.1, e.g. `a.localhost:8443`), end to end: FIDs, ID-Certs
  (`dc` carries the domain only), key trials, FSATs, certificate caches, invites, DMs, migration and
  the desktop. `scripts/fed.sh` runs the two-server stack without port 443 (`FED_HTTPS_PORT=8443`).
- Continuity (core §11): home-server outages put sessions in restricted, availability or baseline
  mode with opcode 13 notices; degraded messages are marked and resolved automatically once the
  home server returns; the desktop shows a calm status banner.
- Migrations (core §12): redirects (307/308), re-signing with grants and limits, RawR resources,
  data export, import and account deletion, SDK `MigrationClient`; chat memberships move after a
  redirect and chat data is erased on deletion. Desktop: "Export my data" and "Delete my account"
  with step-up.
- Harmony chat extension specification v0.1.0 draft (`docs/spec/harmony-chat.md`).
- Server: automatic Pocket ID setup on start (OIDC client `harmony`, SCIM provider,
  invite-only signups, email login codes, first-admin setup link).
- Compose: new required `POCKET_ID_API_KEY`; harmony waits for a healthy Pocket ID;
  `HARMONY_OIDC_DISCOVERY_URL` is wired. New options `HARMONY_POCKET_ID_URL`,
  `HARMONY_POCKET_ID_API_KEY`, `HARMONY_POCKET_ID_PUBLIC_URL`, `HARMONY_INTERNAL_URL`, `ADMIN_EMAIL`.

### Fixed
- Server: a channel no longer loses its new encryption group, or gets the scope back it had before it was made private, when a device joins at the same moment.
- Server: when a category's permissions change, the channels that inherit them are announced too (`channel.update`); their clients kept the old encryption group until a message was refused.
- Messages stayed unreadable for 40 s, or were not sent at all, when the device that adds a new member restarted (a page reload) right after somebody joined. Server: a device that connects gets the leases it still holds again; a commit, a new group and MLS messages are delivered also when the sender's connection is gone by then. Client library: a commit, join, group or MLS message is stored before it is posted, and a Welcome before it is deleted at the server; a commit whose answer was lost is merged from the server's log instead of joining the group again; a message sent with a state older than the device's last commit goes out after the group was joined again, where `send_message` failed with `OwnCommitMismatch`.
- Client library: a server timeout (408) no longer counts as a refusal, so a commit or a new group the server stored all the same is kept; a commit that never reached the server is posted again while its lease is live; an application message is deleted at the server only once what it carried is stored; a write of the key storage that takes over 10 s counts as failed, and a Welcome whose group cannot be stored is still read (it stays at the server).
- Web client store (harmony-wasm): a write counts only once its IndexedDB transaction is committed, not when the request succeeded.
- Server: after a lease ran out, the devices that let one expire are asked last (migration 0243), so one that never commits no longer holds up every change of a group.
- Client library: a kicked member who is let in again can read without reconnecting. The Welcome replaces the old group once it passed every check; one that fails changes nothing.
- Client library and wasm: a private key is stored before its public part is published. A web page reloaded right after the first sign-in could lose the DM request key, so message requests showed no text.
- Server: the lease to reconcile a group is no longer given to a device the group is to lose, which left a removed member in it until the lease ran out.

- Flaky `login::stepup` test: the TLS crypto provider is installed first.
- `POST /dms` is atomic per pair (unique pair key), so concurrent creation yields one `dm`.
- The signed-in user shows as online in their own member lists and follows their own status
  changes (`presence.update` reaches the actor's own devices; `ready` includes the caller).
- Renewing an ID-Cert extends the session; before, sessions ended at the first cert's expiry.
- Flaky `chat_mls` tests caused by sweeps over the shared test database.
- Members show online after creating or joining a community: focusing a community sends its
  presence.
- A device can join a group by welcome even when another member's session has ended; this caused
  "cannot be read yet" and "not sent: timed out" for joiners.
- Ending a session (logout, back-channel logout, revoke, failed foreign cert re-check) retires its
  chat device: its gateway connection closes and an online member removes it from its groups at
  once. Reconcile leases go only to devices that have joined the group.
- The desktop keys directory is created with mode 0700 (an existing one is tightened).
- A user created in the bundled Pocket ID can sign in at once: a login with no actor triggers a
  rate-limited SCIM sync. The bootstrap syncs after creating the admin. Pocket ID's static API user
  is acknowledged but never becomes an actor. Actors turn active on their first ID-Cert.
- An accepted MLS commit voids the group's other pending reconcile leases, so a stale lease no
  longer blocks the group for 30 seconds.
- SCIM `meta.lastModified` is reported in whole seconds, so Pocket ID no longer drops a user
  update made in the same second as creation (disabled users now deactivate reliably).
- Container image build with the harmony-desktop crate in the workspace.

### Fixed

- Server: an account signed in on more than one device can be moved: the key of the asking device is enough right after you confirmed with your passkey.
- Client library: a status with a community emoji is saved on every host: one that does not know the emoji gets it without, with `:name:` as the text if there is none. Its own status and others' keep showing the emoji, presences say which host it is from, and a client that connects later does not overwrite it.
- Client library: `MessageDraft::client_ref` names a message, so that sending it again after a lost answer does not post it twice; `Message::client_ref` and the wasm `ChatMessage.client_ref` give the name back.
- Client library: a gateway event this version cannot read is passed over instead of causing reconnects for ever, and a subscription made while offline is sent after a resume. Connecting that hangs is given up.
- Client library: many waiting messages and commits no longer cause many requests for keys, and no longer hold up later messages.
- Client library: a server that does not answer is given up (10 s to connect, 60 s for a request for data), and no longer blocks events, the inbox or other servers. A DM in the inbox is only followed to the sender's server or a server already in the space list.
- Client library: an edit whose key or epoch arrives late is read and reported (`MessageUpdated`) once it can be; the message kept its old text until a reload.
