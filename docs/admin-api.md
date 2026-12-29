# Administration and account API (`harmony-admin`)

Harmony's own extension, not a polyproto one. It lets a signed-in user look after their own
sign-in methods, and lets server administrators look after the people of the server. The server
proxies the Pocket ID admin API with the API key it already holds (`HARMONY_POCKET_ID_API_KEY`),
so clients never see that key or Pocket ID's admin API.

- Base path: `/.p2/harmony-admin/v0`. The extension is listed in the capabilities response of
  core §5.7 under the service `harmony-admin`, with every route below.
- Auth: an HSAT of the home server, `Authorization: Bearer <hsat>`. Foreign (FSAT) callers get 401.
- Errors: the usual `{ "error": { "code", "message", ... } }`. 401 without a token, 403 where a
  route needs an administrator, 400 for invalid fields (`details.field`), 404 for unknown objects,
  429 when links are made too fast, 502 when Pocket ID cannot be reached.
- Pocket ID is the source of truth. Changes are made there; Harmony learns of them through SCIM as
  before, and every change asks Pocket ID to sync at once. Users whose account is disabled or
  deleted lose their Harmony sessions immediately (and their gateway connections).

## Who is an administrator

A server administrator is any user Pocket ID marks as an administrator (for example through an
admin group), or the one appointed through `ADMIN_EMAIL`: the server creates that user on the first
run and stores their user ID. Each address is handled once, at a start: on a server set up before
this the one user who has it is stored (nobody, if none has it), and after `ADMIN_EMAIL` was
changed the user who has the new address, who is created if there is none (the sign-in link is in
the log, as on the first run). The address itself gives no rights; `POST /admin/users`,
`PATCH /me` and `PATCH /admin/users/{id}` answer 409 `conflict` when somebody else would take it.
`DELETE /account` answers 409 `conflict` to the last administrator. The check is made against Pocket ID on
every request, so a change of rights applies at once. Everybody else gets 403 on `/admin/...`
and on nothing else.

## Sensitive actions

Routes marked "step-up" are sensitive actions of core §6.6 (all that give lasting access to an account or to the administration are, so that a stolen session token is not enough). The first request answers 401 with a
challenge; the client has the user confirm at the identity provider (a browser, with their
passkey), then repeats the request with the proof in `X-P2-Sensitive-Solution`. The admin check
comes first, so a non-admin never gets a challenge. `harmony-client` does this in
`login::AccountClient` through a `StepUpPrompt`.

## Own account (every signed-in user)

| Route | Meaning |
|---|---|
| `GET /me` | `{ user, is_admin, passkeys: [{ id, name, created_at }] }` |
| `PATCH /me` | `{ display_name?, email? }` Changes the own name and email. The username stays. Step-up when `email` is a new address. |
| `POST /me/login-link` | Step-up. `{ minutes? }` (1 to 1440, default 15). `{ url, token, expires_at }`: a one-time link that signs in at the identity provider, for a new device (the app shows it as a QR code). Rate limited. Passkeys are added and renamed without one, see `GET /auth/passkeys` below. |
| `DELETE /me/login-link/{token}` | Cancels a link made above by using the token up (Pocket ID cannot delete one). `204`, also for a token that is already used or expired. Rate limited. |
| `GET /me/passkeys` | `{ passkeys: [...], required }`. `required`: the server wants the caller to have a passkey (`HARMONY_REQUIRE_PASSKEY` and a sign-in through the bundled Pocket ID). Older servers leave it out, which means `false`. |
| `POST /me/passkey-link` | `{ url }`: a link that signs the caller in at Pocket ID, once and within a minute, so that an account without a passkey can add one. No step-up. Refused with 409 once there is a passkey, 403 for an administrator, 503 when Pocket ID cannot say, and `not_configured` without `HARMONY_REQUIRE_PASSKEY` or a sign-in through the bundled Pocket ID. Rate limited. |
| `DELETE /me/passkeys/{id}` | Step-up. Refused with 400 for the last passkey. |
| `GET /auth/passkeys` | No token: a browser opens it. `302` to the identity provider's page for adding and renaming passkeys, which Pocket ID's admin API cannot do on a user's behalf. `404` without a bundled Pocket ID. |
| `GET /auth/code/{code}` | No token. `302` to Pocket ID's `/lc/{code}`, which signs in with a one-time code; `404` for anything that does not have the form of a code. Harmony's request log leaves the code out. A reverse proxy that logs request paths records it: turn that off for this path, or keep those logs as private as sign-in links. |

## Own bots (every signed-in person, not bots)

Automated actors of core §6.9; see [spec-notes.md](spec-notes.md). Routes marked "step-up" are
sensitive actions. Another person's bot answers 404 before any challenge.

| Route | Meaning |
|---|---|
| `GET /me/bots` | `{ bots: [{ id, username, fid, name, created_at, keys: [{ id, name, hint, created_at, last_used_at }] }] }` |
| `POST /me/bots` | Step-up. `{ username, name? }` makes the account and its first key. 201 `{ bot, secret }`; `secret` (`bsat_...`) is shown only now. 409 if the username is taken (also by a deleted bot) or 25 bots exist, 422 for a bad username. |
| `DELETE /me/bots/{id}` | Step-up. Deletes the bot, revokes its keys and ends its sessions. 204. |
| `POST /me/bots/{id}/keys` | Step-up. `{ name? }`. 201 `{ key, secret }`. 409 at 10 keys. |
| `DELETE /me/bots/{id}/keys/{key}` | Step-up. Revokes the key and ends the sessions it made. 204. |

A bot trades its key for a session with `POST /.p2/core/v1/bot/token` (core, not this extension).

## Administration (server administrators)

| Route | Meaning |
|---|---|
| `GET /admin/users?search&page&limit` | `{ users, total, page, pages }`. Each user has `id, username, display_name, email, is_admin, admin_by_config, disabled, last_seen_at` (from Harmony's sessions), and `problem: "username_reserved"` when the user has no Harmony account and cannot get one because the name is or was another's. |
| `POST /admin/users` | `{ username, email, display_name, is_admin? }` creates the user. 201 with the user. Step-up when `is_admin` is true. |
| `GET /admin/users/{id}` | `{ user, passkeys, sessions }` (the Harmony sessions, as in core §6.7 records). |
| `PATCH /admin/users/{id}` | `{ username?, display_name?, email? }` Step-up when `email` is a new address or `username` a new name. A new `username` follows the rules for a new user (409 `conflict` if it is or was in use) and is possible only while the user has no ID-Cert (409 afterwards). |
| `DELETE /admin/users/{id}` | Step-up. Deletes the user at Pocket ID and ends their sessions. Not yourself. |
| `POST /admin/users/{id}/disable` | Step-up. Disables the account and ends their sessions. Not yourself. Disabling and deleting are done one at a time, and the caller is checked again just before: of two administrators doing it to each other at once, the second gets 403. |
| `POST /admin/users/{id}/enable` | Enables it again. |
| `PUT /admin/users/{id}/admin` | `{ admin: bool }` Grants or removes the server administrator flag at Pocket ID; returns the user. 409 `conflict` when it would remove the last administrator. The administrator appointed through `ADMIN_EMAIL` stays one whatever the flag (`admin_by_config: true`). Effective at once: chat asks Pocket ID on every check, nothing is cached. Step-up to grant. |
| `POST /admin/users/{id}/login-link` | Step-up. `{ minutes? }` A one-time login link for the user, for example after they lost their passkey. Rate limited. |
| `DELETE /admin/users/{id}/passkeys/{passkey}` | Step-up. |
| `DELETE /admin/users/{id}/sessions` | Step-up. Ends every Harmony session of the user: `{ revoked }`. |
| `DELETE /admin/users/{id}/sessions/{session}` | Step-up. Ends one. |
| `GET /admin/signup-links` | `{ links: [{ id, url, expires_at, usage_limit, usage_count }] }` |
| `POST /admin/signup-links` | `{ hours, uses }` (1 to 720, 1 to 100). 201. The link is `{pocket id}/st/{token}`. Rate limited. |
| `DELETE /admin/signup-links/{id}` | 204. |
| `GET /admin/settings` | `{ community_creation, allow_signups, email_login_codes, smtp_configured }` |
| `PATCH /admin/settings` | `{ community_creation?: { local?, foreign?, foreign_allow? }, allow_signups?, email_login_codes? }` |
| `GET /admin/servers?search&page&limit` | `{ servers, total, page, pages }`: the other servers seen or blocked, see below. |
| `PUT /admin/servers/{domain}` | Step-up. `{ subdomains?: true, note? }` Blocks the server, or changes its block; returns its entry. 422 for this server itself or what is no domain name. |
| `DELETE /admin/servers/{domain}` | Step-up. Lifts an administrator's block. 204; 404 if there is none; 409 if only the configuration blocks it. |
| `GET /admin/reports?status&kind&domain&page&limit` | `{ reports, total, open, page, pages }`: the report inbox, see below. |
| `GET /admin/reports/{kind}/{id}` | One report with the reported messages. 404 if there is none. |
| `PATCH /admin/reports/{kind}/{id}` | `{ status: "resolved"\|"dismissed"\|"open", note? }` Returns the opened report. No `note` keeps the one there is, `""` removes it. |
| `GET /admin/communities?search&page&limit` | `{ communities, total, page, pages }`: each `{ id, name, owner, members, reports, created_at, closed?: { by, at, note } }`. `search` matches names; most reports first, then members. |
| `PUT /admin/communities/{id}/closed` | Step-up. `{ note? }` Closes the community, or changes the note on a closed one; returns its entry. |
| `DELETE /admin/communities/{id}/closed` | Step-up. Opens it again. 204; 409 if its owner's account was deleted and nobody else is in it. |
| `DELETE /admin/communities/{id}` | Step-up. Deletes a closed community for good, as its owner's delete does. 204; 409 if it is not closed. |

`allow_signups` is `disabled` or `withToken`. `community_creation` is the policy of harmony-chat
§3.1: `local` is `everyone` or `admins`, `foreign` is `nobody`, `allowlist` or `everyone`, and
`foreign_allow` lists the domains `allowlist` admits. It is stored in the database and wins over
the `HARMONY_COMMUNITY_CREATION_*` configuration ([configuration.md](configuration.md)).

### Other servers

```json
{ "domain": "evil.example", "people": 12, "members": 3, "reports": 2,
  "last_seen_at": 1798500000, "blocked": "admin", "subdomains": true,
  "covered_by": "evil.example", "note": "spam", "by": "boss@chat.example.org", "at": 1798500100 }
```

`domain` is without port: all ports of a domain are one entry. `people` counts its actors this
server holds anything of, `members` those of them who are in a community here, `reports` the
message, message request and server reports about them. `last_seen_at` (UNIX seconds, or null) comes from
their sessions, devices and requests. `blocked` is `no`, `config` (by
`HARMONY_FEDERATION_BLOCK` or `HARMONY_FEDERATION_ALLOW`, which only the configuration changes)
or `admin`. `subdomains`, `note`, `by` and `at` belong to the administrator's block on
`covered_by`, which is this domain or one above it: that is the one to delete. Blocked servers
never seen are listed too. The list is ordered by reports, then people.

A port in `{domain}` is cut off. With `subdomains` (the default) the block covers everything
below the domain. A block works at once: connections and sessions of the server's people end,
they are out of calls, nothing is pushed to them, their waiting message requests are deleted,
their webhooks and invite links stop working, no new DMs can be made with them, and their devices
leave the encryption groups, so that new messages cannot be read by them. Memberships, DMs and
history stay, and after unblocking they can sign in again (a device is let back into its groups
when it does); what was deleted does not come back. A DM here that only waits for an answer to
people of the server is deleted.

A block does not take back what that server's people have already received, does not remove what
they have posted here, and does not stop the people of this server from connecting to it.

### Reports

```json
{ "id": "01J...", "kind": "message", "reason": "spam", "created_at": 1798500000,
  "reporter": "ann@chat.example.org", "author": "bad@evil.example", "domain": "evil.example",
  "community": { "id": "01J...", "name": "Club" }, "status": "open", "moderators": "resolved" }
```

`kind` is `message`, `request` (a reported message request) or `server`. `reason` is null for a
request, `author` for a server. `domain` is the author's server or the reported one, without
port. `community` and `moderators` (what the community's moderators made of it: `open`,
`resolved` or `dismissed`) are only there for messages in a community. `status` is the
administrator's own (`open`, `resolved` or `dismissed`) and does not change the moderators'.
The list is newest first and holds no message text. `status=closed` asks for resolved and
dismissed ones, `open` in the answer counts all open reports. Reports filed by auto-moderation
are left out.

An opened report adds `comment` (the reporter's), `note`, `by` and `at` (the administrator's),
`messages: [{ author, at, text, attachments }]` (read from the evidence; `attachments` is a
count) and `sealed`, which is true for a request: it is sealed to its recipient and there is
nothing to read. The server tells who reported to administrators and, for a message in a
community, to the community's moderators, who see the report with its reporter.

Deleting a community keeps its reports here (auto-moderation's go with it), with the
administrator's status and note. Their `community` is then `{ id, name, deleted: true }`, with the
name it had; `deleted` is left out otherwise. A report is filed with `automod_rule` only from a member
with `MODERATE_REPORTS`; from anyone else, and in a DM, it is an ordinary report.

People of this server report another server with harmony-chat's
`POST /server-reports { domain, reason, comment? }` (201
`{ id, domain, reason, comment, created_at }`, `created_at` in milliseconds). Reasons are those
of other reports, and so is the limit. A second report of the same domain by the same person
replaces the open one. Bots, people of other servers and this server's own domain are refused.

### Closed communities

Nobody is served anything of a closed community, its owner included, as for a member whose
server the community's policy excludes: routes answer 403 (`MISSING_PERMISSION`, `CLOSED`) or
404, calls end, there are no events, pushes, webhooks, invite links or previews, and its icon,
banner, emoji and stickers are not handed out. Memberships and messages stay. Members get
`community.remove` with `reason: "closed"`, and `community.create` when it opens again. What a
client already has, it keeps, and what was already queued for a device (MLS application messages)
is still delivered. Closing a closed community again repeats the clean-up, `community.remove`
included. A client keeps a closed community of another server in its space list, so that it comes
back when it opens. Members can still leave, the owner excepted (who can neither leave nor delete it), and a closed community counts towards nobody's limit
on communities. Deleting an account does not delete a closed community: left with nobody, it stays
closed without an owner until an administrator deletes it.

Link creation (login links and signup links) is limited to 10 per minute per signed-in user.

## Pocket ID endpoints used

All with `X-API-KEY`, verified against Pocket ID v2.19:

| Purpose | Pocket ID |
|---|---|
| list, read users | `GET /api/users`, `GET /api/users/{id}` |
| create, edit, delete | `POST /api/users`, `PUT /api/users/{id}` (the server reads the user, merges the change and sends the whole object), `DELETE /api/users/{id}` |
| one-time login link | `POST /api/users/{id}/one-time-access-token` (link: `{public url}/lc/{token}`) |
| passkeys | `GET /api/users/{id}/webauthn-credentials`, `DELETE /api/users/{id}/webauthn-credentials/{id}` (rename is not possible with an API key) |
| signup links | `GET`, `POST /api/signup-tokens`, `DELETE /api/signup-tokens/{id}` |
| settings | `GET /api/application-configuration/all`, `PUT /api/application-configuration` |
| sync after a change | `POST /api/scim/service-provider/{id}/sync` |

The startup setup of the identity provider (architecture.md) sets `allowUserSignups` to
`withToken`. An administrator's change of `allow_signups` therefore lasts until the next restart
of the server.
