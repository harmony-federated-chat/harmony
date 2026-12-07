# Trying Harmony yourself

> **Repository split.** The desktop app is built from the harmony-desktop repository (`make desktop` there, with this repository checked out next to it); the web client comes from harmony-web. Commands below that mention `make desktop`, `dist/harmony-desktop` or `make desktop-fed-smoke` run in harmony-desktop.

This guide takes you from nothing to two people chatting end to end encrypted in the desktop
app, first on one server, then across two. It uses `podman compose`; `docker compose` works the
same. Everything runs on your machine.

## 1. Start one server

```sh
cp .env.example .env
# fill in the three REQUIRED values:
sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 24)|" .env
sed -i "s|^POCKET_ID_ENCRYPTION_KEY=.*|POCKET_ID_ENCRYPTION_KEY=$(openssl rand -base64 32)|" .env
sed -i "s|^POCKET_ID_API_KEY=.*|POCKET_ID_API_KEY=$(openssl rand -hex 32)|" .env
# the email of the first administrator:
sed -i "s|^ADMIN_EMAIL=.*|ADMIN_EMAIL=you@example.org|" .env
podman compose up -d --build
```

Harmony is then at `http://localhost:8080` and its login service, Pocket ID, at
`http://localhost:1411`. Plain HTTP is fine here: `localhost` counts as a secure context, so
passkeys work in the browser. The server's domain is `localhost`, so accounts look like
`alice@localhost`.

## 2. Create the first admin and a second user

1. Get the one-time setup link: `podman compose logs harmony | grep "ADMIN SETUP"`.
2. Open it in your browser and register a passkey. You are now the Pocket ID administrator.
3. In Pocket ID (`http://localhost:1411`), open Users and add a second user, for example `bob`
   (set a username and an email). Choose "Send/show signup link" for him and register a passkey
   for him in a private window. Harmony learns about users from Pocket ID within a minute, so
   wait a moment before the first login.

Usernames become the first part of the account name (`bob@localhost`).

## 3. Build and run the desktop app

```sh
make desktop                      # builds dist/harmony-desktop in the dev container
dist/harmony-desktop --profile alice
```

Start a second instance for the second user at the same time:
`dist/harmony-desktop --profile bob`. A profile keeps its own session under
`~/.local/share/harmony-desktop/<profile>/` (files readable by you only).

The sign-in screen shows the server address. The default is `http://localhost:8080`; change it
there, or start with `--server URL` or `HARMONY_SERVER=URL`. Press **Sign in**, your browser
opens Pocket ID, you use your passkey, and the app continues by itself. If no browser opens,
the address is printed in the terminal.

## 4. Chat

- Create a community with the **+** in the left rail. It gets a `general` channel.
- Open the community's invite button, copy the link (`http://localhost:8080/invite/...`) and, in
  the second instance, choose **+**, **Join with an invite**, and paste it.
- Write in `general`. Edit, delete, reply and react from a message's hover toolbar. Drop a file
  onto the window to attach it. Start a direct message from a member's name. Typing, presence and
  unread badges work as in any chat.
- Emoji, also in reactions, show in colour. Hover a reaction to see who reacted; yours has an
  accent border. Type `@` and a name to mention a member (Tab or Enter picks the suggestion, or
  click it): the mention is highlighted for everyone and raises the badge of the mentioned
  member. `@everyone` mentions the whole community.
- Pictures show as thumbnails; click one to see it full size. Other files have **Save** (into
  your Downloads folder) and, once saved, **Open**. A message can have 10 files of up to 25 MB.
- If you leave or are removed from a community, it disappears from the left rail at once.
- Encryption is invisible. You never type a key or verify anything. The only trace is a notice
  on a message that cannot be read yet ("waiting for the keys") or whose sender could not be
  verified. That should not happen in normal use.
- Settings has your sessions; revoking one signs that device out. **Sign out** revokes the
  session and deletes its local keys.

If a session ends (revoked, expired), the app returns to the sign-in screen with a message.

### Invite links and new people

An invite link also works for people without an account. Open `http://localhost:8080/invite/<code>`
in a browser: the page shows what the invite is for and, if the server allows it, a **Create an
account** button. It sends you to Pocket ID's signup page (a single-use token that expires after
15 minutes), where you choose a username and email and register a passkey. Then go back to the app
and sign in; the invite is accepted by the first sign-in.

In the desktop app you can do this while signed out: on the sign-in screen choose **Join with an
invite**, paste the link, and then **Create an account** (opens the browser) and **Sign in and join**.

The administrator switches this off with `HARMONY_ALLOW_INVITE_SIGNUPS=false` in `.env` (default
`true`; also in `docs/configuration.md`). With it off the page has no account button, the server
refuses the signup, and only people with an account can use invites. Pending signup tokens count
against an invite's maximum number of uses until they expire.

**Personal DM links.** In Settings, My account, **Invite to DM** makes a link that opens a DM with
you (7 days by default, revocable in the same list). Pasting one under **+**, **Join with an
invite** opens the chat; it also works across servers and for people who sign up through it.
Someone you blocked cannot use it.

## 5. Two servers (federation)

```sh
make fed-up       # a.localhost and b.localhost, each with its own Pocket ID
```

By default the servers are `https://a.localhost` and `https://b.localhost` on host port **443**.
Rootless Podman may refuse that port. **Without changing any sysctl**, name the servers with another
port (core §3.1 allows a port in a server's name), and give the two Pocket IDs ports of their own
(the live stack of `make up` already uses 1411):

```sh
FED_HTTPS_PORT=8443 POCKET_ID_A_PORT=1421 POCKET_ID_B_PORT=1422 make fed-up
```

The servers are then `a.localhost:8443` and `b.localhost:8443`, the accounts are
`alice@a.localhost:8443` and `bob@b.localhost:8443`, and the sign-in pages are
`https://a.localhost:8443/...`. Use that address wherever this section says `https://a.localhost`
(`--server https://a.localhost:8443`, invite links, the Pocket ID `http://localhost:1421` and
`1422`). Nothing else has to be set in the app. (Alternatively allow port 443 once with
`sudo sysctl net.ipv4.ip_unprivileged_port_start=443`.) `*.localhost` resolves to 127.0.0.1 on its
own. `make desktop-fed-smoke` and `make fed-smoke` run this way on spare ports.

Each server has its own Pocket ID, on plain HTTP: `http://localhost:1411` for A and
`http://localhost:1412` for B (`POCKET_ID_A_PORT` / `POCKET_ID_B_PORT`). Set both up as in step 2 (`scripts/fed.sh logs | grep 'ADMIN SETUP'`
prints one setup link per server) and create one user on each, for example `alice` on A and `bob`
on B.

Trust the test CA (`.fed/ca.pem`) in two places:

- **The app:** `export HARMONY_EXTRA_CA_FILE=$PWD/.fed/ca.pem` before starting it. It covers the
  HTTPS requests and the live `wss://` connection.
- **Your browser.** The sign-in starts at `https://a.localhost/...`, a page served with a
  certificate from that CA, and only then continues to Pocket ID on plain `http://localhost`.
  Without the CA in the browser you get a certificate warning there. Import it as in
  `docs/federation-testing.md` (Firefox: Authorities, Import; Chromium: `certutil` on
  `~/.pki/nssdb`). In Firefox you can instead open `https://a.localhost:8443` and
  `https://b.localhost:8443` once each and accept the certificate exception (Advanced, Accept the
  Risk and Continue); each server needs its own exception.

Then start one app per profile, each on its own server:

```sh
dist/harmony-desktop --profile alice --server https://a.localhost      # :8443 on the no-sysctl path
dist/harmony-desktop --profile bob   --server https://b.localhost
```

Alice creates a community, copies its invite link (`https://a.localhost/invite/...`) and Bob joins
from B by pasting it. Bob's app signs in to A with a foreign token (the key trial of the spec) and
chats there. After a restart of Bob's app the community is back on its own. Tested by
`make desktop-fed-smoke`.

## Known limitations

- **A malicious community host can add members to a community's encrypted group.** The host
  orders the group's changes; members cannot yet veto them.
- **A malicious home server can mint sessions for its accounts.** That is inherent to the
  protocol: the home server issues the ID-Certs.
- **The key store is encrypted only when a system keychain is available.** The session and the
  encryption keys in the profile directory are encrypted with a key held in the Secret Service
  (KWallet, GNOME Keyring); an older plaintext profile is migrated on its first start. Without a
  Secret Service (a container, a headless box) or with `HARMONY_KEYCHAIN=off`, the files stay
  plaintext (mode 0600) and the app prints a warning. There is no passphrase fallback. If the
  keychain is locked or lost after a profile was encrypted, the app cannot read it and asks for a
  new sign-in.
- **The web client is still on mock data.** Only the desktop app is real.
- **Voice and video are not built.**
- Files from other people are saved to the Downloads folder (there is no file dialog yet), and
  mentions offer people and `@everyone`, not roles.
- A member's name and nickname are read when the community is loaded. The server has no event for
  profile changes, so a changed name shows after the next reload. There is no custom status text
  (the protocol has only online, idle, dnd and offline).
- Foreign communities are found again after a restart only on `https://<domain>` servers (no
  port, which is what federation uses anyway).
- A message sent just before a new member's connection to the host is up is not pushed to that
  member. The app lists the channel again after every reconnect and, after joining, three and
  eight seconds later, so it appears within about ten seconds (and may first show as "waiting for
  the keys").
- The session's ID-Cert is renewed in the background at half its lifetime (default 30 days) with
  the same key, and the gateway reconnects with the current token, so a running app needs no
  sign-in. An HSAT has no lifetime of its own: it works while the session's latest certificate is
  valid. If the app stays closed longer than one certificate lifetime, or the session was revoked,
  the next start asks for a new sign-in.
- Sensitive actions (signing out other devices, deleting the key backup) open the browser for a
  fresh login at the identity provider and then repeat the request. Without a browser on the
  machine the action cannot be confirmed.
- The key backup is opt-in: a recovery code is made under Settings, Security (nothing at sign-up),
  and a one-time reminder appears after 7 days for a single-device account. The passkey (PRF)
  wrapper exists in the SDK (`vault_add_passkey`) but the desktop has no passkey step yet. The
  desktop uploads keys to the backup when the code is made, not periodically, and has no screen
  to restore from a recovery code on a new device (the SDK has
  `vault_restore_with_recovery_code`).
- Avatars and community icons are chosen by typing a path or dropping a file (no file dialog).
  They are not drawn in the timeline or member list yet. The server re-encodes them to WebP.
- Reports can be made from the message menu; moderators can list and resolve them through the SDK,
  but the desktop has no moderator screen yet.

## Checking it automatically

`make smoke` also drives the signup through an invite link against the real Pocket ID (it makes the
signup token the invite page asks for, signs up with it, logs in and joins; the passkey step needs a
browser and is skipped). `make desktop-fed-smoke` does the same across two servers (foreign invite link, chat both ways,
restart). `make desktop-smoke` brings up a stack on spare ports (20000/20001), signs two users in without
a browser (one-time access token plus `harmony-desktop --enrol`), and lets them chat through the
app's backend. `make test-db` runs the same flows in-process.
