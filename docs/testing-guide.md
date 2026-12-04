# Trying Harmony yourself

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
- Encryption is invisible. You never type a key or verify anything. The only trace is a notice
  on a message that cannot be read yet ("waiting for the keys") or whose sender could not be
  verified. That should not happen in normal use.
- Settings has your sessions; revoking one signs that device out. **Sign out** revokes the
  session and deletes its local keys.

If a session ends (revoked, expired), the app returns to the sign-in screen with a message.

## 5. Two servers (federation)

```sh
make fed-up                       # needs port 443; see docs/federation-testing.md for options
```

This starts `https://a.localhost` and `https://b.localhost` with a private CA in `.fed/ca.pem`.
Create users at each server's Pocket ID (ports 1411 and 1412), as in step 2. Then start the app
trusting the test CA, one profile per server:

```sh
export HARMONY_EXTRA_CA_FILE=$PWD/.fed/ca.pem
dist/harmony-desktop --profile alice --server https://a.localhost
dist/harmony-desktop --profile bob   --server https://b.localhost
```

Alice creates a community on A, copies its invite link (`https://a.localhost/invite/...`) and
Bob joins it from B with that link. Bob's app signs in to A with a foreign token (the key trial
of the spec) and chats there; the community comes back on its own after a restart.

The test CA also has to be trusted by your browser for the Pocket ID sign-in pages only if you
use HTTPS there; they are plain `http://localhost` and need nothing.

## Known limitations

- **A malicious community host can add members to a community's encrypted group.** The host
  orders the group's changes; members cannot yet veto them.
- **A malicious home server can mint sessions for its accounts.** That is inherent to the
  protocol: the home server issues the ID-Certs.
- **The key store is plaintext on disk** (mode 0600) in the profile directory. There is no OS
  keychain support yet; use full-disk encryption.
- **The web client is still on mock data.** Only the desktop app is real.
- **Voice and video are not built.**
- No attachment download or preview in the desktop app yet; files are sent but only listed.
- Mentions are not parsed (an `@name` is plain text); reactions show counts, not who reacted.
- Foreign communities are found again after a restart only on `https://<domain>` servers.
- Leaving or being removed from a community shows a notice; the sidebar updates on restart.
- The HSAT and ID-Cert are not renewed automatically. When the session ends, sign in again.

## Checking it automatically

`make desktop-smoke` brings up a stack on spare ports (20000/20001), signs two users in without
a browser (one-time access token plus `harmony-desktop --enrol`), and lets them chat through the
app's backend. `make test-db` runs the same flows in-process.
