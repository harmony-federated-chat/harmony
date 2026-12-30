<h1 align="center">Harmony</h1>

<h3 align="center">Your community shouldn't belong to a company.</h3>

<p align="center">
Group chat with communities, channels, roles and calls, like Discord.<br>
But only the members can read it, and no company can take it away.
</p>

<p align="center">
  <a href="#try-it-on-your-machine"><b>Try it on your machine</b></a> ·
  <a href="#what-works-today">What works today</a> ·
  <a href="#how-it-does-that">How it does that</a> ·
  <a href="#where-its-going">Roadmap</a>
</p>

<p align="center">
  <img src="docs/images/app.png" alt="The Harmony web app: a community with channels on the left, a conversation in the middle and the members on the right" width="900">
</p>

> **Early test version.** Harmony has had no outside security audit, and its protocols may still change.
> Please don't use it for anything sensitive yet. Found a security problem? Report it privately with
> "Report a vulnerability" on this repository's Security tab.

## What it fixes

| Most chat platforms today | Harmony |
|---|---|
| The company can read your community's messages | Only the members can. The server stores scrambled text |
| One company decides whether your community may exist | Run it on your own server, or on one you trust |
| Everybody has to be on the same platform | People on different servers share the same communities and DMs |
| When the platform is down, everything is down | If your own server is down, you can still chat in communities on others |
| Private messengers have no real communities | Channels, roles, threads, voice and screen sharing, with messages and calls encrypted |
| You have to take their word for it | The code and the protocol are open for anyone to check |

<p align="center">
  <img src="docs/images/what-the-server-sees.svg" alt="The same three messages twice: readable for the members, scrambled characters for the server" width="760">
</p>

The server isn't blind to everything, though. [Here is what it can see](#what-the-server-can-see).

## What works today

| | |
|---|---|
| **Chat** | Communities, categories, text channels, roles and permissions, invites (with sign-up through an invite), DMs and group DMs, replies, reactions, mentions, attachments with thumbnails, typing, presence, read state, folders in the server list |
| **Privacy and security** | MLS end-to-end encryption everywhere, device approval, sign-in notices, encrypted key backup with a recovery code, verifiable abuse reports, personas (a separate profile per community or DM) |
| **Federation and accounts** | Communities and DMs across servers, continuity while a home server is down, sign-in through your server's identity provider (Pocket ID, with passkeys) |
| **For admins and developers** | Bots with API keys, device sign-in flow, polyproto extensions, user management synced from Pocket ID over SCIM, an admin API |
| **Voice** | Voice channels and calls with video and screen sharing, end-to-end encrypted |
| **More chat** | Threads and forums, pins, custom emoji and stickers, custom status, webhooks and slash commands, push notifications |
| **Apps** | Web app, also on phones (add it to the home screen); desktop app for Linux and Windows (Rust, [iced](https://iced.rs)) |

## What the server can see

Messages, files and calls are encrypted on your device. This is not, so whoever runs a server can see it:

- who has an account, who is a member of what, and who writes where and when;
- the names, topics, roles and pictures of communities and channels, and the titles of threads and forum posts;
- profiles, status and presence, custom emoji and stickers, and who is mentioned in a message;
- messages that come in through a **webhook** (the apps mark them), and a message that someone **reports**.

The web app is sent to your browser by the server you open it from. A dishonest server could send a changed
one, so use the desktop app if you don't trust the server.

## Set up your own server

You need a Linux machine with Docker or Podman, and a domain.
[harmony-deploy](https://github.com/harmony-federated-chat/harmony-deploy) sets up the rest, with a wizard that asks a
few questions.

Or let an AI agent do it (Claude Code, Codex, opencode and the like). Give it this, with your own server and domain:

```text
Install Harmony on my server (ssh kim@203.0.113.10) with the domain chat.example.org.
Follow https://raw.githubusercontent.com/harmony-federated-chat/harmony-deploy/main/AGENTS.md
```

"On this machine" works too. The agent looks at the machine, asks what it needs to know, and shows its plan before it
changes anything. The instructions it follows are in
[AGENTS.md](https://github.com/harmony-federated-chat/harmony-deploy/blob/main/AGENTS.md).

## Try it on your machine

This repository holds the Rust libraries and the server. The apps live in their own repositories
(see [The repositories](#the-repositories)). To start **two** Harmony servers, `a.localhost` and
`b.localhost`, each with its own database and Pocket ID, so you can watch federation work, you
need `make`, Podman and a checkout of [harmony-web](https://github.com/harmony-federated-chat/harmony-web)
next to this one (the server image bundles the web client; set `WEB_DIR` to
use another path):

```sh
git clone https://github.com/harmony-federated-chat/harmony.git
git clone https://github.com/harmony-federated-chat/harmony-web.git
cd harmony
make dev-image                      # build the toolchain container once
FED_HTTPS_PORT=8443 make fed-up     # two servers behind one HTTPS proxy on port 8443
```

Then open the web client in a browser, or build the desktop app from
[harmony-desktop](https://github.com/harmony-federated-chat/harmony-desktop) and point it at
`https://a.localhost:8443` and `https://b.localhost:8443` with `HARMONY_EXTRA_CA_FILE` set to
`.fed/ca.pem`. Details, including how to use port 443 instead:
[docs/federation-testing.md](docs/federation-testing.md). `make fed-down` stops everything.

## Where it's going

In no fixed order:

- moving your account to another server, with your messages;
- reporting bad servers, and servers that warn each other about them;
- easier set-up and upkeep of a server with [harmony-deploy](https://github.com/harmony-federated-chat/harmony-deploy);
- an Android app, and the desktop app on macOS;
- a bridge to Discord, so that a community can move over gradually.

## How it does that

**The server stores your messages, but can't read them.** Every channel and every DM is its own
[MLS](https://www.rfc-editor.org/rfc/rfc9420) group, and messages are encrypted on your device
before they leave it. A new device of yours gets no keys until one of your existing devices approves
it after you compare a six-digit code. So even someone who controls your home server can't sign in
as you and read your history. Every new sign-in is announced on your other devices.

**Encryption built for what comes after today's computers.** Key exchange is hybrid post-quantum
(ML-KEM-768 with X25519) for both MLS and TLS. Identity certificates and message signatures carry
both Ed25519 and ML-DSA-87, and both must verify.

**You aren't locked in with everybody on one server.** Harmony speaks [polyproto](https://polyproto.org),
a federated identity protocol. People on different servers share the same communities and DMs. If your
home server goes down, you can keep chatting in communities hosted elsewhere until it's back. Moving an
account to another server is not ready yet (see [the roadmap](#where-its-going)).

**Open from the spec up.** The chat protocol is a published [specification](https://github.com/harmony-federated-chat/harmony-spec)
on top of unmodified polyproto core, so anyone can build a compatible client or server. The client
libraries are Apache-2.0 OR MIT, and the server is AGPL-3.0.

## How it fits together

| Component | Path | What it is | Licence |
|---|---|---|---|
| `harmony-core` | `crates/harmony-core` | Protocol types, certificates and cryptography, no I/O | Apache-2.0 OR MIT |
| `harmony-e2ee` | `crates/harmony-e2ee` | MLS end-to-end encryption | Apache-2.0 OR MIT |
| `harmony-client` | `crates/harmony-client` | Client library: sign-in, gateway, chat, federation | Apache-2.0 OR MIT |
| `harmony-markdown` | `crates/harmony-markdown` | The chat Markdown subset, shared by the apps | Apache-2.0 OR MIT |
| `harmony-wasm` | `crates/harmony-wasm` | WebAssembly build of the Markdown renderer (the web client uses it) | Apache-2.0 OR MIT |
| `harmony-push-wasm` | `crates/harmony-push-wasm` | WebAssembly module for the web client's service worker: reads what a push is about | Apache-2.0 OR MIT |
| `harmony-server` | `crates/harmony-server` | Home server and community host (axum, PostgreSQL) | AGPL-3.0-or-later |

More reading:
- [Architecture](docs/architecture.md): how the pieces fit together.
- [Spec coverage](docs/spec-coverage.md): what is implemented, per section of polyproto core v1.0-beta.16.

## Building and testing

All tooling runs in a container, so you only need `make` and Podman (or set `PODMAN=` to
another container engine).

```sh
make dev-image   # build the dev container (Rust, Node, reuse)
make check       # lint, test and build everything in this repository
```

Other targets:
- `fmt`, `lint`, `test`, `build`;
- `test-db`: database tests against a throwaway PostgreSQL;
- `image`: the server container image;
- `smoke` and `fed-smoke`: end-to-end runs of one and two servers (they build the image and need the harmony-web checkout, `WEB_DIR`);
- `wasm-pkg`: the JavaScript package of `harmony-wasm` in `crates/harmony-wasm/pkg`;
- `wasm-smoke`: sign-in, ID-Cert and gateway of the WebAssembly client under Node against the compose stack (needs `WEB_DIR` too).

CI (`.github/workflows/`): `ci.yml` runs the same checks as `make check` on every push and pull
request, and builds the JavaScript package of `harmony-wasm` with `wasm-bindgen`. The end-to-end
runs (`smoke`, `fed-smoke`, `wasm-smoke`) need the compose stack and stay local. `image.yml` builds the server image with the web client from harmony-web and publishes it
to `ghcr.io/harmony-federated-chat/harmony-server`: `main` and `sha-<commit>` on every push to main,
`<version>` on `v*` tags, and a nightly rebuild of `main` so web client changes land. It checks out
harmony-web for that.

`docs/spec/markdown-vectors.json` (CC-BY-4.0) is a copy of the file in
[harmony-spec](https://github.com/harmony-federated-chat/harmony-spec) (`markdown-vectors.json`), because
`harmony-markdown`'s tests read it. Change it in harmony-spec first and copy it here.

See [CONTRIBUTING.md](CONTRIBUTING.md) before sending changes.

## The repositories

All live in the [harmony-federated-chat](https://github.com/harmony-federated-chat) organisation.

| Repository | What it is |
|---|---|
| [harmony](https://github.com/harmony-federated-chat/harmony) | This one: Rust libraries, the server, federation test setup |
| [harmony-spec](https://github.com/harmony-federated-chat/harmony-spec) | The chat extension specification (CC-BY-4.0) |
| [harmony-desktop](https://github.com/harmony-federated-chat/harmony-desktop) | Desktop app (iced) |
| [harmony-web](https://github.com/harmony-federated-chat/harmony-web) | Web app (SvelteKit) |
| [harmony-deploy](https://github.com/harmony-federated-chat/harmony-deploy) | Sets up your own server (early) |

## Licence

**Libraries** (`harmony-core`, `harmony-e2ee`, `harmony-markdown`, `harmony-client` and
`harmony-wasm`) are available under the Apache License 2.0 or the MIT
licence, at your option.

**The server** (`harmony-server`) is licensed under the GNU Affero General Public License v3.0 or
later.

The full texts are in [LICENSES/](LICENSES/). Every file carries an SPDX header or is covered by
`REUSE.toml`, and `reuse lint` checks this.
