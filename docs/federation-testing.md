# Testing federation locally

`make fed-up` starts two complete Harmony servers on your machine, **a.localhost**
and **b.localhost**, each with its own PostgreSQL and Pocket ID, behind one
reverse proxy (Caddy) that serves HTTPS with certificates from a private test CA.
The two servers trust that CA for their calls to each other. `make fed-smoke`
runs an automatic end-to-end test on the same setup; `make fed-down` stops it.

```text
 browser / desktop app            +-----------------------------+
   https://a.localhost  ------->  | proxy :443 (Caddy, test CA) |
   https://b.localhost            +--------+----------+---------+
                                           |          |
                                    harmony-a      harmony-b   <- reach each other as
                                    postgres-a     postgres-b     https://a.localhost,
                                    pocket-id-a    pocket-id-b    https://b.localhost
```

Inside the stack, `a.localhost` and `b.localhost` are network aliases of the
proxy, so the servers fetch each other's ID-Certs on port 443 exactly like
servers on the internet would. On your host, `*.localhost` resolves to
127.0.0.1 (browsers and systemd-resolved do this on their own).

## Start

```sh
make fed-up        # or: scripts/fed.sh up
```

The first start builds the server image and creates `.fed/` (gitignored) with
the CA (`ca.pem`, `ca-key.pem`), a certificate for each host and the generated
secrets. By default the proxy uses host port **443**. Rootless Podman may refuse
that; either allow it once (`sudo sysctl net.ipv4.ip_unprivileged_port_start=443`)
or pick another port with `FED_HTTPS_PORT=8443 make fed-up`. With another port the
servers are named with it, as core §3.1 allows: `a.localhost:8443` and
`b.localhost:8443`, FIDs like `alice@a.localhost:8443`, public URLs
`https://a.localhost:8443`. The proxy listens on that port inside the container
network too (next to 443), so servers, browsers and the desktop app all use the same
address; no setting in the client is needed. See "Ported server names" in
`docs/configuration.md`.

| What | Where |
|---|---|
| Server A | `https://a.localhost` (`https://a.localhost:8443` with `FED_HTTPS_PORT=8443`) |
| Server B | `https://b.localhost` (`https://b.localhost:8443`) |
| Pocket ID of A / B | `http://localhost:1411` / `http://localhost:1412` (`POCKET_ID_A_PORT`, `POCKET_ID_B_PORT`) |
| The test CA | `.fed/ca.pem` |
| Administrator setup links | `scripts/fed.sh logs | grep 'ADMIN SETUP'` (one per server; register a passkey at each Pocket ID) |

Then create users at each Pocket ID, as for a single server (see the README),
sign in, and join a community on the other server with an invite link.

`scripts/fed.sh` also has `down` (stop, keep data), `destroy` (remove containers,
volumes and `.fed/`), `status`, `logs [service]` and `env`. Settings are
environment variables: `FED_DIR`, `FED_PROJECT`, `FED_HTTPS_PORT`,
`POCKET_ID_A_PORT`, `POCKET_ID_B_PORT`, `FED_CACHE_TTL_SECS` (the validity of the
cache information each server hands out; default 3600, use a few seconds to
watch revocations take effect) and `FED_ALLOW_A/B` / `FED_BLOCK_A/B` for the
server-wide federation lists (`docs/configuration.md`).

## Trusting the test CA

Everything that talks to `https://a.localhost` must trust `.fed/ca.pem`.

- **Browsers (the web client).** Import `ca.pem` as a certificate authority.
  Firefox: Settings, Privacy & Security, View Certificates, Authorities,
  Import, and tick "Trust this CA to identify websites". Chromium and Chrome on
  Linux use the NSS database:
  `certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n harmony-fed -i .fed/ca.pem`.
  Remove it again with `certutil -d sql:$HOME/.pki/nssdb -D -n harmony-fed`.
  Pocket ID is plain HTTP on `localhost`, which browsers treat as secure, so
  passkeys work there.
- **The desktop app and other programs built on `harmony-client`.** The client
  verifies against built-in web roots, not the system store. Start it with
  `HARMONY_EXTRA_CA_FILE=$PWD/.fed/ca.pem`; `harmony_client::tls::http_client()`
  adds those roots to the HTTP client. The gateway's `wss://` connection does not
  use them yet, so a live gateway against the test stack needs a connector that
  does (open item).
- **curl.** `curl --cacert .fed/ca.pem https://a.localhost/readyz`
  (`*.localhost` resolves to 127.0.0.1 by itself; otherwise `--connect-to a.localhost:PORT:127.0.0.1:PORT`).
- **The servers.** `HARMONY_FEDERATION_CA_FILE` (set to `/fed/ca.pem` in the
  compose file) adds the test CA, and `HARMONY_FEDERATION_ALLOW_PRIVATE_ADDRESSES=true`
  lets them reach each other on the private network of the stack; see `docs/configuration.md`.

## The smoke test

`make fed-smoke` (`scripts/fed-smoke.sh`) starts the stacks on spare ports,
signs a user in on each server with Pocket ID's one-time access token (as
`make smoke` does), and checks, with raw HTTP and `fed_probe`
(`crates/harmony-client/examples/fed_probe.rs`, which holds the session key and
does the signing):

1. An actor of A gets an FSAT on B by key trial, and B accepts it (A's HSAT is
   refused).
2. It previews and accepts an invite to a community on B and is a member.
3. After the session is revoked on A, B rejects the FSAT once its cache
   information runs out (`FED_SMOKE_TTL`, 5 seconds here), and refuses a new key
   trial with the revoked certificate.
4. With a second session, the signed invalidation notice makes B reject the FSAT
   at once, and the notice to A revokes the session there.

Options: `FED_SMOKE_PORT` (proxy, default 19943), `FED_SMOKE_PORT_POCKET_A/B`
(19910 and 19911), `FED_SMOKE_PROJECT`, `SMOKE_KEEP=1` to leave the stacks
running. The stacks are always removed afterwards.

## Tests without containers

`cargo test -p harmony-server --test federation --test chat_federation
--test federation_client` (with `HARMONY_TEST_DATABASE_URL`, part of
`make test-db`) runs two or three full servers in one process, each with its own
database schema. A fake resolver maps domains to the in-process routers, and
certificates are fetched through the real `/idcert/` routes. Use it to try
timing and failure cases (server down, cache expiry, policies).
