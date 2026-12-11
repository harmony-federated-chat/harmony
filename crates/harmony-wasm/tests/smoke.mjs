// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// The WebAssembly client against a live server; run by scripts/wasm-smoke.sh, which provides:
//   HARMONY_SERVER   the home server's URL
//   IDP_COOKIE_JAR   a curl cookie jar with a signed-in Pocket ID session
//   WASM_PKG         the `wasm-bindgen --target nodejs` output of harmony-wasm
// Node's fetch stands in for the browser following the authorize redirects.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { Login, WebKeyStore, Gateway } = require(`${process.env.WASM_PKG}/harmony_wasm.js`);
const server = process.env.HARMONY_SERVER;

const step = (what) => console.log(`ok: ${what}`);
const timeout = setTimeout(() => {
  console.error("wasm smoke: timed out");
  process.exit(1);
}, 60_000);

// The cookies of a curl (Netscape format) jar, as a Cookie header.
const cookies = readFileSync(process.env.IDP_COOKIE_JAR, "utf8")
  .split("\n")
  .map((line) => line.replace(/^#HttpOnly_/, ""))
  .filter((line) => line && !line.startsWith("#"))
  .map((line) => line.split("\t"))
  .filter((fields) => fields.length >= 7)
  .map((fields) => `${fields[5]}=${fields[6]}`)
  .join("; ");

// Where a redirect response sends the browser.
async function redirectOf(url, headers = {}) {
  const response = await fetch(url, { redirect: "manual", headers });
  const location = response.headers.get("location");
  assert.ok(location, `no redirect from ${url} (${response.status})`);
  return new URL(location, url).href;
}

// Sign-in: start, keep it across the "page change", follow the redirects, finish.
const redirectUri = `${server}/auth/callback`;
const started = Login.start(server, redirectUri, "wasm smoke");
const login = Login.restore(started.save());
const atIdp = await redirectOf(started.authorizeUrl);
const backAtServer = await redirectOf(atIdp, { cookie: cookies });
const callback = await redirectOf(backAtServer);
assert.ok(callback.startsWith(`${redirectUri}?`), `callback: ${callback}`);
const signedIn = await login.finish(callback);
assert.ok(signedIn.hsat.length > 0);
assert.match(signedIn.fid ?? "", /^wasm@/);
assert.equal(signedIn.record.initialIdCertIssued ?? signedIn.record.initial_id_cert_issued, false);
step(`signed in as ${signedIn.fid}`);

// Enrolment: a key and the first ID-Cert, kept in a Web Storage stand-in.
const session = await signedIn.enroll();
assert.equal(session.fid, signedIn.fid);
assert.match(session.certPem, /-----BEGIN CERTIFICATE-----/);
const items = new Map();
const storage = {
  getItem: (k) => (items.has(k) ? items.get(k) : null),
  setItem: (k, v) => items.set(k, String(v)),
  removeItem: (k) => items.delete(k),
};
const store = new WebKeyStore(storage);
await store.save("default", session);
assert.ok(items.has("harmony.session.default"));
const loaded = await store.load("default");
assert.equal(loaded.sessionId, session.sessionId);
assert.equal(loaded.certPem, session.certPem);
assert.equal(await store.load("other"), undefined);
step(`enrolled session ${session.sessionId} with an ID-Cert, kept and loaded again`);

// Gateway: connect, subscribe, create a community over REST and wait for its event.
const events = [];
let wake = () => {};
const gateway = Gateway.connect(loaded, (event) => {
  events.push(event);
  wake();
});
async function until(what, test) {
  for (;;) {
    const found = events.find(test);
    if (found) return found;
    await new Promise((resolve) => (wake = resolve));
    const closed = events.find((e) => e.type === "closed");
    assert.ok(!closed || what === "closed", `gateway closed waiting for ${what}: ${JSON.stringify(closed)}`);
  }
}
await until("connected", (e) => e.type === "connected");
step("gateway connected");
gateway.subscribe("harmony-chat");
await until("the subscription", (e) => e.type === "event" && JSON.stringify(e.envelope).includes("harmony-chat"));
const response = await fetch(`${server}/.p2/harmony-chat/v0/communities`, {
  method: "POST",
  headers: { authorization: `Bearer ${loaded.hsat}`, "content-type": "application/json" },
  body: JSON.stringify({ name: "Wasm smoke" }),
});
assert.equal(response.status, 201, await response.text());
const created = await until(
  "community.create",
  (e) => e.type === "event" && JSON.stringify(e.envelope).includes("community.create"),
);
assert.ok(JSON.stringify(created.envelope).includes("Wasm smoke"));
step("the gateway delivered the community.create event");
gateway.close();
await until("closed", (e) => e.type === "closed");
step("gateway closed");
clearTimeout(timeout);
