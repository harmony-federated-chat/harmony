// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// The WebAssembly client against a live server; run by scripts/wasm-smoke.sh, which provides:
//   HARMONY_SERVER   the home server's URL
//   IDP_COOKIE_JAR   a curl cookie jar with a signed-in Pocket ID session of the user "wasm"
//   BOB_COOKIE_JAR   the same for the user "bob"
//   WASM_PKG         the `wasm-bindgen --target nodejs` output of harmony-wasm
// Node's fetch stands in for the browser following the authorize redirects, and fake-indexeddb
// for the browser's IndexedDB (Node has WebCrypto, but no IndexedDB).

import "fake-indexeddb/auto";
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { Login, WebKeyStore, Gateway, ChatClient, setLogLevel, vaultPrfSalt } = require(`${process.env.WASM_PKG}/harmony_wasm.js`);
// The library writes warnings (failed background work) to the console; SMOKE_LOG=debug shows more.
setLogLevel(process.env.SMOKE_LOG ?? "warn");
const server = process.env.HARMONY_SERVER;

const step = (what) => console.log(`ok: ${what}`);
const timeout = setTimeout(() => {
  console.error("wasm smoke: timed out");
  process.exit(1);
}, 240_000);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Polls `test` until it returns something truthy.
async function until(what, test, ms = 60_000) {
  const deadline = Date.now() + ms;
  for (;;) {
    const found = await test();
    if (found) return found;
    assert.ok(Date.now() < deadline, `timed out waiting for ${what}`);
    await sleep(200);
  }
}

// The cookies of a curl (Netscape format) jar, as a Cookie header.
const jarCookies = (path) =>
  readFileSync(path, "utf8")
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

// Sign-in (start, keep it across the "page change", follow the redirects, finish) and enrolment.
async function signIn(cookies, hint) {
  const redirectUri = `${server}/auth/callback`;
  const started = Login.start(server, redirectUri, hint);
  const login = Login.restore(started.save());
  const atIdp = await redirectOf(started.authorizeUrl);
  const backAtServer = await redirectOf(atIdp, { cookie: cookies });
  const callback = await redirectOf(backAtServer);
  assert.ok(callback.startsWith(`${redirectUri}?`), `callback: ${callback}`);
  const signedIn = await login.finish(callback);
  assert.ok(signedIn.hsat.length > 0);
  const session = await signedIn.enroll();
  assert.equal(session.fid, signedIn.fid);
  assert.match(session.certPem, /-----BEGIN CERTIFICATE-----/);
  return session;
}

// A chat client with the events it delivered.
async function start(store, session) {
  const events = [];
  const chat = await ChatClient.start(store, session, (event) => events.push(event));
  return { chat, events };
}

const readable = (page, text) =>
  page.items.find((m) => m.state === "ready" && m.body.text === text);
const read = (client, channel, text) =>
  until(`"${text}" readable`, async () => readable(await client.listMessages(channel), text));

// Alice signs in; her session is kept in the encrypted store and loaded again.
const alice = await signIn(jarCookies(process.env.IDP_COOKIE_JAR), "alice laptop");
assert.match(alice.fid, /^wasm@/);
const aliceStore = await WebKeyStore.open("alice-1");
await aliceStore.save("default", alice);
const loaded = await aliceStore.load("default");
assert.equal(loaded.sessionId, alice.sessionId);
assert.equal(loaded.certPem, alice.certPem);
assert.equal(await aliceStore.load("other"), undefined);
step(`${alice.fid} signed in, enrolled, kept and loaded session ${alice.sessionId}`);

// The raw gateway still works for a session.
const gatewayEvents = [];
const gateway = Gateway.connect(loaded, (event) => gatewayEvents.push(event));
await until("the gateway", () => gatewayEvents.find((e) => e.type === "connected"));
gateway.close();
await until("the gateway's end", () => gatewayEvents.find((e) => e.type === "closed"));
step("the gateway connected and closed");

// The chat clients: Alice's first device is the root of her approvals; Bob signs in too.
const a1 = await start(aliceStore, loaded);
assert.equal(await a1.chat.approvalStatus(), "approved");
const bob = await signIn(jarCookies(process.env.BOB_COOKIE_JAR), "bob laptop");
const bobStore = await WebKeyStore.open("bob");
await bobStore.save("default", bob);
const b = await start(bobStore, bob);
assert.equal(await b.chat.approvalStatus(), "approved");
step("Alice and Bob started chat clients");

// Alice's second device signs in with a new-device link made on the first; it waits for
// approval, compares codes with the first, and is approved through the link's secret.
const linkResponse = await fetch(`${server}/.p2/harmony-admin/v0/me/login-link`, {
  method: "POST",
  headers: { authorization: `Bearer ${alice.hsat}`, "content-type": "application/json" },
  body: "{}",
});
assert.equal(linkResponse.status, 401, "a login link needs the passkey confirmation");
// The script around this test makes one instead.
writeFileSync(`${process.env.LINK_DIR}/link.wanted`, "");
const link = new URL(
  await until("the new-device link", () => {
    const file = `${process.env.LINK_DIR}/link`;
    return existsSync(file) && readFileSync(file, "utf8").trim();
  }),
);
const secret = a1.chat.newDeviceLinkSecret();
const redeemed = await fetch(`${link.origin}/api/one-time-access-token/${link.pathname.split("/").pop()}`, {
  method: "POST",
});
assert.ok(redeemed.ok, `redeeming the link: ${redeemed.status}`);
const linkCookies = redeemed.headers
  .getSetCookie()
  .map((c) => c.split(";")[0])
  .join("; ");
const alice2 = await signIn(linkCookies, "alice phone");
assert.equal(alice2.fid, alice.fid);
const alice2Store = await WebKeyStore.open("alice-2");
await alice2Store.save("default", alice2);
const a2 = await start(alice2Store, alice2);
assert.equal(await a2.chat.approvalStatus(), "waiting");
const waiting = await until("the waiting device", async () =>
  (await a1.chat.devicesWaiting()).find((d) => d.session_id === alice2.sessionId),
);
assert.equal(waiting.sign_in_method, "new_device_link");
// The new device offers itself (a commitment) right after it started.
const code = await until("the comparison code", () =>
  a1.chat.startVerification(alice2.sessionId).catch((e) => {
    assert.match(String(e), /has not asked for approval yet/);
    return undefined;
  }),
);
assert.match(code, /^\d{6}$/);
const shown = await until("the code on the new device", () =>
  a2.events.find((e) => e.type === "verificationCode"),
);
assert.equal(shown.code, code);
step(`both devices show the comparison code ${code}`);
await a2.chat.requestApproval(secret);
await until("the approval", () =>
  a2.events.find((e) => e.type === "deviceApproved" && e.session_id === alice2.sessionId),
);
assert.equal(await a2.chat.approvalStatus(), "approved");
step("the first device approved the second");

// A community channel: Alice creates it, Bob joins with an invite, and both write.
const view = await a1.chat.createCommunity("F1b smoke");
const channel = view.channels.find((c) => c.type === "text");
assert.ok(channel, `no text channel in ${JSON.stringify(view.channels)}`);
const invite = await a1.chat.createInvite(view.community.id);
await b.chat.acceptInvite(invite.code);
assert.ok((await b.chat.listCommunities()).some((c) => c.id === view.community.id));
const members = await a1.chat.listMembers(view.community.id);
assert.deepEqual(members.items.map((m) => m.fid).sort(), [alice.fid, bob.fid].sort());
const everybody = await a1.chat.allMembers(view.community.id);
assert.deepEqual(everybody.map((m) => m.fid).sort(), [alice.fid, bob.fid].sort());
const sent = await a1.chat.sendText(channel.id, "hello channel");
// The sender's own copy is readable at once, or once the device's certificates are fetched
// (`pending: "verify"`: the browser's resolver fetches in the background).
assert.ok(sent.state === "ready" || sent.pending === "verify", JSON.stringify(sent));
// An event replaces a copy that was not readable yet, without listing the messages again.
await until("the sender's own copy, readable", () =>
  a1.events.find(
    (e) =>
      (e.type === "messageCreated" || e.type === "messageDecrypted") &&
      e.message.id === sent.id &&
      e.message.state === "ready",
  ),
);
await read(a1.chat, channel.id, "hello channel");
await read(b.chat, channel.id, "hello channel");
await read(a2.chat, channel.id, "hello channel");
await b.chat.sendText(channel.id, "hi from bob");
await read(a1.chat, channel.id, "hi from bob");
step("messages in a community channel are sent and read decrypted on every device");

// A DM, and its decrypted event on Bob's side.
// Bob gets a message request first (spec §3.3.1) and joins the DM when he accepts it.
const dm = await a1.chat.startDm(bob.fid, "hello bob");
const request = await until("the DM request", () =>
  b.events.find((e) => e.type === "dmRequest" && e.request.channel_id === dm.id)?.request,
);
assert.equal(request.from, alice.fid);
assert.ok((await b.chat.listDmRequests()).some((r) => r.id === request.id));
assert.equal((await b.chat.acceptDmRequest(request.id)).id, dm.id);
assert.ok((await b.chat.listDms()).some((d) => d.id === dm.id));
await a1.chat.sendText(dm.id, "hello dm");
await read(b.chat, dm.id, "hello dm");
await until("the DM's decrypted event", () =>
  b.events.find(
    (e) =>
      (e.type === "messageCreated" || e.type === "messageDecrypted") &&
      e.message.state === "ready" &&
      e.message.body.text === "hello dm",
  ),
);
step("a DM request is accepted, and a DM is sent and read decrypted, its event too");

// Reload: a new client on the same store keeps the session and still decrypts.
await b.chat.flush();
await b.chat.close().catch(() => {});
const bobStoreAgain = await WebKeyStore.open("bob");
const bobAgain = await bobStoreAgain.load("default");
assert.equal(bobAgain.sessionId, bob.sessionId);
const b2 = await start(bobStoreAgain, bobAgain);
await read(b2.chat, dm.id, "hello dm");
await read(b2.chat, channel.id, "hello channel");
await a1.chat.sendText(dm.id, "after the reload");
await read(b2.chat, dm.id, "after the reload");
step("a new client on the same store resumes the session and decrypts old and new messages");

// The key backup (spec §4.9). Node has no WebAuthn: a fake passkey stands in for the browser's
// PRF provider, deterministically: its PRF output for a salt is HMAC-SHA256(secret, salt).
const salt = vaultPrfSalt();
assert.deepEqual(Buffer.from(salt), createHash("sha256").update("harmony-chat.v0 vault prf").digest());
function fakePasskey(secret) {
  const credentialId = new TextEncoder().encode("fake-passkey-1");
  const prf = (input) => {
    assert.deepEqual(Buffer.from(input), Buffer.from(salt), "the PRF is evaluated over the spec's salt");
    return new Uint8Array(createHmac("sha256", secret).update(input).digest());
  };
  return {
    rpId: "localhost",
    async register(input) {
      return { credentialId, rpId: "localhost", prfOutput: prf(input) };
    },
    async evaluate(id, input) {
      assert.deepEqual(Buffer.from(id), Buffer.from(credentialId));
      return prf(input);
    },
  };
}
const passkey = fakePasskey("alice's authenticator");
const wrongPasskey = fakePasskey("someone else's authenticator");
const rejects = async (promise, name) => {
  const error = await promise.then(
    () => assert.fail(`expected ${name}`),
    (e) => e,
  );
  assert.equal(error.name, name, String(error));
};

// Alice's first device backs its keys up behind her passkey.
assert.equal((await a1.chat.vaultStatus()).exists, false);
const prfWrapper = await a1.chat.addPasskey(passkey);
assert.equal(prfWrapper.kind, "prf");
assert.deepEqual(
  (await a1.chat.vaultWrappers()).map((w) => [w.id, w.kind, w.rp_id]),
  [[prfWrapper.id, "prf", "localhost"]],
);
// Adding the passkey starts the upload by itself; after this call nothing is left to upload.
await a1.chat.backUpKeys();
assert.equal(await a1.chat.backUpKeys(), 0);
step("the first device backs its keys up behind a passkey (PRF wrapper)");

// A fresh browser device of Alice signs in. No other device approves it; it sees the backup,
// a wrong passkey opens nothing, and hers approves the device and restores the old messages.
async function freshDevice(name, hint) {
  const session = await signIn(jarCookies(process.env.IDP_COOKIE_JAR), hint);
  assert.equal(session.fid, alice.fid);
  const store = await WebKeyStore.open(name);
  await store.save("default", session);
  const client = await start(store, session);
  assert.equal(await client.chat.approvalStatus(), "waiting");
  const status = await client.chat.vaultStatus();
  assert.ok(status.exists && !status.this_device_holds_key, JSON.stringify(status));
  return client;
}
const a3 = await freshDevice("alice-3", "alice tablet");
assert.equal((await a3.chat.vaultStatus()).has_passkey, true);
assert.deepEqual((await a3.chat.vaultWrappers()).map((w) => w.kind), ["prf"]);
await rejects(a3.chat.approveWithPasskey(wrongPasskey), "VaultKeyWrong");
assert.equal((await a3.chat.vaultStatus()).this_device_holds_key, false);
assert.equal(await a3.chat.approvalStatus(), "waiting");
await a3.chat.approveWithPasskey(passkey);
assert.equal(await a3.chat.approvalStatus(), "approved");
assert.equal((await a3.chat.vaultStatus()).this_device_holds_key, true);
await read(a3.chat, channel.id, "hello channel");
step("a fresh device unlocks the backup with the passkey and reads a message older than itself");

// An approved device without the vault key restores it with the passkey too.
assert.equal((await a2.chat.vaultStatus()).this_device_holds_key, false);
await rejects(a2.chat.restoreWithPasskey(wrongPasskey), "VaultKeyWrong");
const restored = await a2.chat.restoreWithPasskey(passkey);
assert.ok(restored.keys >= 1 && restored.skipped === 0, JSON.stringify(restored));
assert.equal((await a2.chat.vaultStatus()).this_device_holds_key, true);
step("an approved device restores the backup with the passkey");

// A recovery code (opt-in), and another fresh device restoring from it.
const recoveryCode = await a1.chat.createRecoveryCode();
assert.match(recoveryCode, /^([0-9A-HJKMNP-TV-Z]{5}-){4}[0-9A-HJKMNP-TV-Z]{5}$/);
assert.equal((await a1.chat.vaultStatus()).has_recovery_code, true);
await a1.chat.backUpKeys();
const a4 = await freshDevice("alice-4", "alice desktop");
await rejects(a4.chat.approveWithRecoveryCode("AAAAA-AAAAA-AAAAA-AAAAA-AAAAA"), "VaultKeyWrong");
await rejects(a4.chat.approveWithRecoveryCode("not a code"), "VaultKeyWrong");
assert.equal((await a4.chat.vaultStatus()).this_device_holds_key, false);
assert.equal(await a4.chat.approvalStatus(), "waiting");
await a4.chat.approveWithRecoveryCode(recoveryCode.toLowerCase());
assert.equal(await a4.chat.approvalStatus(), "approved");
await read(a4.chat, channel.id, "hello channel");
step("a fresh device restores from the recovery code; a wrong code fails cleanly");

// Removing the passkey wrapper leaves the recovery code as the only way in.
await a1.chat.removeVaultWrapper(prfWrapper.id);
assert.deepEqual((await a1.chat.vaultWrappers()).map((w) => w.kind), ["recovery"]);
await rejects(a4.chat.restoreWithPasskey(passkey), "NoPasskey");
step("a wrapper is removed");

// What is stored: only sealed records, and a key script cannot read.
await Promise.all([a1.chat.flush(), a2.chat.flush(), b2.chat.flush()]);
function dump(name) {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(name);
    request.onerror = () => reject(request.error);
    request.onsuccess = () => {
      const tx = request.result.transaction(["records", "keys"]);
      const keys = tx.objectStore("records").getAllKeys();
      const values = tx.objectStore("records").getAll();
      const local = tx.objectStore("keys").get("local");
      tx.oncomplete = () => resolve({ keys: keys.result, values: values.result, local: local.result });
      tx.onerror = () => reject(tx.error);
    };
  });
}
const secrets = [alice.hsat, alice2.hsat, bob.hsat, "PRIVATE KEY", "hello channel", "hello dm", "after the reload", recoveryCode];
for (const [name, session] of [["alice-1", alice], ["alice-2", alice2], ["bob", bob]]) {
  const { keys, values, local } = await dump(name);
  assert.ok(keys.includes("session/default"), `${name}: ${keys}`);
  assert.ok(keys.includes(`engine/${session.fid}/${session.sessionId}`), `${name}: ${keys}`);
  assert.equal(local.constructor.name, "CryptoKey");
  assert.equal(local.extractable, false);
  for (const [i, value] of values.entries()) {
    const record = JSON.parse(value);
    // The engine record has its counter beside the ciphertext.
    const fields = keys[i].startsWith("engine/") ? ["data", "n", "v"] : ["data", "v"];
    assert.deepEqual(Object.keys(record).sort(), fields);
    const decoded = Buffer.from(record.data, "base64url").toString("latin1");
    for (const s of secrets) {
      assert.ok(!value.includes(s) && !decoded.includes(s), `${name} stores "${s}" in the clear`);
    }
  }
}
step("the stores hold only ciphertext and a non-extractable key");

// Signing out ends the session on the server and takes the key away: its token stops working.
assert.equal(await a4.chat.signOut(), "revoked");
await assert.rejects(a4.chat.listCommunities());
step("signing out revokes the session on the server, and the device's key");

// Another device signs one out: its app is told by whom, also when it starts later.
assert.equal(await a1.chat.signOutDevice(alice2.sessionId), "revoked");
assert.deepEqual(await a1.chat.pendingSignOuts(), []);
const { by } = await until("who signed the phone out", () =>
  a2.events.find((e) => e.type === "signedOut"),
);
assert.equal(by.session_id, alice.sessionId);
assert.equal(by.reason, "signed_out");
assert.deepEqual(await a2.chat.signedOutBy(), by);
await a2.chat.close().catch(() => {});
assert.equal(await alice2Store.checkEnded("default", alice2.sessionId), "ended");
assert.equal((await alice2Store.ended()).session_id, alice.sessionId);
assert.ok(await alice2Store.load("default"), "one answer deletes nothing");
assert.equal(await aliceStore.checkEnded("default", alice.sessionId), "goesOn");
assert.equal(await aliceStore.ended(), undefined);
step("a device that another one signs out is told by whom");

// A lost device: the names of the lists and errors. The proof needs a passkey, which this test
// has not, so the loss itself is tested natively (revoke_e2e).
assert.deepEqual(
  (await a1.chat.approvedThrough([alice.sessionId])).filter((d) => d.session_id === alice2.sessionId),
  [],
);
const sensitive = async (promise) => {
  const error = await promise.then(() => assert.fail("no confirmation asked"), (e) => e);
  assert.equal(error.name, "StepUpRequired", String(error));
  assert.ok(error.nonce);
};
await sensitive(a1.chat.reportLost([a3.chat.sessionId], []));
await sensitive(a1.chat.replaceBackupKey());
assert.equal(await a3.chat.approvalStatus(), "approved");
const backup = await a1.chat.vaultStatus();
assert.deepEqual([backup.needs_new_way, backup.waits_for_key, backup.old], [false, false, []]);
assert.deepEqual(await a1.chat.oldVaultWrappers(), []);
assert.ok(a1.events.some((e) => e.type === "backupChanged" && e.status.exists));
step("a loss and a new backup key ask for a confirmation, and change nothing without it");

assert.deepEqual(await a1.chat.signOutOthers(), { count: 1, key: "revoked" });
await until("who signed the tablet out", () => a3.events.find((e) => e.type === "signedOut"));
step("all other devices are signed out at once");

for (const client of [a1, a2, a3, a4, b2]) await client.chat.close().catch(() => {});
clearTimeout(timeout);
process.exit(0);
