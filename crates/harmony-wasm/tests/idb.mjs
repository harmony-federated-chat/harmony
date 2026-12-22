// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// The JavaScript of the browser's local store (src/webstore.rs) over fake-indexeddb: a write
// counts only once its transaction is committed. Needs no server and no wasm build.

import "fake-indexeddb/auto";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const source = readFileSync(new URL("../src/webstore.rs", import.meta.url), "utf8");
const script = source.match(/inline_js = r#"\n([\s\S]*?)"#\)\]/)[1];
const idb = await import(`data:text/javascript,${encodeURIComponent(script)}`);

const db = await idb.open_db("idb-test");
await idb.local_key(db);
await idb.put(db, "a", "1");
assert.equal(await idb.get(db, "a"), "1");

// Aborts the transaction of the next `method` right after its request succeeded, as a browser
// does when the disk is full.
function abortAfterSuccess(method) {
  const original = IDBObjectStore.prototype[method];
  IDBObjectStore.prototype[method] = function (...args) {
    IDBObjectStore.prototype[method] = original;
    const request = original.apply(this, args);
    request.addEventListener("success", () => this.transaction.abort());
    return request;
  };
}

abortAfterSuccess("put");
await assert.rejects(idb.put(db, "a", "2"), "an aborted write counted as stored");
assert.equal(await idb.get(db, "a"), "1");

abortAfterSuccess("delete");
await assert.rejects(idb.remove(db, "a"), "an aborted removal counted as done");
assert.equal(await idb.get(db, "a"), "1");

await idb.remove(db, "a");
assert.equal(await idb.get(db, "a"), undefined);
console.log("ok: a write counts only once its transaction is committed");
