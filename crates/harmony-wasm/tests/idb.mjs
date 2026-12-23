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

// put_if: 0 stored, 1 guarded by "gone", 2 another store wrote the record meanwhile.
const record = (n) => JSON.stringify({ n });
assert.equal(await idb.put_if(db, "gone", "engine", record(1), "0"), 0, "a new record");
assert.equal(await idb.put_if(db, "gone", "engine", record(2), "1"), 0, "the own counter");
assert.equal(await idb.put_if(db, "gone", "engine", record(2), "1"), 2, "a newer record");
assert.equal(await idb.get(db, "engine"), record(2));
await idb.put(db, "old", "{}");
assert.equal(await idb.put_if(db, "gone", "old", record(1), "0"), 0, "a record from before the counter");
await idb.put(db, "broken", "not JSON");
assert.equal(await idb.put_if(db, "gone", "broken", record(1), "0"), 2);
abortAfterSuccess("put");
await assert.rejects(idb.put_if(db, "gone", "engine", record(3), "2"), "an aborted write counted as stored");
assert.equal(await idb.get(db, "engine"), record(2));
await idb.put(db, "gone", "1");
assert.equal(await idb.put_if(db, "gone", "engine", record(3), "2"), 1, "guarded");
assert.equal(await idb.get(db, "engine"), record(2));
console.log("ok: a record is only written over the one last seen");

// The bytes come as a view into the wasm memory, which is detached when that grows during a wait.
const memory = new WebAssembly.Memory({ initial: 1 });
const view = (bytes) => {
  const into = new Uint8Array(memory.buffer, 0, bytes.length);
  into.set(bytes);
  return into;
};
const plain = new Uint8Array(32).fill(7);
const sealing = idb.seal(db, "aad", view(plain));
memory.grow(1);
const sealed = await sealing;
const opening = idb.open(db, "aad", view(sealed));
memory.grow(1);
assert.deepEqual(await opening, plain);
console.log("ok: what is sealed is copied before the memory can grow");
