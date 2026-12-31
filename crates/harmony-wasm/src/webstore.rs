// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The browser side of the local store ([`crate::localstore`]): records in `IndexedDB`, sealed
//! with AES-GCM under the device's local storage key (harmony-chat §4.6.2).
//!
//! The key is a non-extractable `WebCrypto` key made for the first record, deleted with the last
//! session, and kept in the database itself: `IndexedDB` stores a `CryptoKey` as an object, and script can use
//! it but never read its bytes. Each record is sealed with a fresh 96-bit IV, which is put in
//! front of the ciphertext. The few calls to `IndexedDB` and `WebCrypto` are plain JavaScript
//! below; both are globals in browsers, and in Node `crypto.subtle` is too (an `IndexedDB` must
//! be provided there, for example by `fake-indexeddb`).

use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

use crate::keystore::{KeyStoreError, LocalBoxFuture};
use crate::localstore::{Backend, Cipher, EncryptedStore, Put};

#[wasm_bindgen(inline_js = r#"
const RECORDS = "records";
const KEYS = "keys";

function done(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

// A write is stored once its transaction is committed: it can still be aborted (a full disk)
// after its request succeeded.
function committed(transaction) {
  return new Promise((resolve, reject) => {
    const failed = (event) =>
      reject(transaction.error ?? event.target.error ?? new Error("the write was aborted"));
    transaction.oncomplete = () => resolve();
    transaction.onerror = failed;
    transaction.onabort = failed;
  });
}

export function rest(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function open_db(name) {
  const idb = globalThis.indexedDB;
  if (!idb) {
    return Promise.reject(new Error("this environment has no IndexedDB"));
  }
  const request = idb.open(name, 1);
  request.onupgradeneeded = () => {
    request.result.createObjectStore(RECORDS);
    request.result.createObjectStore(KEYS);
  };
  return done(request);
}

function store(db, name, mode) {
  return db.transaction(name, mode).objectStore(name);
}

export async function local_key(db) {
  const found = await done(store(db, KEYS, "readonly").get("local"));
  if (found) {
    return found;
  }
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  try {
    // `add` fails if another tab made the key in the meantime; then that one is used.
    const adding = store(db, KEYS, "readwrite");
    adding.add(key, "local");
    await committed(adding.transaction);
    return key;
  } catch (_) {
    return await done(store(db, KEYS, "readonly").get("local"));
  }
}

export async function get(db, key) {
  const value = await done(store(db, RECORDS, "readonly").get(key));
  return typeof value === "string" ? value : undefined;
}

export async function put(db, key, value) {
  const records = store(db, RECORDS, "readwrite");
  records.put(value, key);
  await committed(records.transaction);
}

export async function remove(db, key) {
  const records = store(db, RECORDS, "readwrite");
  records.delete(key);
  await committed(records.transaction);
}

export async function put_unless(db, guard, key, value) {
  const records = store(db, RECORDS, "readwrite");
  let stored = false;
  const found = records.get(guard);
  found.onsuccess = () => {
    if (found.result === undefined) {
      records.put(value, key);
      stored = true;
    }
  };
  await committed(records.transaction);
  return stored;
}

// Like put_unless, only if the record under `key` still has the counter `last`, a decimal string.
// Returns 0 if stored, 1 if guarded, 2 if another store wrote it.
export async function put_if(db, guard, key, value, last) {
  const records = store(db, RECORDS, "readwrite");
  let result = 1;
  const found = records.get(guard);
  found.onsuccess = () => {
    if (found.result !== undefined) {
      return;
    }
    const old = records.get(key);
    old.onsuccess = () => {
      let counter = "0";
      if (old.result !== undefined) {
        try {
          counter = String(JSON.parse(old.result).n ?? 0);
        } catch (_) {
          counter = undefined;
        }
      }
      if (counter === last) {
        records.put(value, key);
        result = 0;
      } else {
        result = 2;
      }
    };
  };
  await committed(records.transaction);
  return result;
}

function starting(keys, prefix) {
  return keys.filter((key) => typeof key === "string" && key.startsWith(prefix));
}

export async function keys(db, prefix) {
  return starting(await done(store(db, RECORDS, "readonly").getAllKeys()), prefix);
}

export async function drop_key_unless(db, prefix) {
  const transaction = db.transaction([RECORDS, KEYS], "readwrite");
  const found = transaction.objectStore(RECORDS).getAllKeys();
  found.onsuccess = () => {
    if (starting(found.result, prefix).length === 0) {
      transaction.objectStore(KEYS).delete("local");
    }
  };
  await committed(transaction);
}

// The key is looked up every time: a sign-out, also in another tab, deletes it.
// `plain` and `data` are views into the wasm memory, which is detached when that grows: they are
// copied before the first await, or an empty record could be stored.
export async function seal(db, aad, bytes) {
  const plain = bytes.slice();
  const key = await local_key(db);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const params = { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(aad) };
  const sealed = new Uint8Array(await crypto.subtle.encrypt(params, key, plain));
  const out = new Uint8Array(12 + sealed.length);
  out.set(iv);
  out.set(sealed, 12);
  return out;
}

export async function open(db, aad, sealed) {
  const data = sealed.slice();
  const key = await local_key(db);
  if (data.length < 12) {
    throw new Error("the record is too short");
  }
  const params = {
    name: "AES-GCM",
    iv: data.subarray(0, 12),
    additionalData: new TextEncoder().encode(aad),
  };
  return new Uint8Array(await crypto.subtle.decrypt(params, key, data.subarray(12)));
}
"#)]
extern "C" {
    fn rest(ms: u32) -> js_sys::Promise;
    fn open_db(name: &str) -> js_sys::Promise;
    fn get(db: &JsValue, key: &str) -> js_sys::Promise;
    fn put(db: &JsValue, key: &str, value: &str) -> js_sys::Promise;
    fn remove(db: &JsValue, key: &str) -> js_sys::Promise;
    fn seal(db: &JsValue, aad: &str, plain: &[u8]) -> js_sys::Promise;
    fn open(db: &JsValue, aad: &str, data: &[u8]) -> js_sys::Promise;
    fn put_unless(db: &JsValue, guard: &str, key: &str, value: &str) -> js_sys::Promise;
    fn put_if(db: &JsValue, guard: &str, key: &str, value: &str, last: &str) -> js_sys::Promise;
    fn keys(db: &JsValue, prefix: &str) -> js_sys::Promise;
    fn drop_key_unless(db: &JsValue, prefix: &str) -> js_sys::Promise;
}

/// What a rejected promise says.
fn message(value: &JsValue) -> String {
    value
        .dyn_ref::<js_sys::Error>()
        .map_or_else(|| format!("{value:?}"), |e| String::from(e.message()))
}

async fn wait(what: &str, promise: js_sys::Promise) -> Result<JsValue, KeyStoreError> {
    JsFuture::from(promise)
        .await
        .map_err(|e| KeyStoreError(format!("{what}: {}", message(&e))))
}

/// The records of an `IndexedDB` database.
pub struct IdbBackend {
    db: JsValue,
}

/// How long the writer of the keys rests, in milliseconds. A copy of all keys takes a phone a
/// noticeable part of this.
const REST: u32 = 250;

impl Backend for IdbBackend {
    fn rest(&self) -> LocalBoxFuture<'_, ()> {
        Box::pin(async {
            let _ = JsFuture::from(rest(REST)).await;
        })
    }

    fn get<'a>(
        &'a self,
        key: &'a str,
    ) -> LocalBoxFuture<'a, Result<Option<String>, KeyStoreError>> {
        Box::pin(async move { Ok(wait("IndexedDB", get(&self.db, key)).await?.as_string()) })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        value: &'a str,
    ) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        Box::pin(async move { wait("IndexedDB", put(&self.db, key, value)).await.map(drop) })
    }

    fn delete<'a>(&'a self, key: &'a str) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        Box::pin(async move { wait("IndexedDB", remove(&self.db, key)).await.map(drop) })
    }

    fn put_unless<'a>(
        &'a self,
        guard: &'a str,
        key: &'a str,
        value: &'a str,
    ) -> LocalBoxFuture<'a, Result<bool, KeyStoreError>> {
        Box::pin(async move {
            let stored = wait("IndexedDB", put_unless(&self.db, guard, key, value)).await?;
            Ok(stored.as_bool().unwrap_or(false))
        })
    }

    fn put_if<'a>(
        &'a self,
        guard: &'a str,
        key: &'a str,
        value: &'a str,
        last: u64,
    ) -> LocalBoxFuture<'a, Result<Put, KeyStoreError>> {
        Box::pin(async move {
            let last = last.to_string();
            let put = wait("IndexedDB", put_if(&self.db, guard, key, value, &last)).await?;
            Ok(match put.as_f64() {
                Some(0.0) => Put::Stored,
                Some(1.0) => Put::Guarded,
                _ => Put::Newer,
            })
        })
    }

    fn keys<'a>(
        &'a self,
        prefix: &'a str,
    ) -> LocalBoxFuture<'a, Result<Vec<String>, KeyStoreError>> {
        Box::pin(async move {
            let found = wait("IndexedDB", keys(&self.db, prefix)).await?;
            Ok(js_sys::Array::from(&found)
                .iter()
                .filter_map(|k| k.as_string())
                .collect())
        })
    }

    fn drop_key_unless<'a>(
        &'a self,
        prefix: &'a str,
    ) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        Box::pin(async move {
            wait("IndexedDB", drop_key_unless(&self.db, prefix))
                .await
                .map(drop)
        })
    }
}

/// AES-GCM under the non-extractable local storage key of the database.
pub struct WebCipher {
    db: JsValue,
}

impl Cipher for WebCipher {
    fn seal<'a>(
        &'a self,
        aad: &'a str,
        plain: &'a [u8],
    ) -> LocalBoxFuture<'a, Result<Vec<u8>, KeyStoreError>> {
        Box::pin(async move {
            let sealed = wait("encrypting", seal(&self.db, aad, plain)).await?;
            Ok(js_sys::Uint8Array::new(&sealed).to_vec())
        })
    }

    fn open<'a>(
        &'a self,
        aad: &'a str,
        sealed: &'a [u8],
    ) -> LocalBoxFuture<'a, Result<Vec<u8>, KeyStoreError>> {
        Box::pin(async move {
            let plain = wait("decrypting", open(&self.db, aad, sealed)).await?;
            Ok(js_sys::Uint8Array::new(&plain).to_vec())
        })
    }
}

/// The browser's local store.
pub type WebStore = EncryptedStore<WebCipher, IdbBackend>;

/// Opens (or creates) the `IndexedDB` database `name`. Its local storage key is made when the
/// first record is sealed.
///
/// # Errors
///
/// If there is no `IndexedDB` or it refuses.
pub async fn open_web_store(name: &str) -> Result<WebStore, KeyStoreError> {
    let db = wait("opening IndexedDB", open_db(name)).await?;
    Ok(EncryptedStore::new(
        WebCipher { db: db.clone() },
        IdbBackend { db },
    ))
}
