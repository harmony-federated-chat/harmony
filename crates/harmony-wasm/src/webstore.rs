// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The browser side of the local store ([`crate::localstore`]): records in `IndexedDB`, sealed
//! with AES-GCM under the device's local storage key (harmony-chat §4.6.2).
//!
//! The key is a non-extractable `WebCrypto` key made the first time the database is opened and
//! kept in the database itself: `IndexedDB` stores a `CryptoKey` as an object, and script can use
//! it but never read its bytes. Each record is sealed with a fresh 96-bit IV, which is put in
//! front of the ciphertext. The few calls to `IndexedDB` and `WebCrypto` are plain JavaScript
//! below; both are globals in browsers, and in Node `crypto.subtle` is too (an `IndexedDB` must
//! be provided there, for example by `fake-indexeddb`).

use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

use crate::keystore::{KeyStoreError, LocalBoxFuture};
use crate::localstore::{Backend, Cipher, EncryptedStore};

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

export async function seal(key, aad, plain) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const params = { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(aad) };
  const sealed = new Uint8Array(await crypto.subtle.encrypt(params, key, plain));
  const out = new Uint8Array(12 + sealed.length);
  out.set(iv);
  out.set(sealed, 12);
  return out;
}

export async function open(key, aad, data) {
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
    fn open_db(name: &str) -> js_sys::Promise;
    fn local_key(db: &JsValue) -> js_sys::Promise;
    fn get(db: &JsValue, key: &str) -> js_sys::Promise;
    fn put(db: &JsValue, key: &str, value: &str) -> js_sys::Promise;
    fn remove(db: &JsValue, key: &str) -> js_sys::Promise;
    fn seal(key: &JsValue, aad: &str, plain: &[u8]) -> js_sys::Promise;
    fn open(key: &JsValue, aad: &str, data: &[u8]) -> js_sys::Promise;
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

impl Backend for IdbBackend {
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
}

/// AES-GCM under the non-extractable local storage key.
pub struct WebCipher {
    key: JsValue,
}

impl Cipher for WebCipher {
    fn seal<'a>(
        &'a self,
        aad: &'a str,
        plain: &'a [u8],
    ) -> LocalBoxFuture<'a, Result<Vec<u8>, KeyStoreError>> {
        Box::pin(async move {
            let sealed = wait("encrypting", seal(&self.key, aad, plain)).await?;
            Ok(js_sys::Uint8Array::new(&sealed).to_vec())
        })
    }

    fn open<'a>(
        &'a self,
        aad: &'a str,
        sealed: &'a [u8],
    ) -> LocalBoxFuture<'a, Result<Vec<u8>, KeyStoreError>> {
        Box::pin(async move {
            let plain = wait("decrypting", open(&self.key, aad, sealed)).await?;
            Ok(js_sys::Uint8Array::new(&plain).to_vec())
        })
    }
}

/// The browser's local store.
pub type WebStore = EncryptedStore<WebCipher, IdbBackend>;

/// Opens (or creates) the `IndexedDB` database `name` and its local storage key.
///
/// # Errors
///
/// If there is no `IndexedDB` or it refuses.
pub async fn open_web_store(name: &str) -> Result<WebStore, KeyStoreError> {
    let db = wait("opening IndexedDB", open_db(name)).await?;
    let key = wait("the local storage key", local_key(&db)).await?;
    Ok(EncryptedStore::new(WebCipher { key }, IdbBackend { db }))
}
