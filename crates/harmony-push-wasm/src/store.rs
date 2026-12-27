// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The app's encrypted store in `IndexedDB` (`harmony_wasm::webstore`), read only: every write
//! fails, no database is made where there is none, and no local storage key.

use harmony_wasm::keystore::{KeyStoreError, LocalBoxFuture};
use harmony_wasm::localstore::{Backend, Cipher, EncryptedStore, Put};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

#[wasm_bindgen(inline_js = r#"
function done(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

// Undefined where the app has made no database: opening it must not make one.
export function open_existing(name) {
  return new Promise((resolve, reject) => {
    const request = globalThis.indexedDB.open(name);
    let missing = false;
    request.onupgradeneeded = () => {
      missing = true;
      request.transaction.abort();
    };
    request.onsuccess = () => {
      // An app that needs a newer version of it waits for nobody here.
      request.result.onversionchange = () => request.result.close();
      resolve(request.result);
    };
    request.onerror = () => (missing ? resolve(undefined) : reject(request.error));
  });
}

export function read(db, store, key) {
  return done(db.transaction(store, "readonly").objectStore(store).get(key));
}

export async function unseal(db, aad, sealed) {
  // A copy: the view into the wasm memory is detached when that grows.
  const data = sealed.slice();
  const key = await read(db, "keys", "local");
  if (!key) throw new Error("there is no local storage key");
  const additionalData = new TextEncoder().encode(aad);
  const params = { name: "AES-GCM", iv: data.subarray(0, 12), additionalData };
  return new Uint8Array(await crypto.subtle.decrypt(params, key, data.subarray(12)));
}

export function close_db(db) {
  db.close();
}
"#)]
extern "C" {
    fn open_existing(name: &str) -> js_sys::Promise;
    fn read(db: &JsValue, store: &str, key: &str) -> js_sys::Promise;
    fn unseal(db: &JsValue, aad: &str, sealed: &[u8]) -> js_sys::Promise;
    fn close_db(db: &JsValue);
}

async fn wait(what: &str, promise: js_sys::Promise) -> Result<JsValue, KeyStoreError> {
    JsFuture::from(promise).await.map_err(|e| {
        let why = e
            .dyn_ref::<js_sys::Error>()
            .map_or_else(|| format!("{e:?}"), |e| String::from(e.message()));
        KeyStoreError(format!("{what}: {why}"))
    })
}

fn refused<'a, T: 'a>() -> LocalBoxFuture<'a, Result<T, KeyStoreError>> {
    Box::pin(async { Err(KeyStoreError("this store is only read".into())) })
}

/// An open database, closed when nobody reads it any more: an open one would hold up the app.
struct Db(JsValue);

impl Drop for Db {
    fn drop(&mut self) {
        close_db(&self.0);
    }
}

pub struct ReadOnly(std::rc::Rc<Db>);

impl Backend for ReadOnly {
    fn get<'a>(
        &'a self,
        key: &'a str,
    ) -> LocalBoxFuture<'a, Result<Option<String>, KeyStoreError>> {
        Box::pin(async move {
            let found = wait("IndexedDB", read(&self.0.0, "records", key)).await?;
            Ok(found.as_string())
        })
    }

    fn put<'a>(&'a self, _: &'a str, _: &'a str) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        refused()
    }

    fn delete<'a>(&'a self, _: &'a str) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        refused()
    }

    fn put_unless<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a str,
    ) -> LocalBoxFuture<'a, Result<bool, KeyStoreError>> {
        refused()
    }

    fn put_if<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a str,
        _: u64,
    ) -> LocalBoxFuture<'a, Result<Put, KeyStoreError>> {
        refused()
    }

    fn keys<'a>(&'a self, _: &'a str) -> LocalBoxFuture<'a, Result<Vec<String>, KeyStoreError>> {
        refused()
    }

    fn drop_key_unless<'a>(&'a self, _: &'a str) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        refused()
    }
}

impl Cipher for ReadOnly {
    fn seal<'a>(
        &'a self,
        _: &'a str,
        _: &'a [u8],
    ) -> LocalBoxFuture<'a, Result<Vec<u8>, KeyStoreError>> {
        refused()
    }

    fn open<'a>(
        &'a self,
        aad: &'a str,
        sealed: &'a [u8],
    ) -> LocalBoxFuture<'a, Result<Vec<u8>, KeyStoreError>> {
        Box::pin(async move {
            let plain = wait("decrypting", unseal(&self.0.0, aad, sealed)).await?;
            Ok(js_sys::Uint8Array::new(&plain).to_vec())
        })
    }
}

pub type ReadStore = EncryptedStore<ReadOnly, ReadOnly>;

/// The database `name`, if there is one.
pub async fn open_read_store(name: &str) -> Result<Option<ReadStore>, KeyStoreError> {
    let db = wait("opening IndexedDB", open_existing(name)).await?;
    if db.is_undefined() {
        return Ok(None);
    }
    let db = std::rc::Rc::new(Db(db));
    Ok(Some(EncryptedStore::new(
        ReadOnly(std::rc::Rc::clone(&db)),
        ReadOnly(db),
    )))
}
