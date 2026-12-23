// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A session that the server ended: its keys are deleted, and only what is needed to say who
//! signed the device out stays ([`harmony_client::chat::SignedOutTrace`]).

use std::rc::Rc;

use harmony_client::chat::{SignedOutBy, SignedOutTrace, signed_out_trace};
use serde::{Deserialize, Serialize};

use crate::keystore::{KeyStore, KeyStoreError};
use crate::localstore::{Backend, Cipher, EncryptedStore, EngineStore, engine_record};

#[derive(Default, Serialize, Deserialize)]
struct Note {
    trace: Option<SignedOutTrace>,
    by: Option<SignedOutBy>,
}

/// Deletes the session `session_id` saved under `name` and notes its trace.
pub(crate) async fn end<C: Cipher, B: Backend>(
    store: &Rc<EncryptedStore<C, B>>,
    name: &str,
    session_id: &str,
) -> Result<(), KeyStoreError> {
    let saved = store.load(name).await.ok().flatten();
    let Some(saved) = saved.filter(|s| s.session_id == session_id) else {
        // Signed out here already, or signed in again since.
        return store.forget(name, Some(session_id)).await;
    };
    let record = engine_record(&saved.fid, &saved.session_id);
    // It only reads, so nothing has to write.
    let trace = match EngineStore::open(Rc::clone(store), record).await {
        Ok((engine, _)) => signed_out_trace(&saved.server_url, engine).ok(),
        Err(_) => None,
    };
    let note = Note { trace, by: None };
    store.forget(name, Some(session_id)).await?;
    write(store, &note).await?;
    // At once, while the server can be reached.
    ask(store).await.map(drop)
}

/// The note of an ended session, asking who did it if that is not known yet. The outer `None`:
/// no session was ended.
pub(crate) async fn ask<C: Cipher, B: Backend>(
    store: &EncryptedStore<C, B>,
) -> Result<Option<Option<SignedOutBy>>, KeyStoreError> {
    let Some(text) = store.ended_note().await? else {
        return Ok(None);
    };
    let mut note: Note = serde_json::from_str(&text).unwrap_or_default();
    if note.by.is_none()
        && let Some(trace) = &note.trace
        && let Ok(Some(by)) = trace.signed_out_by().await
    {
        note.by = Some(by);
        write(store, &note).await?;
    }
    Ok(Some(note.by))
}

async fn write<C: Cipher, B: Backend>(
    store: &EncryptedStore<C, B>,
    note: &Note,
) -> Result<(), KeyStoreError> {
    let text = serde_json::to_string(note).expect("a note is representable as JSON");
    store.set_ended_note(&text).await
}
