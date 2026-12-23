// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A session that the user did not sign out of, but the server may have ended. Its keys are
//! deleted once the server has said so twice, some time apart ([`EndCheck`]); then only what is
//! needed to say who signed the device out stays ([`harmony_client::chat::SignedOutTrace`]).

use std::rc::Rc;

use harmony_client::chat::{SignedOutBy, SignedOutTrace, signed_out_trace};
use harmony_client::login::{EndCheck, EndVerdict, SessionsClient};
use serde::{Deserialize, Serialize};

use crate::keystore::{KeyStore, KeyStoreError, StoredSession};
use crate::localstore::{Backend, Cipher, EncryptedStore, EngineStore, engine_record};

#[derive(Default, Serialize, Deserialize)]
struct Note {
    trace: Option<SignedOutTrace>,
    by: Option<SignedOutBy>,
    /// The session it is about.
    #[serde(default)]
    session_id: String,
    /// What the server said so far.
    #[serde(default)]
    check: EndCheck,
}

/// What became of the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Checked {
    /// The server accepts it.
    GoesOn,
    /// The server did not say.
    Unknown,
    /// The server said for the first time that it is over: everything is still there.
    Ended,
    /// The session and its keys are deleted.
    Deleted,
}

#[cfg(target_arch = "wasm32")]
impl Checked {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::GoesOn => "goesOn",
            Self::Unknown => "unknown",
            Self::Ended => "ended",
            Self::Deleted => "deleted",
        }
    }
}

/// Asks the server whether the session `session_id` saved under `name` is over, and deletes it
/// when that is certain. `client` gives the client for its session calls.
pub(crate) async fn check<C: Cipher, B: Backend>(
    store: &Rc<EncryptedStore<C, B>>,
    name: &str,
    session_id: &str,
    client: impl FnOnce(&StoredSession) -> Result<SessionsClient, KeyStoreError>,
) -> Result<Checked, KeyStoreError> {
    let Some(saved) = (store.load(name).await?).filter(|s| s.session_id == session_id) else {
        // Signed out here already, or signed in again since.
        store.forget(name, Some(session_id)).await?;
        return Ok(Checked::Deleted);
    };
    let sessions = client(&saved)?;
    let mut note = note_of(store, session_id).await?;
    let verdict = note.check.ask(&sessions).await;
    let checked = settle(store, name, &saved, note, verdict).await?;
    if matches!(checked, Checked::Ended | Checked::Deleted) {
        // At once, while the server can be reached.
        ask(store).await?;
    }
    Ok(checked)
}

/// The server accepted the session `session_id`: what it said before does not count any more.
pub(crate) async fn goes_on<C: Cipher, B: Backend>(
    store: &EncryptedStore<C, B>,
    session_id: &str,
) -> Result<(), KeyStoreError> {
    let noted = note_of(store, session_id).await?;
    if noted.check != EndCheck::default() {
        store.drop_ended_note().await?;
    }
    Ok(())
}

async fn note_of<C: Cipher, B: Backend>(
    store: &EncryptedStore<C, B>,
    session_id: &str,
) -> Result<Note, KeyStoreError> {
    let noted = (store.ended_note().await?)
        .and_then(|text| serde_json::from_str::<Note>(&text).ok())
        .filter(|note| note.session_id == session_id);
    Ok(noted.unwrap_or_else(|| Note {
        session_id: session_id.to_owned(),
        ..Note::default()
    }))
}

/// Does what follows from `verdict`; `note` has taken it already.
async fn settle<C: Cipher, B: Backend>(
    store: &Rc<EncryptedStore<C, B>>,
    name: &str,
    saved: &StoredSession,
    mut note: Note,
    verdict: EndVerdict,
) -> Result<Checked, KeyStoreError> {
    let checked = match verdict {
        EndVerdict::Unknown => return Ok(Checked::Unknown),
        EndVerdict::GoesOn => {
            store.drop_ended_note().await?;
            return Ok(Checked::GoesOn);
        }
        EndVerdict::Ended => Checked::Ended,
        EndVerdict::EndedForGood => Checked::Deleted,
    };
    if note.trace.is_none() {
        let record = engine_record(&saved.fid, &saved.session_id);
        // It only reads, so nothing has to write.
        note.trace = match EngineStore::open(Rc::clone(store), record).await {
            Ok((engine, _)) => signed_out_trace(&saved.server_url, engine).ok(),
            Err(_) => None,
        };
    }
    if checked == Checked::Deleted {
        store.forget(name, Some(&saved.session_id)).await?;
    }
    write(store, &note).await?;
    Ok(checked)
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

#[cfg(test)]
mod tests {
    use harmony_client::login::SessionAnswer;

    use super::*;
    use crate::localstore::tests::{ready, session, signed_in_store};

    /// Lets the server answer at `now` (ms).
    fn hear<C: Cipher, B: Backend>(
        store: &Rc<EncryptedStore<C, B>>,
        answer: SessionAnswer,
        now: u64,
    ) -> Checked {
        let saved = session();
        let mut note = ready(note_of(store, &saved.session_id)).unwrap();
        let verdict = note.check.hear(answer, now);
        ready(settle(store, "default", &saved, note, verdict)).unwrap()
    }

    /// Q1, Q2: one answer deletes nothing, the second does, also after a restart.
    #[test]
    fn the_keys_go_after_the_second_answer() {
        let (backend, open, engine) = signed_in_store();
        let kept = || {
            let raw = |key: &str| backend.raw(key).is_some();
            assert_eq!(raw("session/default"), raw(&engine));
            assert_eq!(raw("session/default"), !backend.key_dropped());
            raw("session/default")
        };
        assert_eq!(hear(&open(), SessionAnswer::Unknown, 1), Checked::Unknown);
        assert_eq!(backend.raw("ended"), None);
        assert_eq!(hear(&open(), SessionAnswer::Ended, 1000), Checked::Ended);
        assert!(kept() && backend.raw("ended").is_some());
        assert_eq!(
            hear(&open(), SessionAnswer::Unknown, 90_000),
            Checked::Unknown
        );
        assert_eq!(hear(&open(), SessionAnswer::Ended, 30_000), Checked::Ended);
        assert!(kept());
        assert_eq!(
            hear(&open(), SessionAnswer::Ended, 31_000),
            Checked::Deleted
        );
        assert!(!kept());
        // Who did it can still be asked.
        assert!(backend.raw("ended").is_some());
    }

    #[test]
    fn a_session_that_is_accepted_in_between_starts_anew() {
        let (backend, open, _) = signed_in_store();
        for clear in [true, false] {
            assert_eq!(hear(&open(), SessionAnswer::Ended, 1000), Checked::Ended);
            if clear {
                ready(goes_on(&open(), &session().session_id)).unwrap();
            } else {
                assert_eq!(hear(&open(), SessionAnswer::GoesOn, 2000), Checked::GoesOn);
            }
            assert_eq!(backend.raw("ended"), None);
            assert_eq!(hear(&open(), SessionAnswer::Ended, 99_000), Checked::Ended);
            ready(goes_on(&open(), &session().session_id)).unwrap();
        }
    }

    /// Q7: the second tab finds the session deleted already, and leaves the note alone.
    #[test]
    fn a_second_tab_leaves_the_note_who_signed_out_the_device() {
        let (backend, open, _) = signed_in_store();
        hear(&open(), SessionAnswer::Ended, 1000);
        assert_eq!(
            hear(&open(), SessionAnswer::Ended, 31_000),
            Checked::Deleted
        );
        let note = backend.raw("ended").unwrap();
        let (store, id) = (open(), session().session_id);
        let again = check(&store, "default", &id, |_| unreachable!());
        assert_eq!(ready(again).unwrap(), Checked::Deleted);
        assert_eq!(backend.raw("ended"), Some(note));
    }
}
