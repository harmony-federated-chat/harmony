// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! What a push is about, for the service worker of the web client (chat spec §2.21): it reads the
//! message with the keys that the app stored in this browser ([`harmony_client::chat::Peek`]), and
//! writes nothing. The database is only read ([`store`]), and no key is made in it.

use harmony_client::chat::PeekNews;
use serde_json::{Value, json};

#[cfg(target_arch = "wasm32")]
mod store;

/// `news` for the notification: each line's text without formatting, spoilers hidden and the
/// mentioned people by name.
#[must_use]
pub fn news_json(news: &PeekNews) -> Value {
    let lines: Vec<Value> = (news.lines.iter())
        .map(|line| {
            let name_of = |fid: &str| line.names.get(fid).cloned();
            json!({
                "id": line.id,
                "by": line.by,
                "webhook": line.webhook,
                "text": harmony_wasm::markdown_to_plain_text_with(&line.text, &name_of),
                "sticker": line.sticker,
                "files": line.files,
            })
        })
        .collect();
    json!({
        "community": news.community,
        "channel": news.channel,
        "group": news.group,
        "lines": lines,
    })
}

#[cfg(target_arch = "wasm32")]
mod js {
    use std::cell::RefCell;
    use std::sync::Arc;

    use harmony_client::certs::HttpCertResolver;
    use harmony_client::chat::{Peek, PushPayload, StaticTokenSource};
    use harmony_client::login::Hsat;
    use harmony_e2ee::MemoryStore;
    use harmony_wasm::keystore::KeyStore as _;
    use harmony_wasm::localstore::engine_record;
    use wasm_bindgen::prelude::*;

    use crate::store::{ReadStore, open_read_store};

    #[wasm_bindgen(typescript_custom_section)]
    const TYPES: &str = r#"
/** What a push is about; the newest message is the last line. */
export interface PushNews {
  /** The community; `null` for a DM. */
  community: string | null;
  /** The channel, or the name of a group. */
  channel: string | null;
  group: boolean;
  /** Text without formatting; `files`: the MIME types of the attachments. */
  lines: { id: string; by: string; webhook: boolean; text: string; sticker: boolean; files: string[] }[];
}
"#;

    /// Who a push makes this device ask: the *author's* home server, for the certificates and the
    /// approval of their devices, as the app does while it is open. That server so learns this
    /// device's address and that the push came, with the app closed too (spec §2.21.5). To change
    /// that, change this function: it is the only place where the reader gets its resolver.
    ///
    /// The answers are kept while the worker lives (by the resolver, which also knows how long each
    /// is good for), so not every push asks again.
    fn resolver_for(domain: &str, server_url: &str) -> HttpCertResolver {
        thread_local! {
            static KEPT: RefCell<Option<(String, HttpCertResolver)>> = const { RefCell::new(None) };
        }
        KEPT.with_borrow_mut(|kept| match kept {
            Some((of, resolver)) if of == server_url => resolver.clone(),
            _ => {
                let new =
                    HttpCertResolver::new(reqwest::Client::new()).with_server(domain, server_url);
                *kept = Some((server_url.to_owned(), new.clone()));
                new
            }
        })
    }

    fn error(err: impl std::fmt::Display) -> JsError {
        JsError::new(&err.to_string())
    }

    /// Reads for one push, on a copy of what the app stored.
    #[wasm_bindgen]
    pub struct PushReader {
        store: ReadStore,
        name: String,
        session_id: String,
        peek: Peek,
    }

    #[wasm_bindgen]
    impl PushReader {
        /// The session saved as `name` in the database `database`; `undefined` if nobody is signed
        /// in there.
        #[allow(clippy::missing_errors_doc)]
        pub async fn open(database: String, name: String) -> Result<Option<PushReader>, JsError> {
            let Some(store) = open_read_store(&database).await.map_err(error)? else {
                return Ok(None);
            };
            let Some(session) = store.load(&name).await.map_err(error)? else {
                return Ok(None);
            };
            let record = engine_record(&session.fid, &session.session_id);
            let Some(state) = store.get(&record).await.map_err(error)? else {
                return Ok(None);
            };
            let state = MemoryStore::import(&state).map_err(error)?;
            let cert = session.cert().map_err(error)?;
            let domain = (cert.fid())
                .ok_or_else(|| JsError::new("the certificate names no FID"))?
                .host();
            let resolver = resolver_for(&domain, &session.server_url);
            let tokens = StaticTokenSource::from_hsat(
                &Hsat::new(session.hsat.clone()),
                session.signing_key().map_err(error)?,
                cert,
            );
            let peek = Peek::new(
                &session.server_url,
                &domain,
                Arc::new(tokens),
                state,
                Arc::new(resolver),
            )
            .map_err(error)?;
            Ok(Some(Self {
                store,
                name,
                session_id: session.session_id.clone(),
                peek,
            }))
        }

        /// Signs in at another server than the home server, which ends the session that this device
        /// had there: only while no tab runs the client, and none can start.
        #[allow(clippy::missing_errors_doc)]
        pub async fn connect(&mut self, host: String) -> Result<(), JsError> {
            self.peek.connect(&host).await.map_err(error)
        }

        /// What the push `payload` (JSON) is about. `since`: the oldest message of the
        /// notification on screen. Rejects with why nothing is to be said.
        #[allow(clippy::missing_errors_doc)]
        #[wasm_bindgen(unchecked_return_type = "PushNews")]
        pub async fn read(
            &self,
            payload: String,
            since: Option<String>,
        ) -> Result<JsValue, JsError> {
            let payload: PushPayload = serde_json::from_str(&payload).map_err(error)?;
            let news = (self.peek.read(&payload, since.as_deref()))
                .await
                .map_err(error)?;
            let text = crate::news_json(&news).to_string();
            js_sys::JSON::parse(&text).map_err(|_| JsError::new("not JSON"))
        }

        /// Whether the session is still there: a sign-out may have come meanwhile.
        #[wasm_bindgen(js_name = signedIn)]
        pub async fn signed_in(&self) -> bool {
            matches!(self.store.load(&self.name).await,
                Ok(Some(session)) if session.session_id == self.session_id)
        }
    }
}

#[cfg(test)]
mod tests {
    use harmony_client::chat::PeekLine;

    use super::*;

    #[test]
    fn text_is_plain_with_names_and_hidden_spoilers() {
        let line = PeekLine {
            id: "m".into(),
            by: "Ada".into(),
            webhook: false,
            text: "**hi** <@bob@b.test>, ||he dies||".into(),
            names: [("bob@b.test".to_owned(), "Bob".to_owned())].into(),
            sticker: false,
            files: vec!["image/png".into()],
        };
        let news = PeekNews {
            community: None,
            channel: None,
            group: false,
            lines: vec![line],
        };
        let json = news_json(&news);
        assert_eq!(json["lines"][0]["text"], "hi @Bob, ▮▮▮");
        assert_eq!(json["lines"][0]["by"], "Ada");
        assert_eq!(json["lines"][0]["files"][0], "image/png");
    }
}
