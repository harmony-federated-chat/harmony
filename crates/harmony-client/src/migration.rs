// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Migrations (core §12) from the client's side.
//!
//! - Pure helpers: [`resign_archive`] re-signs the batches of an export with the new actor's key
//!   (§12.5 step 3), [`key_trials`] answers a challenge string (§4.6).
//! - [`MigrationClient`] speaks the routes with a bearer token: an HSAT, or an FSAT when the
//!   actor is a guest of the server it talks to (the new actor re-signing messages that the old
//!   home server stores, §12.3). Exporting and deleting an account are sensitive actions
//!   (§6.6): pass a [`StepUpPrompt`].
//!
//! Moving *to another server* is, in the SDK, a sequence the application drives: export at the
//! old server, `resign_archive`, `import` at the new one, then redirect and `delete_account`
//! (see `docs/spec-notes.md`, §12). The desktop app offers export, delete and the redirect
//! steps of a move (Settings, Account); it does not copy messages or memberships yet.

use harmony_core::{
    certs::{IdCert, Serial},
    challenge::{ChallengeString, KeyTrialRequest},
    fid::Fid,
    keys::SigningKey,
    migration::{BatchError, ExportArchive, MessageBatch, resign_batch},
};

/// The page of the web app at `web_url` where the account `new` finishes a move from `old`. It
/// only fills the form in there: the person confirms. `None` for an address a client may not
/// open (`address`).
#[must_use]
pub fn finish_move_link(web_url: &str, old: &Fid, new: &Fid) -> Option<String> {
    let base = crate::address::server_address(web_url).ok()?;
    let mut url = url::Url::parse(&format!("{base}/settings")).ok()?;
    url.query_pairs_mut()
        .append_pair("finish-move", &old.to_string())
        .append_pair("as", &new.to_string());
    Some(url.into())
}

/// Answers a challenge string with one key trial per certificate key (core §6.8, §12.1.1).
///
/// # Errors
///
/// If `challenge` is not a challenge string.
pub fn key_trials(
    challenge: &str,
    fid: &Fid,
    keys: &[(Serial, &SigningKey)],
) -> Result<Vec<KeyTrialRequest>, harmony_core::challenge::ChallengeError> {
    let parsed = ChallengeString::parse(challenge.as_bytes())?;
    Ok(keys
        .iter()
        .map(|(serial, key)| KeyTrialRequest::new(&parsed, key, fid.clone(), serial.clone()))
        .collect())
}

/// Re-signs every batch of `archive` with the new actor's certificate and key, leaving what is
/// not a message batch as it is. The old signatures are checked first: a tampered export is
/// refused rather than re-signed.
///
/// # Errors
///
/// [`BatchError`] for a batch whose old signatures do not verify, or content that cannot be
/// signed.
pub fn resign_archive(
    archive: &ExportArchive,
    cert: &IdCert,
    fid: &Fid,
    session_id: &str,
    key: &SigningKey,
) -> Result<ExportArchive, BatchError> {
    let messages = archive
        .messages
        .iter()
        .map(|batch| {
            batch.verify()?;
            resign_batch(batch, cert, &fid.to_string(), session_id, key)
        })
        .collect::<Result<Vec<MessageBatch>, _>>()?;
    Ok(ExportArchive {
        messages,
        // The old certificates and key backups belong to the old actor.
        certs: Vec::new(),
        crypt_certs: Vec::new(),
        rawr: archive.rawr.clone(),
    })
}

pub use native::{MigrationClient, Page, RawrRef, new_export_name};

mod native {
    use std::time::Duration;

    use harmony_core::{
        fid::Fid,
        keys::SigningKey,
        migration::{AccessProperties, ExportArchive, MessageBatch, ResigningKey, resign_batch},
    };
    use reqwest::Method;
    use serde::Deserialize;
    use serde_json::{Value, json};

    use super::key_trials;
    use crate::login::{Hsat, LoginError, StepUpPrompt};
    use crate::services::authed;
    use harmony_core::certs::{IdCert, Serial};
    use harmony_core::session_id::SessionId;
    use harmony_e2ee::move_statement::MoveStatement;

    const CORE: &str = "/.p2/core/v1";
    const RAWR: &str = "/.p2/core/resource";

    fn protocol(why: impl std::fmt::Display) -> LoginError {
        LoginError::Protocol(why.to_string())
    }

    fn ensure(status: u16, body: &[u8]) -> Result<(), LoginError> {
        use std::fmt::Write as _;
        if (200..300).contains(&status) {
            return Ok(());
        }
        let value: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let mut detail = value["detail"].as_str().unwrap_or_default().to_owned();
        if let Some(errors) = value["errors"].as_array() {
            for e in errors {
                let _ = write!(
                    detail,
                    " [{}: {}]",
                    e["field"].as_str().unwrap_or(""),
                    e["message"].as_str().unwrap_or("")
                );
            }
        }
        let code = value["code"].as_str().unwrap_or_default().to_owned();
        Err(LoginError::Server {
            status,
            code,
            detail,
        })
    }

    /// A new name for a downloaded export: the form of core §12.7 (`export`, 20 random digits,
    /// the account), with `.tar.gz`.
    #[must_use]
    pub fn new_export_name(fid: &Fid) -> String {
        use rand::Rng as _;
        let mut rng = rand::rngs::OsRng;
        let digits: String = (0..20)
            .map(|_| char::from(b'0' + rng.gen_range(0..10u8)))
            .collect();
        format!(
            "{}.tar.gz",
            harmony_core::migration::export_file_name(fid, &digits)
        )
    }

    /// A page of messages to re-sign, with the server's limits.
    #[derive(Debug, Clone, Default)]
    pub struct Page {
        /// The batches; empty when nothing is left.
        pub batches: Vec<MessageBatch>,
        /// The largest body the server accepts when sending re-signed messages back, in bytes;
        /// `None` if the server has no limit (header absent or 0, core §12.4.2.1).
        pub body_limit: Option<usize>,
    }

    /// A stored resource.
    #[derive(Debug, Clone, Deserialize)]
    pub struct RawrRef {
        /// The identifier, valid on any server the resource moves to.
        pub id: String,
        /// Where this server serves it.
        pub url: String,
    }

    /// The migration routes of one server.
    #[derive(Clone, Debug)]
    pub struct MigrationClient {
        http: reqwest::Client,
        base: String,
        token: Hsat,
    }

    impl MigrationClient {
        /// Creates a client for the server at `server_url`; `token` is an HSAT, or an FSAT for
        /// a guest.
        ///
        /// # Errors
        ///
        /// If `server_url` is not an http(s) URL.
        pub fn new(
            http: reqwest::Client,
            server_url: &str,
            token: Hsat,
        ) -> Result<Self, LoginError> {
            Ok(Self {
                http,
                base: crate::login::base(server_url)?,
                token,
            })
        }

        fn core(&self, path: &str) -> String {
            format!("{}{CORE}{path}", self.base)
        }

        async fn call(
            &self,
            method: Method,
            path: &str,
            body: Option<&Value>,
        ) -> Result<(u16, Vec<u8>), LoginError> {
            authed(
                &self.http,
                &self.base,
                &self.token,
                method,
                &self.core(path),
                body,
                None,
            )
            .await
        }

        async fn json(
            &self,
            method: Method,
            path: &str,
            body: &Value,
        ) -> Result<Value, LoginError> {
            let (status, bytes) = self.call(method, path, Some(body)).await?;
            ensure(status, &bytes)?;
            serde_json::from_slice(&bytes).map_err(protocol)
        }

        // ----- Redirects (§12.2.1) -----

        /// The source side: asks for a redirect to `target` and passes the key trial with the
        /// keys of all the actor's active certificates (`keys`: serial and key of each), with
        /// the move statement (harmony-chat §8.4) signed by the first one, the key of the
        /// device `session_id`. Communities only move along if that device is approved.
        /// Returns the status (`confirmedBySource` or `active`).
        ///
        /// # Errors
        ///
        /// The server's refusal (the target is not a valid actor, a key is missing), and
        /// transport errors.
        pub async fn request_redirect(
            &self,
            source: &Fid,
            target: &Fid,
            session_id: &SessionId,
            keys: &[(Serial, &SigningKey)],
        ) -> Result<String, LoginError> {
            let (serial, key) = keys.first().ok_or_else(|| protocol("no key"))?;
            let statement = MoveStatement::sign(
                key,
                source,
                target,
                session_id,
                &serial.to_decimal(),
                crate::chat::now_ms(),
            )
            .map_err(protocol)?;
            let start = self
                .json(Method::POST, "/redirect", &json!({ "target": target }))
                .await?;
            let challenge = start["challenge"]
                .as_str()
                .ok_or_else(|| protocol("no challenge"))?;
            let trials = key_trials(challenge, source, keys).map_err(protocol)?;
            let done = self
                .json(
                    Method::PUT,
                    "/redirect",
                    &json!({ "target": target, "challenge": challenge, "trials": trials,
                        "statement": statement }),
                )
                .await?;
            Ok(done["status"].as_str().unwrap_or_default().to_owned())
        }

        /// The target side: confirms the redirect from `source`. The client's token is the
        /// proof (an FSAT when the target lives on another server).
        ///
        /// # Errors
        ///
        /// The server's refusal and transport errors.
        pub async fn confirm_redirect(&self, source: &Fid) -> Result<String, LoginError> {
            let done = self
                .json(
                    Method::POST,
                    "/redirect/confirm",
                    &json!({ "source": source }),
                )
                .await?;
            Ok(done["status"].as_str().unwrap_or_default().to_owned())
        }

        /// Removes the calling actor's redirect.
        ///
        /// # Errors
        ///
        /// Transport errors.
        pub async fn remove_redirect(&self) -> Result<(), LoginError> {
            let (status, bytes) = self.call(Method::DELETE, "/redirect", None).await?;
            ensure(status, &bytes)
        }

        // ----- Re-signing (§12.3, §12.4) -----

        /// The old actor allows `new` to re-sign its messages stored here with `allowed`
        /// keys, and passes the key trial with `keys` (serial and key of every certificate
        /// the server asks about). Returns when the permission ends (UNIX seconds).
        ///
        /// # Errors
        ///
        /// 409 if the server holds nothing to re-sign, 403 for a failed key trial.
        pub async fn grant_resigning(
            &self,
            old: &Fid,
            new: &Fid,
            allowed: &[ResigningKey],
            keys: &[(Serial, &SigningKey)],
        ) -> Result<u64, LoginError> {
            let start = self
                .json(
                    Method::POST,
                    "/resign/grants",
                    &json!({ "new": new, "allowedResigningKeys": allowed }),
                )
                .await?;
            let challenge = start["challenge"]
                .as_str()
                .ok_or_else(|| protocol("no challenge"))?;
            // Only the keys the server asked about.
            let wanted: Vec<String> = start["keys"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            let chosen: Vec<(Serial, &SigningKey)> = keys
                .iter()
                .filter(|(s, _)| wanted.contains(&s.to_decimal()))
                .map(|(s, k)| (s.clone(), *k))
                .collect();
            let trials = key_trials(challenge, old, &chosen).map_err(protocol)?;
            let done = self
                .json(
                    Method::PUT,
                    "/resign/grants",
                    &json!({ "new": new, "challenge": challenge, "trials": trials }),
                )
                .await?;
            done["expires"]
                .as_u64()
                .ok_or_else(|| protocol("no expires"))
        }

        /// Aborts the permission given to `new`.
        ///
        /// # Errors
        ///
        /// 404 if there is none.
        pub async fn abort_resigning(&self, new: &Fid) -> Result<(), LoginError> {
            let (status, bytes) = self
                .call(Method::DELETE, &api_path!("/resign/grants/{}", new), None)
                .await?;
            ensure(status, &bytes)
        }

        /// The next page of `old`'s messages that this actor may re-sign.
        ///
        /// # Errors
        ///
        /// 403 without an active permission.
        pub async fn next_to_resign(&self, old: &Fid, limit: usize) -> Result<Page, LoginError> {
            let (status, bytes) = self
                .call_raw_headers(
                    Method::GET,
                    &api_path!("/resign/{}?limit={}", old, limit),
                    None,
                )
                .await?;
            let limit_header = status.1;
            ensure(status.0, &bytes)?;
            let body_limit = limit_header.filter(|n| *n > 0);
            if status.0 == 204 {
                return Ok(Page {
                    batches: Vec::new(),
                    body_limit,
                });
            }
            let value: Value = serde_json::from_slice(&bytes).map_err(protocol)?;
            Ok(Page {
                batches: serde_json::from_value(value["batches"].clone()).map_err(protocol)?,
                body_limit,
            })
        }

        /// Like [`call`](Self::call) but also returns `X-P2-Return-Body-Size-Limit`.
        async fn call_raw_headers(
            &self,
            method: Method,
            path: &str,
            body: Option<&Value>,
        ) -> Result<((u16, Option<usize>), Vec<u8>), LoginError> {
            let mut request = self
                .http
                .request(method, self.core(path))
                .bearer_auth(self.token.expose());
            if let Some(body) = body {
                request = request.json(body);
            }
            let response = request.send().await?;
            let status = response.status().as_u16();
            let limit = response
                .headers()
                .get("x-p2-return-body-size-limit")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok());
            Ok(((status, limit), response.bytes().await?.to_vec()))
        }

        /// Sends re-signed batches. Returns the wait the server asks for before the next
        /// batch (`Retry-After`, core §12.4.2.2), if any. A 429 is returned as the error with
        /// that wait in `detail`; [`resign_all`](Self::resign_all) handles it.
        ///
        /// # Errors
        ///
        /// 422 with the rejected message ids in `detail`, 413 over the body limit, 429 too
        /// early.
        pub async fn send_resigned(
            &self,
            old: &Fid,
            batches: &[MessageBatch],
        ) -> Result<Option<Duration>, LoginError> {
            let response = self
                .http
                .post(self.core(&api_path!("/resign/{}", old)))
                .bearer_auth(self.token.expose())
                .json(&json!({ "batches": batches }))
                .send()
                .await?;
            let status = response.status().as_u16();
            let wait = response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .map(Duration::from_secs);
            let bytes = response.bytes().await?;
            if status == 429 {
                return Err(LoginError::Server {
                    status,
                    code: String::new(),
                    detail: format!("retry-after {}", wait.map_or(1, |w| w.as_secs())),
                });
            }
            ensure(status, &bytes)?;
            Ok(wait.filter(|w| !w.is_zero()))
        }

        /// Re-signs all of `old`'s messages that the grant covers, page by page, with the new
        /// actor's own certificate and key, honouring the server's body size limit and the
        /// pauses it asks for. Returns how many messages were re-signed.
        ///
        /// # Errors
        ///
        /// Whatever a step fails with; messages sent before stay re-signed.
        pub async fn resign_all(
            &self,
            old: &Fid,
            cert: &IdCert,
            fid: &Fid,
            session_id: &str,
            key: &SigningKey,
        ) -> Result<usize, LoginError> {
            let mut total = 0;
            loop {
                let page = self.next_to_resign(old, 100).await?;
                if page.batches.is_empty() {
                    return Ok(total);
                }
                for batch in &page.batches {
                    batch.verify().map_err(protocol)?;
                }
                let resigned: Vec<MessageBatch> = page
                    .batches
                    .iter()
                    .map(|b| resign_batch(b, cert, &fid.to_string(), session_id, key))
                    .collect::<Result<_, _>>()
                    .map_err(protocol)?;
                // Split what is over the server's body limit (a page may exceed it once signed).
                let mut parts: Vec<Vec<MessageBatch>> = vec![resigned];
                if let Some(limit) = page.body_limit {
                    parts = split_to_limit(parts.remove(0), limit);
                }
                for part in parts {
                    let count: usize = part.iter().map(|b| b.messages.len()).sum();
                    loop {
                        match self.send_resigned(old, &part).await {
                            Ok(wait) => {
                                total += count;
                                if let Some(wait) = wait {
                                    crate::rt::sleep(wait).await;
                                }
                                break;
                            }
                            Err(LoginError::Server {
                                status: 429,
                                detail,
                                ..
                            }) => {
                                let secs = detail
                                    .rsplit(' ')
                                    .next()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(1);
                                crate::rt::sleep(Duration::from_secs(secs)).await;
                            }
                            Err(other) => return Err(other),
                        }
                    }
                }
            }
        }

        // ----- Export, import, delete (§12.5, §12.7) -----

        /// Downloads the actor's data as a `.tar.gz` (a sensitive action: `prompt` asks the
        /// user to confirm).
        ///
        /// # Errors
        ///
        /// A missing or failed confirmation, and transport errors.
        pub async fn export(&self, prompt: Option<&StepUpPrompt>) -> Result<Vec<u8>, LoginError> {
            let (status, bytes) = authed(
                &self.http,
                &self.base,
                &self.token,
                Method::POST,
                &self.core("/export"),
                None,
                prompt,
            )
            .await?;
            ensure(status, &bytes)?;
            Ok(bytes)
        }

        /// Imports an archive (as built by [`ExportArchive::to_tar_gz`]). Returns the server's
        /// report: `{messages, rawr, skipped}`.
        ///
        /// # Errors
        ///
        /// 422 if the server cannot verify the data.
        pub async fn import(&self, archive: &ExportArchive) -> Result<Value, LoginError> {
            let bytes = archive.to_tar_gz().map_err(protocol)?;
            let response = self
                .http
                .post(self.core("/import"))
                .bearer_auth(self.token.expose())
                .header("content-type", "application/gzip")
                .body(bytes)
                .send()
                .await?;
            let status = response.status().as_u16();
            let body = response.bytes().await?;
            ensure(status, &body)?;
            serde_json::from_slice(&body).map_err(protocol)
        }

        /// Deletes the account on this server (a sensitive action).
        ///
        /// # Errors
        ///
        /// A missing or failed confirmation, and transport errors.
        pub async fn delete_account(
            &self,
            prompt: Option<&StepUpPrompt>,
        ) -> Result<(), LoginError> {
            let (status, bytes) = authed(
                &self.http,
                &self.base,
                &self.token,
                Method::DELETE,
                &self.core("/account"),
                None,
                prompt,
            )
            .await?;
            ensure(status, &bytes)
        }

        // ----- RawR (§12.6) -----

        fn rawr(&self, path: &str) -> String {
            format!("{}{RAWR}{path}", self.base)
        }

        /// Uploads a resource.
        ///
        /// # Errors
        ///
        /// 404 if the server has no `RawR`, 413 if it is too large.
        pub async fn upload(
            &self,
            data: Vec<u8>,
            content_type: &str,
            private: bool,
        ) -> Result<RawrRef, LoginError> {
            let mut request = self
                .http
                .post(self.rawr(""))
                .bearer_auth(self.token.expose())
                .header("content-type", content_type)
                .body(data);
            if private {
                request = request.header("x-p2-resource-private", "true");
            }
            let response = request.send().await?;
            let status = response.status().as_u16();
            let body = response.bytes().await?;
            ensure(status, &body)?;
            serde_json::from_slice(&body).map_err(protocol)
        }

        /// Downloads a resource (with the token, so private ones work for allowed actors).
        ///
        /// # Errors
        ///
        /// 404 if it does not exist or the actor may not read it.
        pub async fn download(&self, id: &str) -> Result<Vec<u8>, LoginError> {
            let response = self
                .http
                .get(self.rawr(&api_path!("/{}", id)))
                .bearer_auth(self.token.expose())
                .send()
                .await?;
            let status = response.status().as_u16();
            let body = response.bytes().await?.to_vec();
            ensure(status, &body)?;
            Ok(body)
        }

        /// Replaces who may read a resource.
        ///
        /// # Errors
        ///
        /// 404 unless the actor uploaded it.
        pub async fn set_access(
            &self,
            id: &str,
            access: &AccessProperties,
        ) -> Result<(), LoginError> {
            let response = self
                .http
                .put(self.rawr(&api_path!("/{}/access", id)))
                .bearer_auth(self.token.expose())
                .json(access)
                .send()
                .await?;
            let status = response.status().as_u16();
            ensure(status, &response.bytes().await?)
        }
    }

    /// Splits batches into requests whose JSON body stays under `limit` bytes (a message is
    /// never split; one over the limit goes alone).
    fn split_to_limit(batches: Vec<MessageBatch>, limit: usize) -> Vec<Vec<MessageBatch>> {
        let mut parts: Vec<Vec<MessageBatch>> = Vec::new();
        let mut size = 0usize;
        for batch in batches {
            for message in batch.messages {
                let cost = message.content.to_string().len() + message.signature.len() + 128;
                let fresh_batch = || MessageBatch {
                    id_cert: batch.id_cert.clone(),
                    messages: Vec::new(),
                };
                if parts.is_empty() || size + cost > limit.saturating_sub(batch.id_cert.len() + 64)
                {
                    parts.push(vec![fresh_batch()]);
                    size = 0;
                }
                let part = parts.last_mut().expect("a part exists");
                if part.last().is_none_or(|b| b.id_cert != batch.id_cert) {
                    part.push(fresh_batch());
                }
                part.last_mut()
                    .expect("a batch exists")
                    .messages
                    .push(message);
                size += cost;
            }
        }
        for part in &mut parts {
            part.retain(|b| !b.messages.is_empty());
        }
        parts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_link_to_finish_a_move_names_both_accounts() {
        let old: Fid = "alice@old.example".parse().unwrap();
        let new: Fid = "alice@new.example".parse().unwrap();
        assert_eq!(
            finish_move_link("https://chat.new.example", &old, &new).as_deref(),
            Some(
                "https://chat.new.example/settings?finish-move=alice%40old.example&as=alice%40new.example"
            )
        );
        // A server below a path keeps it.
        assert_eq!(
            finish_move_link("https://new.example/x", &old, &new).as_deref(),
            Some(
                "https://new.example/x/settings?finish-move=alice%40old.example&as=alice%40new.example"
            )
        );
        // Only an address a client may open (`address`).
        assert_eq!(finish_move_link("http://new.example", &old, &new), None);
        assert_eq!(
            finish_move_link("https://u:p@new.example", &old, &new),
            None
        );
    }
}
