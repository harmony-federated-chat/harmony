// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Personas (core §3.4, §8) from the client's side.
//!
//! - [`fetch`] reads a persona's data from the actor's home server with the persona's secret
//!   (§8.2). It needs no login.
//! - [`PersonasClient`] manages the calling actor's own personas with an HSAT: create (the answer
//!   carries the secret, shown once), edit, delete and rotate the secret.
//! - [`community_cert`] signs the certificate that presents a persona in a chat community
//!   (harmony-chat §5.4); the chat client sends it with `ChatClient::set_member_persona`.
//!   [`dm_cert`] does the same for a DM (§2.11.5).

use harmony_core::certs::Serial;
use harmony_core::fid::Fid;
use harmony_core::keys::SigningKey;
use harmony_core::persona::{
    DEFAULT_LIFETIME_SECS, PersonaCert, PersonaError, PersonaId, PersonaProfile, PersonaSecret,
    PersonaStatement,
};
use harmony_core::session_id::SessionId;
use serde::Deserialize;

use crate::login::LoginError;

const CORE: &str = "/.p2/core/v1";

/// A persona as the server stores it. `secret` is set only when it was just created or rotated.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Persona {
    /// The persona ID.
    pub pid: String,
    /// Display name.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Biography.
    #[serde(default)]
    pub bio: Option<String>,
    /// Avatar reference (a public image of the chat provider).
    #[serde(default)]
    pub avatar: Option<String>,
    /// Banner reference (a public image of the chat provider).
    #[serde(default)]
    pub banner: Option<String>,
    /// The secret that lets others read the persona; the server never shows it again.
    #[serde(default)]
    pub secret: Option<String>,
}

impl Persona {
    /// The profile a certificate of this persona carries.
    ///
    /// # Errors
    ///
    /// If a field is not valid for a certificate.
    pub fn profile(&self) -> Result<PersonaProfile, PersonaError> {
        PersonaProfile::new(
            self.display_name.clone(),
            self.bio.clone(),
            self.avatar.clone(),
            self.banner.clone(),
        )
    }
}

#[derive(Deserialize)]
struct List {
    items: Vec<Persona>,
}

fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, LoginError> {
    serde_json::from_slice(body).map_err(|e| LoginError::Protocol(e.to_string()))
}

fn ensure(status: u16, body: &[u8]) -> Result<(), LoginError> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let detail = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["detail"].as_str().map(str::to_owned))
        .unwrap_or_default();
    Err(LoginError::Server { status, detail })
}

/// Reads persona `pid` of `actor` from its home server at `server_url`, proving with `secret`
/// that the caller may know it (§8.2). A wrong secret and an unknown persona both answer 404.
///
/// # Errors
///
/// [`LoginError::Server`] with status 404, and the transport and protocol errors.
pub async fn fetch(
    http: &reqwest::Client,
    server_url: &str,
    actor: &Fid,
    pid: &PersonaId,
    secret: &PersonaSecret,
) -> Result<Persona, LoginError> {
    let base = crate::login::base(server_url)?;
    let response = http
        .get(format!(
            "{base}{CORE}/personas/{}/{}",
            crate::path::seg(&actor),
            crate::path::seg(&pid)
        ))
        .header("x-persona-secret", secret.expose())
        .send()
        .await?;
    let status = response.status().as_u16();
    let body = response.bytes().await?;
    ensure(status, &body)?;
    parse(&body)
}

/// Signs the certificate that presents persona `pid` in the chat community `community_id`
/// (scope `chat:<id>`), with the session key and ID-Cert named by `session` and `serial`.
/// `issued_at` is the current UNIX time in seconds; the certificate lasts the default 14 days
/// (chat spec §2.11.4).
///
/// # Errors
///
/// For the root persona, which has no certificate.
#[allow(clippy::too_many_arguments)]
pub fn community_cert(
    key: &SigningKey,
    fid: &Fid,
    session: &SessionId,
    serial: &Serial,
    pid: &PersonaId,
    profile: PersonaProfile,
    community_id: &str,
    issued_at: u64,
) -> Result<PersonaCert, PersonaError> {
    scoped_cert(
        key,
        fid,
        session,
        serial,
        pid,
        profile,
        &format!("chat:{community_id}"),
        issued_at,
    )
}

/// Like [`community_cert`], for the DM `channel_id` (scope `dm:<id>`, chat spec §2.11.5).
///
/// # Errors
///
/// For the root persona, which has no certificate.
#[allow(clippy::too_many_arguments)]
pub fn dm_cert(
    key: &SigningKey,
    fid: &Fid,
    session: &SessionId,
    serial: &Serial,
    pid: &PersonaId,
    profile: PersonaProfile,
    channel_id: &str,
    issued_at: u64,
) -> Result<PersonaCert, PersonaError> {
    scoped_cert(
        key,
        fid,
        session,
        serial,
        pid,
        profile,
        &format!("dm:{channel_id}"),
        issued_at,
    )
}

/// A certificate for `scope` that lasts [`DEFAULT_LIFETIME_SECS`].
#[allow(clippy::too_many_arguments)]
fn scoped_cert(
    key: &SigningKey,
    fid: &Fid,
    session: &SessionId,
    serial: &Serial,
    pid: &PersonaId,
    profile: PersonaProfile,
    scope: &str,
    issued_at: u64,
) -> Result<PersonaCert, PersonaError> {
    let statement = PersonaStatement::new(
        fid.clone(),
        pid.clone(),
        session.clone(),
        serial,
        scope,
        profile,
        issued_at,
        issued_at + DEFAULT_LIFETIME_SECS,
    )?;
    PersonaCert::sign(key, statement)
}

pub use native::PersonasClient;

mod native {
    use reqwest::Method;
    use serde_json::{Value, json};

    use super::{CORE, List, Persona, ensure, parse};
    use crate::login::{Hsat, LoginError};
    use crate::services::authed;

    /// The calling actor's personas.
    #[derive(Clone, Debug)]
    pub struct PersonasClient {
        http: reqwest::Client,
        base: String,
        hsat: Hsat,
    }

    impl PersonasClient {
        /// Creates a client for the home server at `server_url`.
        ///
        /// # Errors
        ///
        /// If `server_url` is not an http(s) URL.
        pub fn new(
            http: reqwest::Client,
            server_url: &str,
            hsat: Hsat,
        ) -> Result<Self, LoginError> {
            Ok(Self {
                http,
                base: crate::login::base(server_url)?,
                hsat,
            })
        }

        fn url(&self, path: &str) -> String {
            format!("{}{CORE}/me/personas{path}", self.base)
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
                &self.hsat,
                method,
                &self.url(path),
                body,
                None,
            )
            .await
        }

        /// The actor's personas (without secrets).
        ///
        /// # Errors
        ///
        /// Server and transport errors.
        pub async fn list(&self) -> Result<Vec<Persona>, LoginError> {
            let (status, bytes) = self.call(Method::GET, "", None).await?;
            ensure(status, &bytes)?;
            Ok(parse::<List>(&bytes)?.items)
        }

        /// Creates a persona; the result carries its secret, which is not shown again.
        ///
        /// # Errors
        ///
        /// 409 for a used ID or too many personas, 422 for an invalid one.
        pub async fn create(
            &self,
            pid: &str,
            display_name: Option<&str>,
            bio: Option<&str>,
            avatar: Option<&str>,
            banner: Option<&str>,
        ) -> Result<Persona, LoginError> {
            let body = json!({
                "pid": pid, "display_name": display_name, "bio": bio, "avatar": avatar,
                "banner": banner,
            });
            let (status, bytes) = self.call(Method::POST, "", Some(&body)).await?;
            ensure(status, &bytes)?;
            parse(&bytes)
        }

        /// Changes the profile fields present in `fields` (a JSON object; `null` clears).
        ///
        /// # Errors
        ///
        /// 404 for an unknown persona.
        pub async fn update(&self, pid: &str, fields: &Value) -> Result<Persona, LoginError> {
            let (status, bytes) = self
                .call(Method::PATCH, &api_path!("/{}", pid), Some(fields))
                .await?;
            ensure(status, &bytes)?;
            parse(&bytes)
        }

        /// Deletes a persona, which frees its ID.
        ///
        /// # Errors
        ///
        /// 404 for an unknown persona.
        pub async fn delete(&self, pid: &str) -> Result<(), LoginError> {
            let (status, bytes) = self
                .call(Method::DELETE, &api_path!("/{}", pid), None)
                .await?;
            ensure(status, &bytes)
        }

        /// Gives a persona a new secret; the old one stops working. Returns the persona with the
        /// new `secret` only.
        ///
        /// # Errors
        ///
        /// 404 for an unknown persona.
        pub async fn rotate_secret(&self, pid: &str) -> Result<String, LoginError> {
            let (status, bytes) = self
                .call(Method::POST, &api_path!("/{}/secret", pid), None)
                .await?;
            ensure(status, &bytes)?;
            parse::<Persona>(&bytes)?
                .secret
                .ok_or_else(|| LoginError::Protocol("no secret in the answer".to_owned()))
        }
    }
}
