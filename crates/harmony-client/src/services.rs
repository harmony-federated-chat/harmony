// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Services and their discovery (core §7) from the client's side.
//!
//! - [`discover`] asks an actor's home server where the actor uses a service (§7.2). It needs no
//!   login: whoever knows a federation ID can look it up.
//! - [`ServicesClient`] manages the calling actor's own service table with an HSAT:
//!   [`register`](ServicesClient::register), [`remove`](ServicesClient::remove) and
//!   [`set_primary`](ServicesClient::set_primary). Changing the primary provider is a sensitive
//!   action (§7.3, §6.6): the server asks the user to confirm at the identity provider, which
//!   the caller's [`StepUpPrompt`] performs. Without a prompt, such a call fails.
//!
//! Clients MUST NOT replace a primary provider silently (§7.3): this crate never does it by
//! itself, the application asks the user first.

use harmony_core::fid::Fid;
use harmony_core::services::{Service, ServiceName};
use serde::Deserialize;

use crate::login::LoginError;

const CORE: &str = "/.p2/core/v1";

fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, LoginError> {
    serde_json::from_slice(body).map_err(|e| LoginError::Protocol(e.to_string()))
}

/// The server's answer to a request that has to be successful: its error as [`LoginError`].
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

/// The services `actor` has made discoverable on its home server at `server_url` (core §7.2),
/// the primary provider first. `service` narrows the list to one service. An actor that offers
/// nothing gives an empty list.
///
/// # Errors
///
/// [`LoginError::Server`] with status 404 if the server does not know the actor, and the other
/// transport and protocol errors.
pub async fn discover(
    http: &reqwest::Client,
    server_url: &str,
    actor: &Fid,
    service: Option<&ServiceName>,
) -> Result<Vec<Service>, LoginError> {
    let base = crate::login::base(server_url)?;
    let path = service.map_or_else(
        || {
            format!(
                "{base}{CORE}/services/discover/{}",
                crate::path::seg(&actor)
            )
        },
        |s| {
            format!(
                "{base}{CORE}/services/discover/{}/{}",
                crate::path::seg(&actor),
                crate::path::seg(&s)
            )
        },
    );
    let response = http.get(path).send().await?;
    let status = response.status().as_u16();
    let body = response.bytes().await?;
    if status == 204 {
        return Ok(Vec::new());
    }
    ensure(status, &body)?;
    parse(&body)
}

/// A new primary provider that took over when the old one was removed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Promotion {
    /// The service.
    pub service: String,
    /// The URL of its new primary provider.
    #[serde(rename = "newPrimary")]
    pub new_primary: String,
}

pub use native::ServicesClient;

pub(crate) use native::authed;

mod native {
    use harmony_core::auth::SENSITIVE_SOLUTION_HEADER;
    use harmony_core::services::{Service, ServiceName, ServiceUrl};
    use reqwest::Method;
    use serde_json::{Value, json};

    use super::{Promotion, ensure, parse};
    use crate::login::{Hsat, LoginError, StepUpPrompt, run_sensitive};

    /// An authenticated request that the server may answer with a sensitive action challenge:
    /// with a `prompt` the user confirms and the request is repeated; without one the
    /// challenge is returned as the error. Returns status and body.
    pub(crate) async fn authed(
        http: &reqwest::Client,
        base: &str,
        hsat: &Hsat,
        method: Method,
        url: &str,
        body: Option<&Value>,
        prompt: Option<&StepUpPrompt>,
    ) -> Result<(u16, Vec<u8>), LoginError> {
        let send = |proof: Option<String>| {
            let mut request = http.request(method.clone(), url).bearer_auth(hsat.expose());
            if let Some(body) = body {
                request = request.json(body);
            }
            if let Some(proof) = proof {
                request = request.header(SENSITIVE_SOLUTION_HEADER, proof);
            }
            async move {
                let response = request.send().await?;
                let status = response.status().as_u16();
                Ok((status, response.bytes().await?.to_vec()))
            }
        };
        match prompt {
            Some(prompt) => run_sensitive(http, base, hsat, prompt, send).await,
            None => send(None).await,
        }
    }

    /// The calling actor's service table (core §7.2, §7.3).
    #[derive(Clone, Debug)]
    pub struct ServicesClient {
        http: reqwest::Client,
        base: String,
        hsat: Hsat,
    }

    impl ServicesClient {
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
            format!("{}{}/services{path}", self.base, super::CORE)
        }

        /// Registers a provider of a service. The first provider of a service becomes the
        /// primary one. With `service.primary` set, the new provider replaces the current
        /// primary one, which needs the user's confirmation through `prompt`. Returns the
        /// stored entry.
        ///
        /// # Errors
        ///
        /// A refusal by the server (409 for a provider that is registered already), a missing or
        /// failed confirmation, and transport errors.
        pub async fn register(
            &self,
            service: &Service,
            prompt: Option<&StepUpPrompt>,
        ) -> Result<Service, LoginError> {
            let body = json!({ "service": service });
            let (status, bytes) = authed(
                &self.http,
                &self.base,
                &self.hsat,
                Method::POST,
                &self.url(""),
                Some(&body),
                prompt,
            )
            .await?;
            ensure(status, &bytes)?;
            parse(&bytes)
        }

        /// Removes a provider. Removing the primary one is sensitive; another provider then
        /// takes over, which is the returned list's only entry.
        ///
        /// # Errors
        ///
        /// 404 if the provider is not registered, a missing or failed confirmation, and
        /// transport errors.
        pub async fn remove(
            &self,
            service: &ServiceName,
            url: &ServiceUrl,
            prompt: Option<&StepUpPrompt>,
        ) -> Result<Vec<Promotion>, LoginError> {
            let target = reqwest::Url::parse_with_params(
                &self.url(""),
                [("name", service.as_str()), ("url", url.as_str())],
            )
            .map_err(|e| LoginError::InvalidUrl(e.to_string()))?;
            let (status, bytes) = authed(
                &self.http,
                &self.base,
                &self.hsat,
                Method::DELETE,
                target.as_str(),
                None,
                prompt,
            )
            .await?;
            ensure(status, &bytes)?;
            parse(&bytes)
        }

        /// Makes a registered provider the primary one (a sensitive action). Returns all
        /// providers of the service.
        ///
        /// # Errors
        ///
        /// 404 if the provider is not registered, a missing or failed confirmation, and
        /// transport errors.
        pub async fn set_primary(
            &self,
            service: &ServiceName,
            url: &ServiceUrl,
            prompt: Option<&StepUpPrompt>,
        ) -> Result<Vec<Service>, LoginError> {
            let body = json!({ "name": service, "url": url });
            let (status, bytes) = authed(
                &self.http,
                &self.base,
                &self.hsat,
                Method::PUT,
                &self.url("/primary"),
                Some(&body),
                prompt,
            )
            .await?;
            ensure(status, &bytes)?;
            parse(&bytes)
        }
    }
}
