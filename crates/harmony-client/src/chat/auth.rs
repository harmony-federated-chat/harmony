// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Where the client gets its credentials from. Login (module `login`) produces an HSAT; the
//! session's identity key and ID-Cert come from the key generation that precedes certificate
//! issuance. A `TokenSource` hands all of it to the chat client without the client knowing how.

use harmony_core::{certs::IdCert, keys::SigningKey};

use super::error::ChatResult;
use crate::gateway::transport::BoxFuture;
use crate::login::Hsat;

/// The credentials of one session.
pub trait TokenSource: Send + Sync + 'static {
    /// The current bearer token (an HSAT for actors of the server). Called before every
    /// request, so an implementation can refresh it.
    fn token(&self) -> BoxFuture<'_, ChatResult<String>>;

    /// The session's identity key and its current ID-Cert. The key signs envelopes
    /// (spec §4.8.1, §4.8.2) and binds the MLS credential (§4.2.4).
    ///
    /// # Errors
    ///
    /// If the session has no key or certificate yet.
    fn identity(&self) -> ChatResult<(SigningKey, IdCert)>;

    /// The server no longer takes the token: the next [`Self::token`] is not the kept one.
    fn forget_token(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// The client holds a newer certificate of this session than [`TokenSource::identity`]
    /// gave (the application did not save a renewed one). A source that renews takes it over.
    fn adopt_cert(&self, _cert: &IdCert) {}
}

/// A fixed token with a fixed key and certificate.
#[derive(Clone)]
pub struct StaticTokenSource {
    token: String,
    key: SigningKey,
    cert: IdCert,
}

impl std::fmt::Debug for StaticTokenSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StaticTokenSource(<redacted>)")
    }
}

impl StaticTokenSource {
    /// A source for `token`, with the session's key and certificate.
    #[must_use]
    pub fn new(token: impl Into<String>, key: SigningKey, cert: IdCert) -> Self {
        Self {
            token: token.into(),
            key,
            cert,
        }
    }

    /// A source for an HSAT from [`crate::login`].
    #[must_use]
    pub fn from_hsat(hsat: &Hsat, key: SigningKey, cert: IdCert) -> Self {
        Self::new(hsat.expose(), key, cert)
    }
}

impl TokenSource for StaticTokenSource {
    fn token(&self) -> BoxFuture<'_, ChatResult<String>> {
        Box::pin(async move { Ok(self.token.clone()) })
    }

    fn identity(&self) -> ChatResult<(SigningKey, IdCert)> {
        Ok((self.key.clone(), self.cert.clone()))
    }
}

/// The gateway's view of a token source: before each connection it asks for the token again, so
/// a renewed HSAT or an FSAT that was re-acquired is used by the reconnect.
pub(crate) fn provider_of(
    tokens: &std::sync::Arc<dyn TokenSource>,
) -> crate::gateway::TokenProvider {
    let tokens = std::sync::Arc::clone(tokens);
    crate::gateway::TokenProvider::new(move || {
        let tokens = std::sync::Arc::clone(&tokens);
        Box::pin(async move { tokens.token().await.ok() })
    })
}
