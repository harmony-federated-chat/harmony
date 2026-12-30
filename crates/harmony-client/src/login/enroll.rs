// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The first ID-Cert of a session (core §6.7): the client makes a key and an ID-CSR and
//! trades the CSR for a certificate with the HSAT, which allows exactly one such request.

use harmony_core::certs::{IdCert, IdCsr};
use harmony_core::fid::Fid;
use harmony_core::keys::SigningKey;
use harmony_core::session_id::SessionId;
use serde_json::{Value, json};

use super::{Hsat, LoginError, base, check};

const GENERATE_PATH: &str = "/.p2/core/v1/idcert/generate";

/// A new session's identity: the key, the session ID and the certificate the home server
/// issued for them.
#[derive(Clone)]
pub struct Enrollment {
    /// The identity key. Secret.
    pub key: SigningKey,
    /// The session ID, chosen by the client (§6.7).
    pub session_id: SessionId,
    /// The ID-Cert.
    pub cert: IdCert,
}

impl std::fmt::Debug for Enrollment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Enrollment")
            .field("session_id", &self.session_id)
            .field("key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Generates an Ed25519 key and a fresh session ID for `fid` and has the server at
/// `server_url` issue the session's first ID-Cert.
///
/// # Errors
///
/// [`LoginError::Protocol`] for a malformed FID or answer, [`LoginError::Server`] if the
/// server refuses (the HSAT is invalid or its allowance is used up).
pub async fn enroll(
    http: &reqwest::Client,
    server_url: &str,
    hsat: &Hsat,
    fid: &str,
) -> Result<Enrollment, LoginError> {
    let protocol = |why: String| LoginError::Protocol(why);
    let fid: Fid = fid.parse().map_err(|e| protocol(format!("FID: {e}")))?;
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let session_id: SessionId = format!("d{:012x}", rand::random::<u64>() >> 16)
        .parse()
        .map_err(|e| protocol(format!("session ID: {e:?}")))?;
    let csr = IdCsr::actor(&fid, session_id.clone(), &key).map_err(|e| protocol(e.to_string()))?;
    let response = http
        .post(format!("{}{GENERATE_PATH}", base(server_url)?))
        .bearer_auth(hsat.expose())
        .json(&json!({ "idCsr": csr.to_pem() }))
        .timeout(crate::rt::REQUEST_LIMIT)
        .send()
        .await?;
    let body: Value = check(response)
        .await?
        .json()
        .await
        .map_err(|e| protocol(e.without_url().to_string()))?;
    let pem = body["idCert"]
        .as_str()
        .ok_or_else(|| protocol("no idCert in the answer".into()))?;
    let cert = IdCert::from_pem(pem).map_err(|e| protocol(format!("idCert: {e}")))?;
    if cert.fid() != Some(&fid) || cert.session_id() != Some(&session_id) {
        return Err(protocol("the certificate is for another session".into()));
    }
    if cert.public_key() != &key.verifying_key() {
        return Err(protocol("the certificate has another key".into()));
    }
    Ok(Enrollment {
        key,
        session_id,
        cert,
    })
}
