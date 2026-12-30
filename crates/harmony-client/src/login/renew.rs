// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Same-key renewal of a session's ID-Cert (core §9.1): the client asks for a new certificate
//! for the same session ID and the same key, with its HSAT. The old certificate stays valid
//! until it expires, so renewing early never leaves a gap.

use harmony_core::certs::{IdCert, IdCsr};
use harmony_core::keys::SigningKey;
use serde_json::{Value, json};

use super::{Hsat, LoginError, base, check};

/// The longest a renewal may take: every request of the session waits for one that is due. If
/// its answer is lost, the old certificate stays valid and the next renewal brings another one.
const LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

const RENEW_PATH: &str = "/.p2/core/v1/idcert/renew";

/// Has the home server at `server_url` renew `current`, the certificate of the session that
/// `hsat` belongs to. Returns the new certificate, after checking it is for the same session
/// and key.
///
/// # Errors
///
/// [`LoginError::Server`] if the server refuses (an HSAT that no longer works is a 401, a
/// session whose certificate was invalidated a 403), [`LoginError::Http`] if it cannot be
/// reached, [`LoginError::Protocol`] for an answer that is not a renewal.
pub async fn renew_cert(
    http: &reqwest::Client,
    server_url: &str,
    hsat: &Hsat,
    key: &SigningKey,
    current: &IdCert,
) -> Result<IdCert, LoginError> {
    let protocol = LoginError::Protocol;
    let fid = current
        .fid()
        .ok_or_else(|| protocol("the certificate has no FID".into()))?;
    let session_id = current
        .session_id()
        .ok_or_else(|| protocol("the certificate has no session ID".into()))?;
    let csr = IdCsr::actor(fid, session_id.clone(), key).map_err(|e| protocol(e.to_string()))?;
    let response = http
        .post(format!("{}{RENEW_PATH}", base(server_url)?))
        .bearer_auth(hsat.expose())
        .json(&json!({ "idCsr": csr.to_pem() }))
        .timeout(LIMIT)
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
    if !cert.renews(current) {
        return Err(protocol(
            "the server's answer is not a renewal of the certificate".into(),
        ));
    }
    Ok(cert)
}
