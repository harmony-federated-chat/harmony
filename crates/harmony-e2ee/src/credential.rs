// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The `harmony_idcert` MLS credential (`0xF4A2`, §4.2.4).

use harmony_core::canonical_json;
use harmony_core::certs::IdCert;
use harmony_core::fid::Fid;
use harmony_core::keys::SigningKey;
use harmony_core::session_id::SessionId;
use openmls::prelude::{Credential, CredentialType};
use serde::{Deserialize, Serialize};

use crate::labels::CTX_CREDENTIAL;
use crate::resolver::{CertResolver, Lookup};
use crate::signing::{serial_to_uint64s, sign_jcs, verify_jcs};
use crate::{B64, CREDENTIAL_TYPE, E2eeError};

/// Allowed clock skew for `issued_at` (§4.2.4 rule 2).
pub const MAX_SKEW_MS: u64 = 5 * 60 * 1000;

/// The credential object (§4.2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarmonyCredential {
    /// Always `harmony-chat.v0.credential`.
    pub context: String,
    /// The device's actor.
    pub fid: String,
    /// The device's session.
    pub session_id: String,
    /// Serial (`uint64s`) of the session's actor ID-Cert. The certificate itself is not
    /// embedded: with the ML-DSA key and signature it is about 8 KB, and every leaf of every
    /// group would carry it. Validators take it from the certificate store.
    pub cert_serial: String,
    /// The device's MLS signature key (32-byte Ed25519 public key).
    pub mls_key: B64,
    /// When the credential was made (ms).
    pub issued_at: u64,
    /// Ed25519 signature by the session's identity key over the JCS of the
    /// object without this field.
    pub signature: B64,
}

#[derive(Serialize)]
struct Tbs<'a> {
    context: &'a str,
    fid: &'a str,
    session_id: &'a str,
    cert_serial: &'a str,
    mls_key: &'a B64,
    issued_at: u64,
}

/// The device a valid credential belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId {
    /// The actor.
    pub fid: Fid,
    /// The session.
    pub session_id: SessionId,
}

impl HarmonyCredential {
    /// Makes and signs a credential for `mls_key`.
    ///
    /// # Errors
    ///
    /// [`E2eeError::InvalidCredential`] if `cert` is not an actor certificate.
    pub fn issue(
        identity_key: &SigningKey,
        cert: &IdCert,
        mls_key: &[u8],
        issued_at: u64,
    ) -> Result<Self, E2eeError> {
        let fid = cert
            .fid()
            .ok_or_else(|| E2eeError::InvalidCredential("not an actor cert".into()))?;
        let session_id = cert
            .session_id()
            .ok_or_else(|| E2eeError::InvalidCredential("not an actor cert".into()))?;
        let mut cred = Self {
            context: CTX_CREDENTIAL.to_owned(),
            fid: fid.to_string(),
            session_id: session_id.to_string(),
            cert_serial: serial_to_uint64s(cert.serial())?,
            mls_key: B64(mls_key.to_vec()),
            issued_at,
            signature: B64::default(),
        };
        cred.signature = B64(sign_jcs(identity_key, &cred.tbs())?);
        Ok(cred)
    }

    fn tbs(&self) -> Tbs<'_> {
        Tbs {
            context: &self.context,
            fid: &self.fid,
            session_id: &self.session_id,
            cert_serial: &self.cert_serial,
            mls_key: &self.mls_key,
            issued_at: self.issued_at,
        }
    }

    /// The MLS credential: type `0xF4A2` with the JCS bytes as content.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if the object cannot be canonicalised.
    pub fn to_mls(&self) -> Result<Credential, E2eeError> {
        Ok(Credential::new(
            CredentialType::Other(CREDENTIAL_TYPE),
            canonical_json::to_vec(self)?,
        ))
    }

    /// Parses an MLS credential. The content must be canonical JSON.
    ///
    /// # Errors
    ///
    /// [`E2eeError::InvalidCredential`] for another credential type or
    /// malformed content.
    pub fn from_mls(credential: &Credential) -> Result<Self, E2eeError> {
        if credential.credential_type() != CredentialType::Other(CREDENTIAL_TYPE) {
            return Err(E2eeError::InvalidCredential("wrong credential type".into()));
        }
        let bytes = credential.serialized_content();
        canonical_json::verify(bytes)
            .map_err(|_| E2eeError::InvalidCredential("not canonical JSON".into()))?;
        let cred: Self = serde_json::from_slice(bytes)
            .map_err(|e| E2eeError::InvalidCredential(e.to_string()))?;
        if cred.context != CTX_CREDENTIAL {
            return Err(E2eeError::InvalidCredential("wrong context".into()));
        }
        Ok(cred)
    }

    /// The device named by the credential (not yet validated).
    ///
    /// # Errors
    ///
    /// [`E2eeError::InvalidCredential`] if the FID or session ID is malformed.
    pub fn device(&self) -> Result<DeviceId, E2eeError> {
        Ok(DeviceId {
            fid: self
                .fid
                .parse()
                .map_err(|_| E2eeError::InvalidCredential("bad fid".into()))?,
            session_id: self
                .session_id
                .parse()
                .map_err(|_| E2eeError::InvalidCredential("bad session id".into()))?,
        })
    }

    /// The cryptographic part of §4.2.4 for a caller that holds the certificate store itself
    /// (the host): rule 4 (the leaf's key), rule 2's "not in the future" and rule 3 (the
    /// signature by `cert_key`, the public key of the certificate `cert_serial` names). That
    /// the certificate exists, belongs to the session, is current and unrevoked (rules 1, 2
    /// and 5) is the caller's lookup.
    ///
    /// # Errors
    ///
    /// [`E2eeError::InvalidCredential`] if a rule fails.
    pub fn verify_with_cert_key(
        &self,
        leaf_signature_key: &[u8],
        cert_key: &harmony_core::keys::VerifyingKey,
        now_ms: u64,
    ) -> Result<DeviceId, E2eeError> {
        let invalid = |why: &str| E2eeError::InvalidCredential(why.to_owned());
        let device = self.device()?;
        if self.mls_key.as_slice() != leaf_signature_key || leaf_signature_key.len() != 32 {
            return Err(invalid("mls_key differs from the leaf signature key"));
        }
        if self.issued_at > now_ms.saturating_add(MAX_SKEW_MS) {
            return Err(invalid("issued_at in the future"));
        }
        verify_jcs(cert_key, &self.tbs(), self.signature.as_slice())
            .map_err(|_| invalid("bad credential signature"))?;
        Ok(device)
    }

    /// Validates the credential for a leaf whose signature key is
    /// `leaf_signature_key`, per the five rules of §4.2.4.
    ///
    /// # Errors
    ///
    /// [`E2eeError::CertPending`] if the resolver has no answer yet,
    /// [`E2eeError::InvalidCredential`] if any rule fails.
    pub fn validate(
        &self,
        leaf_signature_key: &[u8],
        resolver: &dyn CertResolver,
        now_ms: u64,
    ) -> Result<DeviceId, E2eeError> {
        self.validate_with(leaf_signature_key, resolver, now_ms, false)
    }

    /// Like [`HarmonyCredential::validate`]; with `allow_revoked`, rule 5 is skipped. A device
    /// that joins by Welcome takes the tree as it is: a member whose session ended is a stale
    /// leaf the host removes at its next reconcile, and refusing the whole group over it
    /// would lock the joiner out.
    ///
    /// # Errors
    ///
    /// As for [`HarmonyCredential::validate`].
    pub fn validate_with(
        &self,
        leaf_signature_key: &[u8],
        resolver: &dyn CertResolver,
        now_ms: u64,
        allow_revoked: bool,
    ) -> Result<DeviceId, E2eeError> {
        self.validate_key(leaf_signature_key, resolver, now_ms, allow_revoked)
            .map(|(device, _)| device)
    }

    /// Like [`HarmonyCredential::validate_with`], and also returns the session's identity key,
    /// the key a device approval (§4.2.7) must name.
    ///
    /// # Errors
    ///
    /// As for [`HarmonyCredential::validate`].
    pub fn validate_key(
        &self,
        leaf_signature_key: &[u8],
        resolver: &dyn CertResolver,
        now_ms: u64,
        allow_revoked: bool,
    ) -> Result<(DeviceId, harmony_core::keys::VerifyingKey), E2eeError> {
        let invalid = |why: &str| E2eeError::InvalidCredential(why.to_owned());
        let device = self.device()?;
        // Rule 4: the credential names the leaf's key.
        if self.mls_key.as_slice() != leaf_signature_key || leaf_signature_key.len() != 32 {
            return Err(invalid("mls_key differs from the leaf signature key"));
        }
        // Rule 1: the cert is the session's actor ID-Cert.
        let certs = match resolver.session_certs(&device.fid, &device.session_id) {
            Lookup::Found(c) => c,
            Lookup::Pending => return Err(E2eeError::CertPending),
            Lookup::NotFound => return Err(invalid("unknown session")),
        };
        let cert = certs
            .by_serial(&self.cert_serial)
            .ok_or_else(|| invalid("unknown cert serial"))?;
        if cert.fid() != Some(&device.fid) || cert.session_id() != Some(&device.session_id) {
            return Err(invalid("cert subject differs from fid/session"));
        }
        if certs.home_server.subject().domain_components().join(".") != device.fid.domain() {
            return Err(invalid("home server is not the fid's domain"));
        }
        // Rule 2: issued_at not in the future and inside the cert's validity;
        // the chain is checked at that time, so later expiry does not matter.
        if self.issued_at > now_ms.saturating_add(MAX_SKEW_MS) {
            return Err(invalid("issued_at in the future"));
        }
        let at = self.issued_at / 1000;
        certs
            .home_server
            .verify_self_signed(at)
            .map_err(|_| invalid("home server cert invalid"))?;
        cert.verify(&certs.home_server, at)
            .map_err(|_| invalid("cert does not verify"))?;
        // Rule 3: the identity key signed it.
        verify_jcs(cert.public_key(), &self.tbs(), self.signature.as_slice())
            .map_err(|_| invalid("bad credential signature"))?;
        // Rule 5: the session is not revoked.
        if certs.revoked_at.is_some() && !allow_revoked {
            return Err(invalid("session revoked"));
        }
        Ok((device, cert.public_key().clone()))
    }
}
