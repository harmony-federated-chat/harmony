// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! DM message requests (§3.3.1, §4.3.8): the DM request key and the sealed first message.
//!
//! A request reaches the recipient before their devices are in any MLS group, so its first
//! message is sealed with HPKE (X-Wing, the hybrid KEM of the MLS ciphersuite) to a key that only
//! the recipient's own devices hold. The public half is published in a statement signed by an
//! approved device.

use harmony_core::canonical_json;
use harmony_core::fid::Fid;
use harmony_core::keys::{SigningKey, VerifyingKey};
use harmony_core::session_id::SessionId;
use openmls_libcrux_crypto::CryptoProvider;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    random::OpenMlsRand,
    types::{HpkeCiphertext, HpkeConfig},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::approval::ApprovalSet;
use crate::labels::{CTX_DM_REQUEST, CTX_DM_REQUEST_KEY, DM_REQUEST_INFO};
use crate::resolver::{CertResolver, Lookup};
use crate::signing::{sign_jcs, verify_jcs};
use crate::{B64, CIPHERSUITE, E2eeError};

/// The name of the KEM in a statement.
pub const KEM_NAME: &str = "mlkem768-x25519";
/// Characters in the first message (§7).
pub const MAX_TEXT: usize = 2000;
/// Bytes of a sealed request (§7).
pub const MAX_SEALED: usize = 16 * 1024;
/// Private request keys a device keeps (§4.3.8).
pub const KEPT_KEYS: usize = 4;

fn config() -> HpkeConfig {
    CIPHERSUITE.hpke_config()
}

fn crypto() -> Result<CryptoProvider, E2eeError> {
    CryptoProvider::new().map_err(E2eeError::mls)
}

fn info(to: &str) -> Vec<u8> {
    let mut out = DM_REQUEST_INFO.to_vec();
    out.push(0);
    out.extend_from_slice(to.as_bytes());
    out
}

fn aad(from: &str, channel_id: &str) -> Vec<u8> {
    let mut out = from.as_bytes().to_vec();
    out.push(0);
    out.extend_from_slice(channel_id.as_bytes());
    out
}

/// A DM request key pair (§4.3.8). The private half is secret and zeroised on drop.
#[derive(Clone)]
pub struct RequestKeyPair {
    /// The key's ID (ULID).
    pub key_id: String,
    /// The public key.
    pub public: B64,
    private: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for RequestKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestKeyPair")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl RequestKeyPair {
    /// A fresh key pair named `key_id`.
    ///
    /// # Errors
    ///
    /// If the crypto provider fails.
    pub fn generate(key_id: &str) -> Result<Self, E2eeError> {
        let crypto = crypto()?;
        let ikm = Zeroizing::new(crypto.random_vec(32).map_err(E2eeError::mls)?);
        let pair = crypto
            .derive_hpke_keypair(config(), &ikm)
            .map_err(E2eeError::mls)?;
        Ok(Self {
            key_id: key_id.to_owned(),
            public: B64(pair.public),
            private: Zeroizing::new((*pair.private).to_vec()),
        })
    }

    /// Rebuilds a pair from its stored parts.
    #[must_use]
    pub fn from_parts(key_id: &str, public: B64, private: Vec<u8>) -> Self {
        Self {
            key_id: key_id.to_owned(),
            public,
            private: Zeroizing::new(private),
        }
    }

    /// The private key bytes, for storage and for sharing among the actor's devices.
    #[must_use]
    pub fn private_bytes(&self) -> &[u8] {
        &self.private
    }

    /// Opens a request addressed to `to`, sent by `from` for `channel_id`.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Verification`] if the key does not open it, or it is not valid JSON.
    pub fn open(
        &self,
        sealed: &SealedRequest,
        to: &str,
        from: &str,
        channel_id: &str,
    ) -> Result<Vec<u8>, E2eeError> {
        if sealed.key_id != self.key_id {
            return Err(E2eeError::Verification("sealed to another key".into()));
        }
        let ct = HpkeCiphertext {
            kem_output: sealed.kem_output.0.clone().into(),
            ciphertext: sealed.ciphertext.0.clone().into(),
        };
        crypto()?
            .hpke_open(
                config(),
                &ct,
                &self.private[..],
                &info(to),
                &aad(from, channel_id),
            )
            .map_err(|_| E2eeError::Verification("the request does not open".into()))
    }
}

/// A request sealed to a request key (`request` of an inbox item, §5.13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedRequest {
    /// The key it is sealed to.
    pub key_id: String,
    /// The HPKE encapsulated key.
    pub kem_output: B64,
    /// The AEAD ciphertext.
    pub ciphertext: B64,
}

/// Seals `plaintext` to the request key `public` of `to`.
///
/// # Errors
///
/// If the public key is malformed or the plaintext too long.
pub fn seal(
    key_id: &str,
    public: &[u8],
    to: &str,
    from: &str,
    channel_id: &str,
    plaintext: &[u8],
) -> Result<SealedRequest, E2eeError> {
    let ct = crypto()?
        .hpke_seal(
            config(),
            public,
            &info(to),
            &aad(from, channel_id),
            plaintext,
        )
        .map_err(|_| E2eeError::malformed("request key"))?;
    let sealed = SealedRequest {
        key_id: key_id.to_owned(),
        kem_output: B64(ct.kem_output.as_slice().to_vec()),
        ciphertext: B64(ct.ciphertext.as_slice().to_vec()),
    };
    if sealed.kem_output.0.len() + sealed.ciphertext.0.len() > MAX_SEALED {
        return Err(E2eeError::Limit("sealed request".into()));
    }
    Ok(sealed)
}

/// A signed statement that publishes a request key (§4.3.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestKeyStatement {
    /// Always `harmony-chat.v0.dm-request-key`.
    pub context: String,
    /// The actor.
    pub fid: String,
    /// The key's ID (ULID).
    pub key_id: String,
    /// Always [`KEM_NAME`].
    pub kem: String,
    /// The public key.
    pub public: B64,
    /// The signing session.
    pub session_id: String,
    /// The serial (`uint64s`) of the signer's ID-Cert.
    pub serial: String,
    /// When it was signed (ms).
    pub issued_at: u64,
    /// Hybrid signature over the JCS of the object without this field.
    pub signature: B64,
}

#[derive(Serialize)]
struct StatementTbs<'a> {
    context: &'a str,
    fid: &'a str,
    key_id: &'a str,
    kem: &'a str,
    public: &'a B64,
    session_id: &'a str,
    serial: &'a str,
    issued_at: u64,
}

impl RequestKeyStatement {
    /// Signs the statement for `pair` with the session's identity key.
    ///
    /// # Errors
    ///
    /// If it cannot be canonicalised.
    pub fn sign(
        signer: &SigningKey,
        fid: &str,
        session_id: &str,
        serial: &str,
        pair: &RequestKeyPair,
        issued_at: u64,
    ) -> Result<Self, E2eeError> {
        let mut st = Self {
            context: CTX_DM_REQUEST_KEY.to_owned(),
            fid: fid.to_owned(),
            key_id: pair.key_id.clone(),
            kem: KEM_NAME.to_owned(),
            public: pair.public.clone(),
            session_id: session_id.to_owned(),
            serial: serial.to_owned(),
            issued_at,
            signature: B64::default(),
        };
        st.signature = B64(sign_jcs(signer, &st.tbs())?);
        Ok(st)
    }

    fn tbs(&self) -> StatementTbs<'_> {
        StatementTbs {
            context: &self.context,
            fid: &self.fid,
            key_id: &self.key_id,
            kem: &self.kem,
            public: &self.public,
            session_id: &self.session_id,
            serial: &self.serial,
            issued_at: self.issued_at,
        }
    }

    /// Checks the shape and the signature by `signer`.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Verification`] if anything is wrong.
    pub fn verify_by(&self, signer: &VerifyingKey) -> Result<(), E2eeError> {
        let bad = |why: &str| E2eeError::Verification(why.to_owned());
        if self.context != CTX_DM_REQUEST_KEY || self.kem != KEM_NAME {
            return Err(bad("wrong request key statement"));
        }
        verify_jcs(signer, &self.tbs(), self.signature.as_slice())
            .map_err(|_| bad("bad request key signature"))
    }

    /// Verifies a published statement of `fid` end to end (§4.3.8): the signer's certificate
    /// chain, the signature, and that the signing session is approved with that key.
    ///
    /// # Errors
    ///
    /// [`E2eeError::CertPending`] while certificates or approvals are fetched;
    /// [`E2eeError::Verification`] or [`E2eeError::InvalidCredential`] if the statement does not
    /// hold.
    pub fn verify(
        &self,
        fid: &str,
        resolver: &dyn CertResolver,
        now_ms: u64,
    ) -> Result<(), E2eeError> {
        if self.fid != fid {
            return Err(E2eeError::Verification("statement of another actor".into()));
        }
        let key = signer_key(fid, &self.session_id, &self.serial, resolver, now_ms)?;
        self.verify_by(&key)?;
        let (f, s) = parse_ids(fid, &self.session_id)?;
        let statements = match resolver.approvals(&f, &s) {
            Lookup::Found(a) => a,
            Lookup::Pending => return Err(E2eeError::CertPending),
            Lookup::NotFound => {
                return Err(E2eeError::InvalidCredential("no approvals".into()));
            }
        };
        let set = ApprovalSet::evaluate(fid, &statements.into(), &[])
            .ok_or_else(|| E2eeError::InvalidCredential("actor has no approved device".into()))?;
        if !set.is_device_approved(&self.session_id, &key) {
            return Err(E2eeError::InvalidCredential(
                "the signing session is not approved".into(),
            ));
        }
        Ok(())
    }
}

fn parse_ids(fid: &str, session_id: &str) -> Result<(Fid, SessionId), E2eeError> {
    let invalid = |why: &str| E2eeError::InvalidCredential(why.to_owned());
    Ok((
        fid.parse().map_err(|_| invalid("fid"))?,
        session_id.parse().map_err(|_| invalid("session id"))?,
    ))
}

/// The key of certificate `serial` of `(fid, session_id)`, checked against the home server.
fn signer_key(
    fid: &str,
    session_id: &str,
    serial: &str,
    resolver: &dyn CertResolver,
    now_ms: u64,
) -> Result<VerifyingKey, E2eeError> {
    let invalid = |why: &str| E2eeError::InvalidCredential(why.to_owned());
    let (f, s) = parse_ids(fid, session_id)?;
    let certs = match resolver.session_certs(&f, &s) {
        Lookup::Found(c) => c,
        Lookup::Pending => return Err(E2eeError::CertPending),
        Lookup::NotFound => return Err(invalid("unknown session")),
    };
    if certs.revoked_at.is_some() {
        return Err(invalid("session revoked"));
    }
    let at = now_ms / 1000;
    if certs.home_server.verify_self_signed(at).is_err()
        || certs.home_server.subject().domain_components().join(".") != f.domain()
    {
        return Err(invalid("home server cert invalid"));
    }
    let cert = certs
        .by_serial(serial)
        .filter(|c| c.fid() == Some(&f) && c.session_id() == Some(&s))
        .filter(|c| c.verify(&certs.home_server, at).is_ok())
        .ok_or_else(|| invalid("no valid cert"))?;
    Ok(cert.public_key().clone())
}

/// The first message of a request, signed by the sender's device (§4.3.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestPayload {
    /// Always `harmony-chat.v0.dm-request`.
    pub context: String,
    /// The sender.
    pub from: String,
    /// The recipient.
    pub to: String,
    /// The host of the DM.
    pub host: String,
    /// The DM.
    pub channel_id: String,
    /// `dm` or `group_dm`.
    pub channel_type: String,
    /// The sender's name as it chose to show it (unchecked until accept).
    pub display_name: Option<String>,
    /// The message (plain, at most [`MAX_TEXT`] characters); empty if there is none.
    pub text: String,
    /// The signing session.
    pub session_id: String,
    /// The serial (`uint64s`) of the signer's ID-Cert.
    pub serial: String,
    /// When it was sent (ms).
    pub sent_at: u64,
    /// Hybrid signature over the JCS of the object without this field.
    pub signature: B64,
}

#[derive(Serialize)]
struct PayloadTbs<'a> {
    context: &'a str,
    from: &'a str,
    to: &'a str,
    host: &'a str,
    channel_id: &'a str,
    channel_type: &'a str,
    display_name: Option<&'a str>,
    text: &'a str,
    session_id: &'a str,
    serial: &'a str,
    sent_at: u64,
}

/// The fields of a request the sender chooses.
#[derive(Debug, Clone)]
pub struct RequestDraft<'a> {
    /// The sender.
    pub from: &'a str,
    /// The recipient.
    pub to: &'a str,
    /// The host of the DM.
    pub host: &'a str,
    /// The DM.
    pub channel_id: &'a str,
    /// `dm` or `group_dm`.
    pub channel_type: &'a str,
    /// The sender's display name.
    pub display_name: Option<&'a str>,
    /// The first message.
    pub text: &'a str,
    /// The signing session.
    pub session_id: &'a str,
    /// The serial (`uint64s`) of the signer's ID-Cert.
    pub serial: &'a str,
    /// When it is sent (ms).
    pub sent_at: u64,
}

impl RequestPayload {
    /// Signs a request payload.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Limit`] if the text is too long; if it cannot be canonicalised.
    pub fn sign(signer: &SigningKey, draft: &RequestDraft<'_>) -> Result<Self, E2eeError> {
        if draft.text.chars().count() > MAX_TEXT {
            return Err(E2eeError::Limit("request text".into()));
        }
        let mut p = Self {
            context: CTX_DM_REQUEST.to_owned(),
            from: draft.from.to_owned(),
            to: draft.to.to_owned(),
            host: draft.host.to_owned(),
            channel_id: draft.channel_id.to_owned(),
            channel_type: draft.channel_type.to_owned(),
            display_name: draft.display_name.map(str::to_owned),
            text: draft.text.to_owned(),
            session_id: draft.session_id.to_owned(),
            serial: draft.serial.to_owned(),
            sent_at: draft.sent_at,
            signature: B64::default(),
        };
        p.signature = B64(sign_jcs(signer, &p.tbs())?);
        Ok(p)
    }

    fn tbs(&self) -> PayloadTbs<'_> {
        PayloadTbs {
            context: &self.context,
            from: &self.from,
            to: &self.to,
            host: &self.host,
            channel_id: &self.channel_id,
            channel_type: &self.channel_type,
            display_name: self.display_name.as_deref(),
            text: &self.text,
            session_id: &self.session_id,
            serial: &self.serial,
            sent_at: self.sent_at,
        }
    }

    /// The JCS bytes to seal.
    ///
    /// # Errors
    ///
    /// If it cannot be canonicalised.
    pub fn to_bytes(&self) -> Result<Vec<u8>, E2eeError> {
        Ok(canonical_json::to_vec(self)?)
    }

    /// Parses opened bytes. This checks the shape and limits, not the signature.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if the bytes are not a payload.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, E2eeError> {
        let p: Self = serde_json::from_slice(bytes)?;
        if p.context != CTX_DM_REQUEST || p.text.chars().count() > MAX_TEXT {
            return Err(E2eeError::malformed("request payload"));
        }
        Ok(p)
    }

    /// Checks the signature against the ID-Cert `serial` of the sender's session (certificate
    /// chain to the home server included) and that the payload names this item.
    ///
    /// # Errors
    ///
    /// [`E2eeError::CertPending`] while certificates are fetched;
    /// [`E2eeError::Verification`] or [`E2eeError::InvalidCredential`] if it does not hold.
    pub fn verify(
        &self,
        to: &str,
        from: &str,
        host: &str,
        channel_id: &str,
        resolver: &dyn CertResolver,
        now_ms: u64,
    ) -> Result<(), E2eeError> {
        if self.to != to || self.from != from || self.host != host || self.channel_id != channel_id
        {
            return Err(E2eeError::Verification(
                "the request is for another conversation".into(),
            ));
        }
        let key = signer_key(from, &self.session_id, &self.serial, resolver, now_ms)?;
        verify_jcs(&key, &self.tbs(), self.signature.as_slice())
            .map_err(|_| E2eeError::Verification("bad request signature".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft<'a>() -> RequestDraft<'a> {
        RequestDraft {
            from: "alice@a.test",
            to: "bob@b.test",
            host: "a.test",
            channel_id: "01JE7R5C0000000000000000",
            channel_type: "dm",
            display_name: Some("Alice"),
            text: "hello Bob",
            session_id: "s1",
            serial: "7",
            sent_at: 1_764_720_000_000,
        }
    }

    #[test]
    fn a_request_opens_with_the_private_key_only() {
        let bob = RequestKeyPair::generate("K1").unwrap();
        let other = RequestKeyPair::generate("K1").unwrap();
        let signer = SigningKey::from_test_seed([5; 32]);
        let payload = RequestPayload::sign(&signer, &draft()).unwrap();
        let sealed = seal(
            "K1",
            bob.public.as_slice(),
            "bob@b.test",
            "alice@a.test",
            "01JE7R5C0000000000000000",
            &payload.to_bytes().unwrap(),
        )
        .unwrap();
        let bytes = bob
            .open(
                &sealed,
                "bob@b.test",
                "alice@a.test",
                "01JE7R5C0000000000000000",
            )
            .unwrap();
        assert_eq!(RequestPayload::from_bytes(&bytes).unwrap(), payload);
        // Wrong key, wrong recipient, wrong sender and wrong channel all fail.
        assert!(
            other
                .open(
                    &sealed,
                    "bob@b.test",
                    "alice@a.test",
                    "01JE7R5C0000000000000000"
                )
                .is_err()
        );
        assert!(
            bob.open(
                &sealed,
                "eve@b.test",
                "alice@a.test",
                "01JE7R5C0000000000000000"
            )
            .is_err()
        );
        assert!(
            bob.open(
                &sealed,
                "bob@b.test",
                "eve@a.test",
                "01JE7R5C0000000000000000"
            )
            .is_err()
        );
        assert!(
            bob.open(
                &sealed,
                "bob@b.test",
                "alice@a.test",
                "01JE7R5C0000000000000001"
            )
            .is_err()
        );
    }

    #[test]
    fn the_key_is_a_hybrid_kem_key() {
        let k = RequestKeyPair::generate("K1").unwrap();
        // X-Wing: 1184 bytes of ML-KEM-768 plus 32 of X25519.
        assert_eq!(k.public.as_slice().len(), 1216);
        let again = RequestKeyPair::from_parts("K1", k.public.clone(), k.private_bytes().to_vec());
        let sealed = seal("K1", k.public.as_slice(), "b@b", "a@a", "c", b"x").unwrap();
        assert_eq!(again.open(&sealed, "b@b", "a@a", "c").unwrap(), b"x");
    }

    #[test]
    fn a_statement_verifies_by_the_signer_and_breaks_when_changed() {
        let signer = SigningKey::from_test_seed([6; 32]);
        let pair = RequestKeyPair::generate("K2").unwrap();
        let st = RequestKeyStatement::sign(&signer, "bob@b.test", "s9", "3", &pair, 10).unwrap();
        st.verify_by(&signer.verifying_key()).unwrap();
        let mut forged = st.clone();
        forged.public = RequestKeyPair::generate("K2").unwrap().public;
        assert!(forged.verify_by(&signer.verifying_key()).is_err());
        let other = SigningKey::from_test_seed([7; 32]);
        assert!(st.verify_by(&other.verifying_key()).is_err());
    }

    #[test]
    fn the_text_is_limited() {
        let signer = SigningKey::from_test_seed([5; 32]);
        let long = "x".repeat(MAX_TEXT + 1);
        let mut d = draft();
        d.text = &long;
        assert!(RequestPayload::sign(&signer, &d).is_err());
    }
}
