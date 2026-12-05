// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Message batches (core §12.4.1) and the checks of re-signing (core §12.3).

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    certs::{CertError, IdCert},
    keys::{KeyError, Signature, SigningKey, VerifyingKey},
    message::MessageError,
};

/// The members of a message's content that a re-signing may change: whose message it is and
/// which key signed it. Everything else must stay byte-for-byte equal (core §12.3: "only FID and
/// signature related fields have changed").
pub const OWNERSHIP_FIELDS: [&str; 3] = ["author", "session_id", "cert_serial"];

/// Why a batch does not check out.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BatchError {
    /// `id_cert` is not a PEM ID-Cert.
    #[error("id_cert: {0}")]
    Cert(#[from] CertError),
    /// A signature is not encoded as unpadded base64url of a hybrid signature.
    #[error("message {0}: malformed signature")]
    Malformed(String),
    /// A signature does not verify over the content with the batch's certificate.
    #[error("{0}")]
    BadSignature(String),
    /// The content cannot be canonicalized.
    #[error("message {0}: {1}")]
    Canonical(String, MessageError),
}

/// One message of a batch: its signature and full content (core §12.4.1). `id` is an addition
/// that lets the server match a returned message to the one it sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchMessage {
    /// The message's identifier at the server that stores it.
    pub id: String,
    /// Unpadded base64url of the hybrid signature over the JCS bytes of `content`.
    pub signature: String,
    /// The complete message content, as the extension defines it.
    pub content: Value,
}

impl BatchMessage {
    /// Signs `content` as `key`.
    ///
    /// # Errors
    ///
    /// [`BatchError::Canonical`] if the content is not I-JSON.
    pub fn sign(id: &str, content: Value, key: &SigningKey) -> Result<Self, BatchError> {
        let bytes = crate::message::signing_bytes(&content)
            .map_err(|e| BatchError::Canonical(id.to_owned(), e))?;
        Ok(Self {
            id: id.to_owned(),
            signature: URL_SAFE_NO_PAD.encode(key.sign(&bytes).to_bytes()),
            content,
        })
    }

    /// Checks the signature against `key`.
    ///
    /// # Errors
    ///
    /// [`BatchError`] naming this message.
    pub fn verify(&self, key: &VerifyingKey) -> Result<(), BatchError> {
        let signature = URL_SAFE_NO_PAD
            .decode(&self.signature)
            .ok()
            .and_then(|b| Signature::from_bytes(&b).ok())
            .ok_or_else(|| BatchError::Malformed(self.id.clone()))?;
        let bytes = crate::message::signing_bytes(&self.content)
            .map_err(|e| BatchError::Canonical(self.id.clone(), e))?;
        key.verify(&bytes, &signature)
            .map_err(|_: KeyError| BatchError::BadSignature(self.id.clone()))
    }
}

/// Messages signed with the same ID-Cert (core §12.4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageBatch {
    /// The ID-Cert that made the signatures, PEM encoded.
    pub id_cert: String,
    /// The messages.
    pub messages: Vec<BatchMessage>,
}

impl MessageBatch {
    /// Parses `id_cert` and verifies every signature with it. Whether the certificate is valid
    /// is for the caller to judge (it needs the home server's certificate).
    ///
    /// # Errors
    ///
    /// The first [`BatchError`].
    pub fn verify(&self) -> Result<IdCert, BatchError> {
        let cert = IdCert::from_pem(&self.id_cert)?;
        for message in &self.messages {
            message.verify(cert.public_key())?;
        }
        Ok(cert)
    }
}

/// Whether `new` equals `old` except for the [`OWNERSHIP_FIELDS`] (which may differ, appear or
/// disappear together with the old ones only if `old` had them).
#[must_use]
pub fn ownership_only_change(old: &Value, new: &Value) -> bool {
    let (Some(old), Some(new)) = (old.as_object(), new.as_object()) else {
        return false;
    };
    let strip = |m: &serde_json::Map<String, Value>| {
        m.iter()
            .filter(|(k, _)| !OWNERSHIP_FIELDS.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let same_shape = OWNERSHIP_FIELDS
        .iter()
        .all(|f| old.contains_key(*f) == new.contains_key(*f));
    same_shape && strip(old) == strip(new)
}

/// Re-signs a batch as the new actor (core §12.3 step "Re-sign messages with own keys"): the
/// ownership members present in the content become `fid`, `session_id` and the serial of
/// `cert`, and every message is signed with `key`. The caller has verified the old batch.
///
/// # Errors
///
/// [`BatchError::Canonical`] for content that is not I-JSON.
pub fn resign_batch(
    old: &MessageBatch,
    cert: &IdCert,
    fid: &str,
    session_id: &str,
    key: &SigningKey,
) -> Result<MessageBatch, BatchError> {
    let serial = cert.serial().to_decimal();
    let mut messages = Vec::with_capacity(old.messages.len());
    for message in &old.messages {
        let mut content = message.content.clone();
        if let Some(object) = content.as_object_mut() {
            for (field, value) in [
                ("author", fid),
                ("session_id", session_id),
                ("cert_serial", serial.as_str()),
            ] {
                if let Some(slot) = object.get_mut(field) {
                    *slot = Value::String(value.to_owned());
                }
            }
        }
        messages.push(BatchMessage::sign(&message.id, content, key)?);
    }
    Ok(MessageBatch {
        id_cert: cert.to_pem(),
        messages,
    })
}

/// The identifier of a public key in `allowedResigningKeys` (core §12.3): the lowercase hex
/// SHA-256 fingerprint of the hybrid public key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ResigningKey(String);

impl ResigningKey {
    /// The identifier of `key`.
    #[must_use]
    pub fn of(key: &VerifyingKey) -> Self {
        Self(crate::encoding::hex_encode(&key.fingerprint()))
    }

    /// Whether this identifies `key`.
    #[must_use]
    pub fn matches(&self, key: &VerifyingKey) -> bool {
        *self == Self::of(key)
    }

    /// The hex text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for ResigningKey {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        if s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Self(s.to_owned()))
        } else {
            Err("a resigning key is 64 lowercase hexadecimal digits".into())
        }
    }
}

impl TryFrom<String> for ResigningKey {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<ResigningKey> for String {
    fn from(k: ResigningKey) -> Self {
        k.0
    }
}
