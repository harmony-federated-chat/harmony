// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Message envelopes (spec §2.9.1) and the outer signature (spec §4.8.1).

use harmony_core::keys::Signature;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, types::Json};

use super::{
    certs::CertLookup,
    error::{ChatCode, ChatError, ChatResult},
    ids::{b64u, now_ms, unb64u},
    state::ChatState,
};

/// Largest accepted clock difference of `client_ts` (spec §2.9.1).
pub const MAX_CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;
/// Encrypted plaintext limit: 64 KiB, padded to 256, plus the AEAD tag (spec §7).
pub const MAX_CIPHERTEXT_BYTES: usize = 64 * 1024 + 256 + 16;
/// Attachment blobs per envelope: 10 files, their thumbnails and 5 embed images (spec §7).
pub const MAX_ATTACHMENT_IDS: usize = 25;

/// The cleartext copy of the mentions (spec §2.9.1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MentionHints {
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub everyone: bool,
}

/// An envelope as a client sends it: the stored envelope without `id` and `created_at`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnvelopeRequest {
    #[serde(default)]
    pub channel_id: Option<String>,
    pub kind: String,
    #[serde(default)]
    pub target_id: Option<String>,
    pub author: String,
    pub session_id: String,
    pub cert_serial: String,
    pub group_id: String,
    pub epoch: i64,
    pub nonce: String,
    pub ciphertext: String,
    pub client_ref: String,
    pub client_ts: i64,
    #[serde(default)]
    pub attachment_ids: Vec<String>,
    #[serde(default)]
    pub mention_hints: Option<MentionHints>,
    #[serde(default)]
    pub reaction_tag: Option<String>,
    pub signature: String,
}

/// The bytes the outer signature covers: JCS of the object of spec §4.8.1.
///
/// # Panics
///
/// Never: the object is always canonicalizable.
#[must_use]
pub fn outer_tbs(req: &EnvelopeRequest, channel_id: &str) -> Vec<u8> {
    let ciphertext = unb64u(&req.ciphertext).unwrap_or_default();
    let object = json!({
        "context": "harmony-chat.v0.envelope",
        "channel_id": channel_id,
        "kind": req.kind,
        "target_id": req.target_id,
        "author": req.author,
        "session_id": req.session_id,
        "cert_serial": req.cert_serial,
        "group_id": req.group_id,
        "epoch": req.epoch,
        "nonce": req.nonce,
        "ciphertext_sha256": b64u(&Sha256::digest(&ciphertext)),
        "client_ref": req.client_ref,
        "client_ts": req.client_ts,
        "attachment_ids": req.attachment_ids,
        "mention_hints": req.mention_hints,
        "reaction_tag": req.reaction_tag,
    });
    harmony_core::canonical_json::to_vec(&object).expect("JSON is canonicalizable")
}

/// Checks the shape of an envelope request: sizes, encodings and the clock (spec §5.9.2 step 1).
pub fn validate(req: &EnvelopeRequest, channel_id: &str, expected_kind: &str) -> ChatResult<()> {
    if req.channel_id.as_deref().is_some_and(|c| c != channel_id) {
        return Err(ChatError::validation(
            "channel_id",
            "does not match the path",
        ));
    }
    if req.kind != expected_kind {
        return Err(ChatError::validation(
            "kind",
            format!("must be {expected_kind}"),
        ));
    }
    match (expected_kind, &req.target_id) {
        ("message", Some(_)) => return Err(ChatError::validation("target_id", "must be null")),
        ("edit" | "reaction", None) => {
            return Err(ChatError::validation("target_id", "is required"));
        }
        _ => {}
    }
    if expected_kind == "reaction" {
        let tag_ok = req
            .reaction_tag
            .as_deref()
            .and_then(unb64u)
            .is_some_and(|t| t.len() == 16);
        if !tag_ok {
            return Err(ChatError::validation(
                "reaction_tag",
                "must be 16 bytes (b64u)",
            ));
        }
        if req.mention_hints.is_some() {
            return Err(ChatError::validation(
                "mention_hints",
                "must be null for reactions",
            ));
        }
    } else if req.reaction_tag.is_some() {
        return Err(ChatError::validation("reaction_tag", "must be null"));
    }
    let length = |text: &str| unb64u(text).map(|b| b.len());
    if length(&req.nonce) != Some(24) {
        return Err(ChatError::validation("nonce", "must be 24 bytes (b64u)"));
    }
    if length(&req.client_ref) != Some(16) {
        return Err(ChatError::validation(
            "client_ref",
            "must be 16 bytes (b64u)",
        ));
    }
    if length(&req.signature) != Some(harmony_core::keys::SIGNATURE_LEN) {
        return Err(ChatError::validation(
            "signature",
            "must be a 4691-byte hybrid signature (b64u)",
        ));
    }
    match length(&req.ciphertext) {
        None | Some(0) => return Err(ChatError::validation("ciphertext", "must be b64u bytes")),
        Some(n) if n > MAX_CIPHERTEXT_BYTES => {
            return Err(ChatError::new(
                ChatCode::PayloadTooLarge,
                "ciphertext too large",
            ));
        }
        Some(_) => {}
    }
    if req.epoch < 0 || req.epoch > (1 << 53) - 1 {
        return Err(ChatError::validation("epoch", "out of range"));
    }
    if (req.client_ts - now_ms()).abs() > MAX_CLOCK_SKEW_MS {
        return Err(ChatError::validation(
            "client_ts",
            "more than 5 minutes off the server clock",
        ));
    }
    if req.attachment_ids.len() > MAX_ATTACHMENT_IDS {
        return Err(ChatError::limit("attachments per message"));
    }
    if req.cert_serial.parse::<u64>().is_err() {
        return Err(ChatError::validation(
            "cert_serial",
            "must be a decimal uint64 string",
        ));
    }
    Ok(())
}

/// How well the author's certificate checked out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verified {
    /// `currentVerified`.
    Current,
    /// Accepted under the availability profile (core §11.2.3): `degradedContinuity`.
    Degraded,
}

/// Verifies the outer signature against the author's ID-Cert (spec §4.8.1, core §9.5.1). With
/// `allow_degraded`, a certificate whose status the home server cannot confirm, but which this
/// server knows to have been valid, is accepted as [`Verified::Degraded`] (core §11.2.3).
pub async fn verify_outer(
    state: &ChatState,
    req: &EnvelopeRequest,
    channel_id: &str,
    allow_degraded: bool,
) -> ChatResult<Verified> {
    let mut verified = Verified::Current;
    let key = match state
        .certs()
        .lookup(&req.author, &req.session_id, &req.cert_serial)
        .await
    {
        CertLookup::Verified(key) => key,
        CertLookup::Unverifiable => {
            let known = if allow_degraded {
                state
                    .certs()
                    .lookup_degraded(&req.author, &req.session_id, &req.cert_serial)
                    .await
            } else {
                None
            };
            let Some(key) = known else {
                return Err(ChatError::new(
                    ChatCode::CertUnverifiable,
                    "the author's certificate cannot be verified right now",
                ));
            };
            verified = Verified::Degraded;
            key
        }
        CertLookup::Rejected => {
            return Err(ChatError::new(
                ChatCode::SignatureInvalid,
                "unknown or revoked certificate",
            ));
        }
    };
    let signature = unb64u(&req.signature)
        .and_then(|bytes| Signature::from_bytes(&bytes).ok())
        .ok_or_else(|| ChatError::validation("signature", "malformed"))?;
    key.verify(&outer_tbs(req, channel_id), &signature)
        .map_err(|_| ChatError::new(ChatCode::SignatureInvalid, "the signature does not verify"))?;
    Ok(verified)
}

/// `chat_messages` columns as [`MessageRow`] reads them.
pub const MESSAGE_COLS: &str = "id, channel_id, kind, target_id, author, session_id, cert_serial, \
    group_id, epoch, nonce, ciphertext, client_ref, client_ts, attachment_ids, mention_hints, \
    reaction_tag, signature, created_at, verification, thread_id, webhook_id, webhook";

/// A stored envelope.
#[derive(Clone, Debug, FromRow)]
pub struct MessageRow {
    pub id: String,
    pub channel_id: String,
    pub kind: String,
    pub target_id: Option<String>,
    pub author: String,
    pub session_id: String,
    pub cert_serial: String,
    pub group_id: String,
    pub epoch: i64,
    pub nonce: String,
    pub ciphertext: String,
    pub client_ref: String,
    pub client_ts: i64,
    pub attachment_ids: Json<Vec<String>>,
    pub mention_hints: Option<Json<MentionHints>>,
    pub reaction_tag: Option<String>,
    pub signature: String,
    pub created_at: i64,
    /// The verification state (core §9.5.3) as this host knows it: `currentVerified`, or
    /// `degradedContinuity` / `revoked` for what was accepted under the availability profile.
    pub verification: String,
    /// The thread the message is in (spec §2.18.2), set by the host.
    pub thread_id: Option<String>,
    /// The webhook that posted the message (spec §2.20.2); the envelope columns are then empty.
    pub webhook_id: Option<String>,
    /// `{ name, avatar_url, content }` of a webhook message: plaintext to the host.
    pub webhook: Option<Json<Value>>,
}

impl MessageRow {
    /// The envelope of spec §2.9.1.
    #[must_use]
    pub fn json(&self) -> Value {
        if let (Some(id), Some(webhook)) = (&self.webhook_id, &self.webhook) {
            // Spec §2.20.2: a distinct, unencrypted kind.
            let mut hook = webhook.0.clone();
            hook["id"] = json!(id);
            return json!({
                "id": self.id, "channel_id": self.channel_id, "kind": "webhook",
                "target_id": null, "author": self.author, "session_id": "", "cert_serial": "0",
                "group_id": "", "epoch": 0, "nonce": "", "ciphertext": "",
                "client_ref": self.client_ref, "client_ts": self.client_ts, "attachment_ids": [],
                "mention_hints": null, "reaction_tag": null, "signature": "",
                "created_at": self.created_at, "verification": self.verification,
                "thread_id": self.thread_id, "webhook": hook,
            });
        }
        json!({
            "id": self.id, "channel_id": self.channel_id, "kind": self.kind,
            "target_id": self.target_id, "author": self.author, "session_id": self.session_id,
            "cert_serial": self.cert_serial, "group_id": self.group_id, "epoch": self.epoch,
            "nonce": self.nonce, "ciphertext": self.ciphertext, "client_ref": self.client_ref,
            "client_ts": self.client_ts, "attachment_ids": self.attachment_ids.0,
            "mention_hints": self.mention_hints.as_ref().map(|h| &h.0),
            "reaction_tag": self.reaction_tag, "signature": self.signature,
            "created_at": self.created_at, "verification": self.verification,
            "thread_id": self.thread_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> EnvelopeRequest {
        EnvelopeRequest {
            channel_id: None,
            kind: "message".into(),
            target_id: None,
            author: "alice@example.org".into(),
            session_id: "a1".into(),
            cert_serial: "7".into(),
            group_id: "g".into(),
            epoch: 3,
            nonce: "n".into(),
            ciphertext: b64u(b"hello"),
            client_ref: "r".into(),
            client_ts: 5,
            attachment_ids: vec![],
            mention_hints: None,
            reaction_tag: None,
            signature: "s".into(),
        }
    }

    #[test]
    fn outer_tbs_is_the_jcs_object_of_the_spec() {
        let tbs = String::from_utf8(outer_tbs(&request(), "C")).unwrap();
        let digest = b64u(&Sha256::digest(b"hello"));
        let expected = format!(
            concat!(
                r#"{{"attachment_ids":[],"author":"alice@example.org","cert_serial":"7","#,
                r#""channel_id":"C","ciphertext_sha256":"{}","client_ref":"r","client_ts":5,"#,
                r#""context":"harmony-chat.v0.envelope","epoch":3,"group_id":"g","kind":"message","#,
                r#""mention_hints":null,"nonce":"n","reaction_tag":null,"session_id":"a1","#,
                r#""target_id":null}}"#
            ),
            digest
        );
        assert_eq!(tbs, expected);
    }
}
