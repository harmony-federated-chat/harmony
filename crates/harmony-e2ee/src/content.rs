// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Envelopes, content encryption and signatures (§2.9, §4.7, §4.8), reaction
//! tags (§4.7.4) and report evidence (§4.11).
//!
//! These are pure functions; the engine supplies keys and randomness.

use chacha20poly1305::aead::{Aead, KeyInit, Payload as AeadPayload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use harmony_core::canonical_json;
use harmony_core::certs::IdCert;
use harmony_core::keys::SigningKey;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::expression::Picture;
use crate::history::expand;
use crate::labels::{CTX_AAD, CTX_CONTENT, CTX_ENVELOPE, REACTION};
use crate::resolver::{CertResolver, Lookup};
use crate::signing::{serial_to_uint64s, sign_jcs, verify_jcs};
use crate::{B64, E2eeError};

/// Padding block of the envelope plaintext (§4.7.1).
pub const PAD_BLOCK: usize = 256;
/// Maximum plaintext before padding (§7).
pub const MAX_PLAINTEXT: usize = 64 * 1024;

/// Envelope kinds (§2.9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeKind {
    /// A new message.
    Message,
    /// An edit of `target_id`.
    Edit,
    /// A reaction to `target_id`.
    Reaction,
}

/// Cleartext mention copy (§2.9.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MentionHints {
    /// Mentioned users.
    pub users: Vec<String>,
    /// Mentioned roles.
    pub roles: Vec<String>,
    /// `@everyone`.
    pub everyone: bool,
}

/// A stored and relayed envelope (§2.9.1). Host-only fields that are not
/// signed (`latest_edit`, `reactions`) are ignored on input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Assigned by the host; absent in requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The channel.
    pub channel_id: String,
    /// The kind.
    pub kind: EnvelopeKind,
    /// The target of an edit or reaction.
    pub target_id: Option<String>,
    /// The sending actor.
    pub author: String,
    /// The sending session.
    pub session_id: String,
    /// Serial of the ID-Cert that made `signature`.
    pub cert_serial: String,
    /// Group of the history key.
    pub group_id: B64,
    /// Epoch of the history key.
    pub epoch: u64,
    /// 24-byte nonce.
    pub nonce: B64,
    /// The ciphertext.
    pub ciphertext: B64,
    /// 16-byte idempotency key.
    pub client_ref: B64,
    /// Sender clock (ms).
    pub client_ts: u64,
    /// Attachment blobs referenced.
    #[serde(default)]
    pub attachment_ids: Vec<String>,
    /// Cleartext mentions.
    pub mention_hints: Option<MentionHints>,
    /// Reaction tag (reactions only).
    pub reaction_tag: Option<B64>,
    /// Outer signature (§4.8.1).
    pub signature: B64,
    /// Host clock at acceptance; absent in requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<u64>,
}

/// The signed inner payload (§4.8.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Payload {
    /// Always `harmony-chat.v0.content`.
    pub context: String,
    /// The channel.
    pub channel_id: String,
    /// The kind.
    pub kind: EnvelopeKind,
    /// The target.
    pub target_id: Option<String>,
    /// The author.
    pub author: String,
    /// The session.
    pub session_id: String,
    /// The cert serial.
    pub cert_serial: String,
    /// The idempotency key.
    pub client_ref: B64,
    /// Sender clock.
    pub client_ts: u64,
    /// Kind-specific body (§2.9.2).
    pub body: serde_json::Value,
}

/// The encrypted plaintext: `{ "payload": P, "signature": S }` (§4.8.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedContent {
    /// The payload.
    pub payload: Payload,
    /// Ed25519 over JCS(payload) by the author's identity key.
    pub signature: B64,
}

/// A reaction emoji (§2.9.2): a Unicode emoji, or (v0.2, §2.16) a custom one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Emoji {
    /// One emoji grapheme cluster.
    Unicode(String),
    /// A custom emoji by id, with the name it had when it was used.
    Custom(CustomEmoji),
}

/// A custom emoji reference (§2.16.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomEmoji {
    /// The emoji's id.
    pub id: String,
    /// Its name.
    pub name: String,
    /// Its picture, if it is not of the community the message is in (§2.16.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<Picture>,
}

impl CustomEmoji {
    /// Whether these are a name and an id an emoji can have (§2.16.1). What another member sends
    /// is not read otherwise: apps write both into texts.
    #[must_use]
    pub fn is_plain(name: &str, id: &str) -> bool {
        (2..=32).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && (1..=64).contains(&id.len())
            && id.bytes().all(|b| b.is_ascii_alphanumeric())
    }
}

impl Emoji {
    /// An emoji from its text form: `<:name:id>` is a custom emoji, anything else is taken as
    /// Unicode.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        text.strip_prefix("<:")
            .and_then(|t| t.strip_suffix('>'))
            .and_then(|t| t.split_once(':'))
            .filter(|(name, id)| !name.is_empty() && !id.is_empty() && !id.contains(':'))
            .map_or_else(
                || Self::Unicode(text.to_owned()),
                |(name, id)| {
                    Self::Custom(CustomEmoji {
                        id: id.to_owned(),
                        name: name.to_owned(),
                        picture: None,
                    })
                },
            )
    }

    /// The text form: the emoji itself, or `<:name:id>`.
    #[must_use]
    pub fn token(&self) -> String {
        match self {
            Self::Unicode(u) => u.clone(),
            Self::Custom(c) => format!("<:{}:{}>", c.name, c.id),
        }
    }

    /// The emoji of a decrypted reaction body's `emoji` member, if it is one with a name and id
    /// that can be. A picture that makes no sense is left out.
    #[must_use]
    pub fn from_body(value: &serde_json::Value) -> Option<Self> {
        let emoji = Self::deserialize(value).ok().or_else(|| {
            let mut plain = value.clone();
            plain.get_mut("custom")?.as_object_mut()?.remove("picture");
            serde_json::from_value(plain).ok()
        })?;
        match &emoji {
            // It must not pose as a custom one.
            Self::Unicode(text) => !text.starts_with("<:"),
            Self::Custom(c) => CustomEmoji::is_plain(&c.name, &c.id),
        }
        .then_some(emoji)
    }

    /// The picture that came with it.
    #[must_use]
    pub fn picture(&self) -> Option<&Picture> {
        match self {
            Self::Unicode(_) => None,
            Self::Custom(c) => c.picture.as_ref(),
        }
    }
}

#[derive(Serialize)]
struct Aad<'a> {
    context: &'a str,
    channel_id: &'a str,
    kind: EnvelopeKind,
    target_id: &'a Option<String>,
    author: &'a str,
    session_id: &'a str,
    group_id: &'a B64,
    epoch: u64,
    client_ref: &'a B64,
}

#[derive(Serialize)]
struct OuterTbs<'a> {
    context: &'a str,
    channel_id: &'a str,
    kind: EnvelopeKind,
    target_id: &'a Option<String>,
    author: &'a str,
    session_id: &'a str,
    cert_serial: &'a str,
    group_id: &'a B64,
    epoch: u64,
    nonce: &'a B64,
    ciphertext_sha256: B64,
    client_ref: &'a B64,
    client_ts: u64,
    attachment_ids: &'a [String],
    mention_hints: &'a Option<MentionHints>,
    reaction_tag: &'a Option<B64>,
}

impl Envelope {
    /// The AAD of the content encryption (§4.7.1).
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if canonicalisation fails.
    pub fn aad(&self) -> Result<Vec<u8>, E2eeError> {
        Ok(canonical_json::to_vec(&Aad {
            context: CTX_AAD,
            channel_id: &self.channel_id,
            kind: self.kind,
            target_id: &self.target_id,
            author: &self.author,
            session_id: &self.session_id,
            group_id: &self.group_id,
            epoch: self.epoch,
            client_ref: &self.client_ref,
        })?)
    }

    fn outer_tbs(&self) -> OuterTbs<'_> {
        OuterTbs {
            context: CTX_ENVELOPE,
            channel_id: &self.channel_id,
            kind: self.kind,
            target_id: &self.target_id,
            author: &self.author,
            session_id: &self.session_id,
            cert_serial: &self.cert_serial,
            group_id: &self.group_id,
            epoch: self.epoch,
            nonce: &self.nonce,
            ciphertext_sha256: B64(Sha256::digest(self.ciphertext.as_slice()).to_vec()),
            client_ref: &self.client_ref,
            client_ts: self.client_ts,
            attachment_ids: &self.attachment_ids,
            mention_hints: &self.mention_hints,
            reaction_tag: &self.reaction_tag,
        }
    }

    /// The JCS bytes covered by the outer signature (§4.8.1).
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if canonicalisation fails.
    pub fn outer_signed_bytes(&self) -> Result<Vec<u8>, E2eeError> {
        Ok(canonical_json::to_vec(&self.outer_tbs())?)
    }

    /// Sets `signature` to the outer signature by `key` (§4.8.1).
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if canonicalisation fails.
    pub fn sign_outer(&mut self, key: &SigningKey) -> Result<(), E2eeError> {
        self.signature = B64(sign_jcs(key, &self.outer_tbs())?);
        Ok(())
    }

    /// Verifies the outer signature with `cert`'s key.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Verification`] if it does not verify.
    pub fn verify_outer(&self, cert: &IdCert) -> Result<(), E2eeError> {
        verify_jcs(
            cert.public_key(),
            &self.outer_tbs(),
            self.signature.as_slice(),
        )
    }
}

impl Payload {
    /// Checks that the payload's fields equal the envelope's (§4.8.2).
    ///
    /// # Errors
    ///
    /// [`E2eeError::Verification`] on any difference.
    pub fn check_matches(&self, env: &Envelope) -> Result<(), E2eeError> {
        let same = self.context == CTX_CONTENT
            && self.channel_id == env.channel_id
            && self.kind == env.kind
            && self.target_id == env.target_id
            && self.author == env.author
            && self.session_id == env.session_id
            && self.cert_serial == env.cert_serial
            && self.client_ref == env.client_ref
            && self.client_ts == env.client_ts;
        if same {
            Ok(())
        } else {
            Err(E2eeError::Verification(
                "payload differs from envelope".into(),
            ))
        }
    }
}

impl SignedContent {
    /// Signs `payload` with the author's identity key.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if canonicalisation fails.
    pub fn sign(payload: Payload, key: &SigningKey) -> Result<Self, E2eeError> {
        let signature = B64(sign_jcs(key, &payload)?);
        Ok(Self { payload, signature })
    }

    /// Verifies the inner signature with `cert`'s key.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Verification`] if it does not verify.
    pub fn verify(&self, cert: &IdCert) -> Result<(), E2eeError> {
        verify_jcs(cert.public_key(), &self.payload, self.signature.as_slice())
    }

    /// Parses decrypted, unpadded plaintext bytes (must be canonical JSON).
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if they are not canonical JSON of the right shape.
    pub fn parse(bytes: &[u8]) -> Result<Self, E2eeError> {
        canonical_json::verify(bytes)?;
        Ok(serde_json::from_slice(bytes)?)
    }
}

/// Pads `plaintext` with `0x00` to a multiple of `block`.
#[must_use]
pub fn pad(mut plaintext: Vec<u8>, block: usize) -> Vec<u8> {
    let rem = plaintext.len() % block;
    if rem != 0 {
        plaintext.resize(plaintext.len() + block - rem, 0);
    }
    plaintext
}

/// Strips trailing `0x00` bytes (JCS output never ends in `0x00`).
#[must_use]
pub fn unpad(plaintext: &[u8]) -> &[u8] {
    let end = plaintext.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    &plaintext[..end]
}

/// XChaCha20-Poly1305 encryption (§4.7.2).
///
/// # Errors
///
/// [`E2eeError::Verification`] if encryption fails (not expected).
pub fn xchacha_seal(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, E2eeError> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(nonce),
            AeadPayload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| E2eeError::Verification("encryption failed".into()))
}

/// XChaCha20-Poly1305 decryption (§4.7.2).
///
/// # Errors
///
/// [`E2eeError::Verification`] if the tag does not verify or the nonce is
/// not 24 bytes.
pub fn xchacha_open(
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, E2eeError> {
    if nonce.len() != 24 {
        return Err(E2eeError::Verification("nonce must be 24 bytes".into()));
    }
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(nonce),
            AeadPayload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| E2eeError::Verification("AEAD failure".into()))
}

/// Encrypts signed content for `env` under `channel_key` and fills in
/// `ciphertext` (§4.7.1). Returns the unpadded plaintext bytes.
///
/// # Errors
///
/// [`E2eeError::Limit`] if the plaintext exceeds 64 KiB, or a
/// canonicalisation error.
pub fn seal_content(
    env: &mut Envelope,
    content: &SignedContent,
    channel_key: &[u8; 32],
    nonce: [u8; 24],
) -> Result<Vec<u8>, E2eeError> {
    let plain = canonical_json::to_vec(content)?;
    if plain.len() > MAX_PLAINTEXT {
        return Err(E2eeError::Limit("plaintext over 64 KiB".into()));
    }
    env.nonce = B64(nonce.to_vec());
    let aad = env.aad()?;
    let ct = xchacha_seal(channel_key, &nonce, &aad, &pad(plain.clone(), PAD_BLOCK))?;
    env.ciphertext = B64(ct);
    Ok(plain)
}

/// Decrypts `env` with `channel_key`. Returns the unpadded plaintext bytes
/// and the parsed content (not yet verified).
///
/// # Errors
///
/// [`E2eeError::Verification`] on AEAD failure, [`E2eeError::Malformed`] if
/// the plaintext is not canonical JSON of the right shape.
pub fn open_content(
    env: &Envelope,
    channel_key: &[u8; 32],
) -> Result<(Vec<u8>, SignedContent), E2eeError> {
    let padded = xchacha_open(
        channel_key,
        env.nonce.as_slice(),
        &env.aad()?,
        env.ciphertext.as_slice(),
    )?;
    let plain = unpad(&padded).to_vec();
    let content = SignedContent::parse(&plain)?;
    Ok((plain, content))
}

/// The reaction tag of `emoji` under the target message's channel key
/// (§4.7.4).
///
/// # Errors
///
/// [`E2eeError::Malformed`] if canonicalisation fails.
pub fn reaction_tag(target_channel_key: &[u8; 32], emoji: &Emoji) -> Result<[u8; 16], E2eeError> {
    let tag_key = expand(target_channel_key, REACTION);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(tag_key.as_ref())
        .map_err(|_| E2eeError::malformed("hmac key"))?;
    // A custom emoji counts by id alone, so renaming it does not split its reactions (§2.16.4).
    // One with a picture counts by that too: whoever joins a reaction joins what they see.
    let input = match emoji {
        Emoji::Unicode(_) => serde_json::to_value(emoji),
        Emoji::Custom(c) => Ok(match &c.picture {
            None => serde_json::json!({ "custom": { "id": c.id } }),
            Some(p) => serde_json::json!({ "custom": { "id": c.id, "digest": p.digest } }),
        }),
    }
    .map_err(|_| E2eeError::malformed("emoji"))?;
    mac.update(&canonical_json::to_vec(&input)?);
    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    Ok(tag)
}

/// One piece of report evidence (§5.9.7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    /// The stored envelope, unchanged.
    pub envelope: Envelope,
    /// The decrypted plaintext bytes without padding.
    pub plaintext: B64,
    /// PEM of the author's ID-Cert named by `cert_serial`.
    pub cert: String,
}

/// Verifies report evidence (§4.11 step 2, minus the comparison with the
/// stored envelope, which only the host can do): the plaintext's payload
/// matches the envelope, the cert is the author's cert with that serial and
/// chains to the author's home server, and the inner and outer signatures
/// verify.
///
/// # Errors
///
/// [`E2eeError::CertPending`] if the home server certificate is not known
/// yet, [`E2eeError::Verification`] if the evidence is forged or altered.
pub fn verify_evidence(
    evidence: &Evidence,
    resolver: &dyn CertResolver,
) -> Result<Payload, E2eeError> {
    let bad = |why: &str| E2eeError::Verification(why.to_owned());
    let env = &evidence.envelope;
    let cert = IdCert::from_pem(&evidence.cert).map_err(|_| bad("bad cert"))?;
    let fid = cert.fid().ok_or_else(|| bad("not an actor cert"))?;
    let sid = cert.session_id().ok_or_else(|| bad("not an actor cert"))?;
    if fid.to_string() != env.author
        || sid.as_str() != env.session_id
        || serial_to_uint64s(cert.serial())? != env.cert_serial
    {
        return Err(bad("cert does not name the envelope's author"));
    }
    let certs = match resolver.session_certs(fid, sid) {
        Lookup::Found(c) => c,
        Lookup::Pending => return Err(E2eeError::CertPending),
        Lookup::NotFound => return Err(bad("unknown session")),
    };
    let at = env.created_at.unwrap_or(env.client_ts) / 1000;
    cert.verify(&certs.home_server, at)
        .map_err(|_| bad("cert does not chain to the home server"))?;
    let content = SignedContent::parse(evidence.plaintext.as_slice())?;
    content.payload.check_matches(env)?;
    content.verify(&cert)?;
    env.verify_outer(&cert)?;
    Ok(content.payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_to_block_and_back() {
        let p = pad(b"{\"a\":1}".to_vec(), 256);
        assert_eq!(p.len(), 256);
        assert_eq!(unpad(&p), b"{\"a\":1}");
        let exact = vec![b'x'; 256];
        assert_eq!(pad(exact.clone(), 256), exact);
    }

    #[test]
    fn xchacha_rejects_wrong_aad() {
        let key = [1u8; 32];
        let nonce = [2u8; 24];
        let ct = xchacha_seal(&key, &nonce, b"aad", b"hello").unwrap();
        assert_eq!(xchacha_open(&key, &nonce, b"aad", &ct).unwrap(), b"hello");
        assert!(xchacha_open(&key, &nonce, b"other", &ct).is_err());
    }

    #[test]
    fn reaction_tags_equal_for_equal_emoji() {
        let ck = [9u8; 32];
        let a = reaction_tag(&ck, &Emoji::Unicode("👍".into())).unwrap();
        let b = reaction_tag(&ck, &Emoji::Unicode("👍".into())).unwrap();
        let c = reaction_tag(&ck, &Emoji::Unicode("🎉".into())).unwrap();
        let d = reaction_tag(&[8u8; 32], &Emoji::Unicode("👍".into())).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    #[test]
    fn custom_emoji_have_a_text_form_and_a_wire_form() {
        let e = Emoji::parse("<:party:01JE9B10ABC>");
        assert_eq!(
            e,
            Emoji::Custom(CustomEmoji {
                id: "01JE9B10ABC".into(),
                name: "party".into(),
                picture: None
            })
        );
        assert_eq!(e.token(), "<:party:01JE9B10ABC>");
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            serde_json::json!({ "custom": { "id": "01JE9B10ABC", "name": "party" } })
        );
        assert_eq!(
            serde_json::to_value(Emoji::parse("👍")).unwrap(),
            serde_json::json!({ "unicode": "👍" })
        );
        assert_eq!(
            Emoji::from_body(&serde_json::json!({ "unicode": "🎉" })),
            Some(Emoji::parse("🎉"))
        );
        assert_eq!(
            Emoji::from_body(&serde_json::json!({ "custom": { "id": "X1", "name": "ab" } }))
                .map(|e| e.token()),
            Some("<:ab:X1>".to_owned())
        );
        assert_eq!(Emoji::from_body(&serde_json::json!({ "other": 1 })), None);
        // Things that are not tokens stay Unicode text.
        for text in ["<:x>", "<::id>", "<:name:>", "<:a:b:c>", ":party:", "plain"] {
            assert_eq!(
                Emoji::parse(text),
                Emoji::Unicode(text.to_owned()),
                "{text}"
            );
        }
    }

    #[test]
    fn a_picture_is_part_of_what_a_reaction_is() {
        let (file, _) = crate::attachment::encrypt_file([1; 32], [2; 15], b"x").unwrap();
        let with = |id: &str, bytes: &[u8]| {
            Emoji::Custom(CustomEmoji {
                id: "X1".into(),
                name: "ab".into(),
                picture: Some(Picture::new(id.into(), bytes, false, file.clone())),
            })
        };
        let tag = |e: &Emoji| reaction_tag(&[9; 32], e).unwrap();
        // The same picture from two uploads is one reaction; another under the same id is not,
        // nor is the emoji of the community itself.
        assert_eq!(tag(&with("B1", b"cat")), tag(&with("B2", b"cat")));
        assert_ne!(tag(&with("B1", b"cat")), tag(&with("B1", b"dog")));
        assert_ne!(tag(&with("B1", b"cat")), tag(&Emoji::parse("<:ab:X1>")));

        let body = serde_json::to_value(with("B1", b"cat")).unwrap();
        assert_eq!(Emoji::from_body(&body), Some(with("B1", b"cat")));
        let mut odd = body;
        odd["custom"]["picture"]["digest"] = 5.into();
        assert_eq!(Emoji::from_body(&odd), Some(Emoji::parse("<:ab:X1>")));
    }

    #[test]
    fn a_reaction_with_an_odd_name_or_id_is_not_read() {
        let body =
            |name: &str, id: &str| serde_json::json!({ "custom": { "id": id, "name": name } });
        assert!(Emoji::from_body(&body("ab_1", "01JE9B10ABC")).is_some());
        for (name, id) in [
            ("a:b", "X1"),
            ("a", "X1"),
            ("a b", "X1"),
            (&*"a".repeat(33), "X1"),
            ("ab", ""),
            ("ab", "X:1"),
            ("ab", "X>"),
            ("ab", &*"a".repeat(65)),
        ] {
            assert_eq!(Emoji::from_body(&body(name, id)), None, "{name} {id}");
        }
        let posing = serde_json::json!({ "unicode": "<:ab:X1>" });
        assert_eq!(Emoji::from_body(&posing), None);
    }

    #[test]
    fn a_custom_emoji_keeps_its_tag_when_renamed() {
        let ck = [9u8; 32];
        let old = reaction_tag(&ck, &Emoji::parse("<:party:ID1>")).unwrap();
        let renamed = reaction_tag(&ck, &Emoji::parse("<:party_2:ID1>")).unwrap();
        let other = reaction_tag(&ck, &Emoji::parse("<:party:ID2>")).unwrap();
        let unicode = reaction_tag(&ck, &Emoji::Unicode("party".into())).unwrap();
        assert_eq!(old, renamed);
        assert_ne!(old, other);
        assert_ne!(old, unicode);
    }
}
