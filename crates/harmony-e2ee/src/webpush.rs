// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Web Push cryptography (spec §2.21): payload encryption of RFC 8291 (`aes128gcm`, RFC 8188)
//! and the VAPID token of RFC 8292. The host encrypts and signs; a client decrypts what its
//! push service delivers with [`decrypt`].

use aes_gcm::{AeadInOut, Aes128Gcm, KeyInit};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hkdf::Hkdf;
use p256::{
    PublicKey, SecretKey,
    ecdsa::{
        Signature, SigningKey, VerifyingKey,
        signature::{Signer, Verifier},
    },
    elliptic_curve::sec1::ToSec1Point,
};
use rand_core::{CryptoRng, RngCore};
use sha2::Sha256;

/// Why a Web Push operation failed.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum WebPushError {
    /// A key, salt or secret has the wrong length or is not a valid point or scalar.
    #[error("invalid key material")]
    Key,
    /// The encrypted body is malformed or does not authenticate.
    #[error("invalid web push body")]
    Body,
    /// The VAPID header is malformed, expired or its signature does not verify.
    #[error("invalid VAPID header")]
    Vapid,
}

/// Largest plaintext of one record (the body is a single record of 4096 bytes).
pub const MAX_PLAINTEXT: usize = 4096 - 86 - 16 - 1;
const RECORD_SIZE: u32 = 4096;

/// A fresh P-256 secret as 32 bytes.
fn secret_key(rng: &mut (impl RngCore + CryptoRng)) -> SecretKey {
    loop {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        if let Ok(key) = SecretKey::from_slice(&bytes) {
            return key;
        }
    }
}

fn point(key: &SecretKey) -> Vec<u8> {
    key.public_key().to_sec1_point(false).as_bytes().to_vec()
}

/// A client's subscription keys: the P-256 private key (32 bytes), the public key (65 bytes,
/// uncompressed) and the 16-byte `auth` secret.
#[derive(Clone, Debug)]
pub struct SubscriptionKeys {
    pub secret: Vec<u8>,
    pub public: Vec<u8>,
    pub auth: Vec<u8>,
}

/// Makes subscription keys, as a browser does when it subscribes.
pub fn generate_subscription_keys(rng: &mut (impl RngCore + CryptoRng)) -> SubscriptionKeys {
    let key = secret_key(rng);
    let mut auth = vec![0u8; 16];
    rng.fill_bytes(&mut auth);
    SubscriptionKeys {
        secret: key.to_bytes().to_vec(),
        public: point(&key),
        auth,
    }
}

/// Whether `bytes` is a valid uncompressed P-256 public key.
#[must_use]
pub fn valid_public_key(bytes: &[u8]) -> bool {
    bytes.len() == 65 && PublicKey::from_sec1_bytes(bytes).is_ok()
}

fn derive(
    shared: &[u8],
    auth: &[u8],
    ua_public: &[u8],
    as_public: &[u8],
    salt: &[u8],
) -> Result<([u8; 16], [u8; 12]), WebPushError> {
    let mut info = b"WebPush: info\0".to_vec();
    info.extend_from_slice(ua_public);
    info.extend_from_slice(as_public);
    let mut ikm = [0u8; 32];
    Hkdf::<Sha256>::new(Some(auth), shared)
        .expand(&info, &mut ikm)
        .map_err(|_| WebPushError::Key)?;
    let prk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut cek = [0u8; 16];
    let mut nonce = [0u8; 12];
    prk.expand(b"Content-Encoding: aes128gcm\0", &mut cek)
        .map_err(|_| WebPushError::Key)?;
    prk.expand(b"Content-Encoding: nonce\0", &mut nonce)
        .map_err(|_| WebPushError::Key)?;
    Ok((cek, nonce))
}

fn cipher(cek: &[u8; 16]) -> Aes128Gcm {
    Aes128Gcm::new_from_slice(cek).expect("a 16-byte key")
}

/// Encrypts `plaintext` for a subscription (`p256dh` public key and `auth` secret) as the body
/// of a Web Push request (`Content-Encoding: aes128gcm`): one record, no padding.
///
/// # Errors
///
/// [`WebPushError::Key`] for invalid keys or a plaintext over [`MAX_PLAINTEXT`] bytes.
pub fn encrypt(
    plaintext: &[u8],
    p256dh: &[u8],
    auth: &[u8],
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Vec<u8>, WebPushError> {
    if auth.len() != 16 || plaintext.len() > MAX_PLAINTEXT {
        return Err(WebPushError::Key);
    }
    let ua = PublicKey::from_sec1_bytes(p256dh).map_err(|_| WebPushError::Key)?;
    let eph = secret_key(rng);
    let as_public = point(&eph);
    let shared = p256::ecdh::diffie_hellman(eph.to_nonzero_scalar(), ua.as_affine());
    let mut salt = [0u8; 16];
    rng.fill_bytes(&mut salt);
    let (cek, nonce) = derive(
        shared.raw_secret_bytes().as_slice(),
        auth,
        p256dh,
        &as_public,
        &salt,
    )?;
    let mut record = plaintext.to_vec();
    record.push(2); // the delimiter of the last record
    cipher(&cek)
        .encrypt_in_place(&nonce.into(), b"", &mut record)
        .map_err(|_| WebPushError::Body)?;
    let mut body = salt.to_vec();
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(u8::try_from(as_public.len()).expect("65 bytes"));
    body.extend_from_slice(&as_public);
    body.extend_from_slice(&record);
    Ok(body)
}

/// Decrypts a Web Push body with the subscription's private key, public key and `auth` secret.
///
/// # Errors
///
/// [`WebPushError::Key`] for invalid keys, [`WebPushError::Body`] for a malformed or
/// inauthentic body.
pub fn decrypt(
    body: &[u8],
    secret: &[u8],
    p256dh: &[u8],
    auth: &[u8],
) -> Result<Vec<u8>, WebPushError> {
    let (salt, rest) = body.split_at_checked(16).ok_or(WebPushError::Body)?;
    let (rs, rest) = rest.split_at_checked(4).ok_or(WebPushError::Body)?;
    let rs = u32::from_be_bytes(rs.try_into().map_err(|_| WebPushError::Body)?);
    let (&idlen, rest) = rest.split_first().ok_or(WebPushError::Body)?;
    let (as_public, record) = rest
        .split_at_checked(usize::from(idlen))
        .ok_or(WebPushError::Body)?;
    // One record only: the content fits in `rs` bytes.
    if rs < 18 || record.len() > rs as usize || auth.len() != 16 {
        return Err(WebPushError::Body);
    }
    let sk = SecretKey::from_slice(secret).map_err(|_| WebPushError::Key)?;
    let as_pk = PublicKey::from_sec1_bytes(as_public).map_err(|_| WebPushError::Body)?;
    let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), as_pk.as_affine());
    let (cek, nonce) = derive(
        shared.raw_secret_bytes().as_slice(),
        auth,
        p256dh,
        as_public,
        salt,
    )?;
    let mut data = record.to_vec();
    cipher(&cek)
        .decrypt_in_place(&nonce.into(), b"", &mut data)
        .map_err(|_| WebPushError::Body)?;
    // Strip the padding: zeros, then the delimiter 2.
    while data.last() == Some(&0) {
        data.pop();
    }
    if data.pop() != Some(2) {
        return Err(WebPushError::Body);
    }
    Ok(data)
}

/// A new VAPID key pair: the 32-byte private key and the 65-byte public key.
pub fn generate_vapid_key(rng: &mut (impl RngCore + CryptoRng)) -> (Vec<u8>, Vec<u8>) {
    let key = secret_key(rng);
    (key.to_bytes().to_vec(), point(&key))
}

/// The public key (65 bytes) of a VAPID private key.
///
/// # Errors
///
/// [`WebPushError::Key`] if `secret` is not a valid key.
pub fn vapid_public_key(secret: &[u8]) -> Result<Vec<u8>, WebPushError> {
    Ok(point(
        &SecretKey::from_slice(secret).map_err(|_| WebPushError::Key)?,
    ))
}

/// The `Authorization` header value of RFC 8292: `vapid t=<jwt>, k=<public key>`, for a push
/// to an endpoint of origin `audience`, valid until `exp` (seconds since the epoch).
///
/// # Errors
///
/// [`WebPushError::Key`] if `secret` is not a valid key.
pub fn vapid_authorization(
    secret: &[u8],
    audience: &str,
    subject: &str,
    exp: u64,
) -> Result<String, WebPushError> {
    let sk = SecretKey::from_slice(secret).map_err(|_| WebPushError::Key)?;
    let head = B64.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = serde_json::json!({ "aud": audience, "exp": exp, "sub": subject });
    let claims = B64.encode(claims.to_string());
    let signing_input = format!("{head}.{claims}");
    let sig: Signature = SigningKey::from(&sk).sign(signing_input.as_bytes());
    Ok(format!(
        "vapid t={signing_input}.{}, k={}",
        B64.encode(sig.to_bytes()),
        B64.encode(point(&sk))
    ))
}

/// What a verified VAPID header says.
#[derive(Debug, PartialEq, Eq)]
pub struct VapidClaims {
    pub audience: String,
    pub subject: String,
    pub exp: u64,
    /// The public key `k` the token was signed with (65 bytes).
    pub public_key: Vec<u8>,
}

/// Checks an `Authorization: vapid t=…, k=…` header: the ES256 signature with `k`, and that the
/// token has not expired at `now` (seconds since the epoch).
///
/// # Errors
///
/// [`WebPushError::Vapid`] for anything wrong with it.
pub fn verify_vapid(header: &str, now: u64) -> Result<VapidClaims, WebPushError> {
    fn bad<E>(_: E) -> WebPushError {
        WebPushError::Vapid
    }
    let rest = header.strip_prefix("vapid ").ok_or(WebPushError::Vapid)?;
    let (mut t, mut k) = (None, None);
    for part in rest.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("t=") {
            t = Some(v);
        } else if let Some(v) = part.strip_prefix("k=") {
            k = Some(v);
        }
    }
    let (t, k) = t.zip(k).ok_or(WebPushError::Vapid)?;
    let public_key = B64.decode(k).map_err(bad)?;
    let (signing_input, sig) = t.rsplit_once('.').ok_or(WebPushError::Vapid)?;
    let sig = Signature::from_slice(&B64.decode(sig).map_err(bad)?).map_err(bad)?;
    VerifyingKey::from_sec1_bytes(&public_key)
        .map_err(bad)?
        .verify(signing_input.as_bytes(), &sig)
        .map_err(bad)?;
    let (head, claims) = signing_input.split_once('.').ok_or(WebPushError::Vapid)?;
    let head: serde_json::Value =
        serde_json::from_slice(&B64.decode(head).map_err(bad)?).map_err(bad)?;
    if head["alg"] != "ES256" {
        return Err(WebPushError::Vapid);
    }
    let claims: serde_json::Value =
        serde_json::from_slice(&B64.decode(claims).map_err(bad)?).map_err(bad)?;
    let exp = claims["exp"].as_u64().ok_or(WebPushError::Vapid)?;
    if exp <= now {
        return Err(WebPushError::Vapid);
    }
    Ok(VapidClaims {
        audience: claims["aud"]
            .as_str()
            .ok_or(WebPushError::Vapid)?
            .to_owned(),
        subject: claims["sub"].as_str().unwrap_or_default().to_owned(),
        exp,
        public_key,
    })
}

#[cfg(test)]
mod tests {
    use rand_core::OsRng;

    use super::*;

    #[test]
    fn a_payload_round_trips() {
        let keys = generate_subscription_keys(&mut OsRng);
        let body = encrypt(b"{\"v\":1}", &keys.public, &keys.auth, &mut OsRng).unwrap();
        assert_eq!(body[20], 65);
        assert_eq!(
            decrypt(&body, &keys.secret, &keys.public, &keys.auth).unwrap(),
            b"{\"v\":1}"
        );
    }

    #[test]
    fn rfc8291_appendix_a_vector_decrypts() {
        let b = |s: &str| B64.decode(s).unwrap();
        let body = b(
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN",
        );
        let secret = b("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94");
        let public = b(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        );
        let auth = b("BTBZMqHH6r4Tts7J_aSIgg");
        assert_eq!(
            decrypt(&body, &secret, &public, &auth).unwrap(),
            b"When I grow up, I want to be a watermelon"
        );
    }

    #[test]
    fn tampering_and_wrong_keys_are_refused() {
        let keys = generate_subscription_keys(&mut OsRng);
        let other = generate_subscription_keys(&mut OsRng);
        let mut body = encrypt(b"x", &keys.public, &keys.auth, &mut OsRng).unwrap();
        assert!(decrypt(&body, &other.secret, &other.public, &other.auth).is_err());
        let last = body.len() - 1;
        body[last] ^= 1;
        assert_eq!(
            decrypt(&body, &keys.secret, &keys.public, &keys.auth),
            Err(WebPushError::Body)
        );
        assert!(encrypt(b"x", &[1; 65], &keys.auth, &mut OsRng).is_err());
        assert!(!valid_public_key(&[4; 65]));
        assert!(valid_public_key(&keys.public));
    }

    #[test]
    fn a_vapid_header_verifies_and_expires() {
        let (secret, public) = generate_vapid_key(&mut OsRng);
        assert_eq!(vapid_public_key(&secret).unwrap(), public);
        let h = vapid_authorization(
            &secret,
            "https://push.example",
            "https://chat.example",
            2000,
        )
        .unwrap();
        let c = verify_vapid(&h, 1000).unwrap();
        assert_eq!(
            (c.audience.as_str(), c.subject.as_str(), c.exp, c.public_key),
            ("https://push.example", "https://chat.example", 2000, public)
        );
        assert_eq!(verify_vapid(&h, 2000), Err(WebPushError::Vapid));
        let forged = h.replacen("t=", "t=x", 1);
        assert!(verify_vapid(&forged, 1000).is_err());
    }
}
