// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! SFrame headers and encryption (RFC 9605 §4.3, §4.4.3), and the codecs' clear prefixes
//! (§6.3).

use aes_gcm::{AeadInOut, Aes128Gcm, KeyInit};

use crate::{Error, KeySalt, TAG_LEN};

/// `v` big-endian in as few bytes as it needs (at least one).
fn compact(v: u64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let skip = b.iter().take_while(|&&x| x == 0).count().min(7);
    b[skip..].to_vec()
}

/// The nonce of `ctr`: the salt XOR the counter, big-endian in 12 bytes.
fn nonce(ks: &KeySalt, ctr: u64) -> [u8; 12] {
    let mut n = *ks.salt();
    for (n, c) in n[4..].iter_mut().zip(ctr.to_be_bytes()) {
        *n ^= c;
    }
    n
}

fn cipher(ks: &KeySalt) -> Aes128Gcm {
    Aes128Gcm::new_from_slice(ks.key()).expect("a 16-byte key")
}

/// The SFrame header of `kid` and `ctr`.
///
/// # Panics
///
/// Never: every length involved is fixed.
#[must_use]
pub fn encode_header(kid: u64, ctr: u64) -> Vec<u8> {
    let mut out = vec![0u8];
    let mut tail = Vec::new();
    // Values below 8 sit in the config byte; the others follow it, KID first.
    let mut field = |v: u64, shift: u8, flag: u8| {
        if v < 8 {
            out[0] |= (v.to_be_bytes()[7]) << shift;
        } else {
            let bytes = compact(v);
            let len = u8::try_from(bytes.len() - 1).expect("at most 8 bytes");
            out[0] |= flag | (len << shift);
            tail.extend(bytes);
        }
    };
    field(kid, 4, 0x80);
    field(ctr, 0, 0x08);
    out.extend(tail);
    out
}

/// `(kid, ctr, header length)` of the SFrame header at the start of `data`.
///
/// # Errors
///
/// [`Error::Malformed`] if `data` ends inside the header or a value is not minimally encoded.
pub fn decode_header(data: &[u8]) -> Result<(u64, u64, usize), Error> {
    let &config = data.first().ok_or(Error::Malformed)?;
    let mut at = 1;
    let mut field = |extended: bool, bits: u8| -> Result<u64, Error> {
        if !extended {
            return Ok(u64::from(bits));
        }
        let len = usize::from(bits) + 1;
        let bytes = data.get(at..at + len).ok_or(Error::Malformed)?;
        at += len;
        let v = bytes.iter().fold(0u64, |v, &b| (v << 8) | u64::from(b));
        // Minimal encoding only: no leading zero byte, no extended value below 8.
        if v < 8 || (len > 1 && bytes[0] == 0) {
            return Err(Error::Malformed);
        }
        Ok(v)
    };
    let kid = field(config & 0x80 != 0, (config >> 4) & 7)?;
    let ctr = field(config & 0x08 != 0, config & 7)?;
    Ok((kid, ctr, at))
}

/// `header || AEAD ciphertext` of `plaintext`, with `header || metadata` as AAD.
///
/// # Panics
///
/// Never: every length involved is fixed.
#[must_use]
pub fn encrypt(ks: &KeySalt, kid: u64, ctr: u64, metadata: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut out = encode_header(kid, ctr);
    let mut aad = out.clone();
    aad.extend_from_slice(metadata);
    let mut body = Vec::with_capacity(plaintext.len() + TAG_LEN);
    body.extend_from_slice(plaintext);
    cipher(ks)
        .encrypt_in_place(&nonce(ks, ctr).into(), &aad, &mut body)
        .expect("a growable buffer");
    out.extend(body);
    out
}

/// The plaintext of an SFrame ciphertext (header included) encrypted with `ks`.
///
/// # Errors
///
/// [`Error::Malformed`] for a bad header, [`Error::Auth`] if it does not authenticate.
pub fn decrypt(ks: &KeySalt, metadata: &[u8], sframe: &[u8]) -> Result<Vec<u8>, Error> {
    let (_, ctr, len) = decode_header(sframe)?;
    let (header, body) = sframe.split_at(len);
    if body.len() < TAG_LEN {
        return Err(Error::Malformed);
    }
    let mut aad = header.to_vec();
    aad.extend_from_slice(metadata);
    let mut body = body.to_vec();
    cipher(ks)
        .decrypt_in_place(&nonce(ks, ctr).into(), &aad, &mut body)
        .map_err(|_| Error::Auth)?;
    Ok(body)
}

/// The codecs harmony-voice allows (§4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// Opus audio.
    Opus,
    /// VP8 video.
    Vp8,
}

impl Codec {
    /// `opus` or `vp8` (case-insensitive; also `audio/opus`, `video/VP8`).
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        let name = name.to_ascii_lowercase();
        let name = name
            .strip_prefix("audio/")
            .or_else(|| name.strip_prefix("video/"))
            .unwrap_or(&name);
        match name {
            "opus" => Some(Self::Opus),
            "vp8" => Some(Self::Vp8),
            _ => None,
        }
    }
}

/// How many leading bytes of `frame` stay in the clear (§6.3): Opus 1 (the TOC byte), VP8 10 on
/// keyframes and 3 on delta frames. A frame shorter than this is not a valid frame of the codec
/// and is dropped by both sides.
#[must_use]
pub fn clear_prefix_len(codec: Codec, frame: &[u8]) -> usize {
    let n = match codec {
        Codec::Opus => 1,
        // Bit 0 of the frame tag is the inverse keyframe flag (RFC 6386 §9.1).
        Codec::Vp8 => match frame.first() {
            Some(tag) if tag & 1 == 0 => 10,
            _ => 3,
        },
    };
    n
}
