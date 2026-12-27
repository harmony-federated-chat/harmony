// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Attachment encryption (§2.9.4, §4.7.3): per-file key, chunked
//! XChaCha20-Poly1305 with a last-chunk flag, SHA-256 over the blob.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::content::{xchacha_open, xchacha_seal};
use crate::{B64, E2eeError};

/// Plaintext chunk size (§4.7.3).
pub const CHUNK_SIZE: usize = 65536;
const CHUNK_SIZE_U32: u32 = 65536;
/// Poly1305 tag length.
const TAG: usize = 16;

/// The key material of an encrypted file: the crypto part of an
/// `AttachmentRef` (§2.9.4).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileKey {
    /// Random 32-byte key.
    pub key: B64,
    /// Random 15-byte nonce prefix.
    pub nonce_prefix: B64,
    /// Plaintext chunk size.
    pub chunk_size: u32,
    /// SHA-256 over the ciphertext blob.
    pub sha256: B64,
}

impl std::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileKey")
            .field("chunk_size", &self.chunk_size)
            .field("sha256", &self.sha256)
            .finish_non_exhaustive()
    }
}

/// Thumbnail of an attachment (§2.9.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thumbnail {
    /// Attachment id of the thumbnail blob.
    pub id: String,
    /// MIME type.
    pub mime: String,
    /// Key material.
    #[serde(flatten)]
    pub file: FileKey,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Plaintext size.
    pub size: u64,
}

/// `AttachmentRef` inside message bodies (§2.9.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentRef {
    /// Attachment id from the host.
    pub id: String,
    /// File name.
    pub name: String,
    /// MIME type.
    pub mime: String,
    /// Plaintext size.
    pub size: u64,
    /// Key material.
    #[serde(flatten)]
    pub file: FileKey,
    /// Width (images, video).
    pub width: Option<u32>,
    /// Height (images, video).
    pub height: Option<u32>,
    /// Duration (audio, video).
    pub duration_ms: Option<u64>,
    /// Spoiler flag.
    #[serde(default)]
    pub spoiler: bool,
    /// Thumbnail.
    pub thumbnail: Option<Thumbnail>,
}

fn chunk_nonce(prefix: &[u8; 15], index: u64, last: bool) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..15].copy_from_slice(prefix);
    n[15..23].copy_from_slice(&index.to_be_bytes());
    n[23] = u8::from(last);
    n
}

/// The largest plaintext whose encrypted blob is at most `blob_limit` bytes: every chunk, the
/// one of an empty file included, adds a tag.
#[must_use]
pub const fn max_plaintext(blob_limit: u64) -> u64 {
    let chunk = CHUNK_SIZE as u64;
    let tag = TAG as u64;
    let rest = blob_limit % (chunk + tag);
    blob_limit / (chunk + tag) * chunk + rest.saturating_sub(tag)
}

/// Encrypts `plaintext` with a fresh key and nonce prefix supplied by the
/// caller (both random). Returns the key material and the blob.
///
/// # Errors
///
/// [`E2eeError::Verification`] if encryption fails (not expected).
pub fn encrypt_file(
    key: [u8; 32],
    nonce_prefix: [u8; 15],
    plaintext: &[u8],
) -> Result<(FileKey, Vec<u8>), E2eeError> {
    let chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[]]
    } else {
        plaintext.chunks(CHUNK_SIZE).collect()
    };
    let mut blob = Vec::with_capacity(plaintext.len() + chunks.len() * TAG);
    let n = chunks.len();
    for (i, chunk) in chunks.into_iter().enumerate() {
        let nonce = chunk_nonce(&nonce_prefix, i as u64, i + 1 == n);
        blob.extend_from_slice(&xchacha_seal(&key, &nonce, b"", chunk)?);
    }
    let file = FileKey {
        key: B64(key.to_vec()),
        nonce_prefix: B64(nonce_prefix.to_vec()),
        chunk_size: CHUNK_SIZE_U32,
        sha256: B64(Sha256::digest(&blob).to_vec()),
    };
    Ok((file, blob))
}

/// Streaming decryption of a blob, chunk by chunk. Feed the bytes in any
/// split; call [`FileDecryptor::finish`] at the end.
pub struct FileDecryptor {
    key: zeroize::Zeroizing<[u8; 32]>,
    prefix: [u8; 15],
    ct_chunk: usize,
    index: u64,
    buf: Vec<u8>,
    hash: Sha256,
    expected: Vec<u8>,
}

impl FileDecryptor {
    /// Starts decrypting a blob described by `file`.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if the key material has the wrong sizes.
    pub fn new(file: &FileKey) -> Result<Self, E2eeError> {
        let key: [u8; 32] = file
            .key
            .as_slice()
            .try_into()
            .map_err(|_| E2eeError::malformed("file key must be 32 bytes"))?;
        let prefix: [u8; 15] = file
            .nonce_prefix
            .as_slice()
            .try_into()
            .map_err(|_| E2eeError::malformed("nonce prefix must be 15 bytes"))?;
        if file.chunk_size == 0 {
            return Err(E2eeError::malformed("chunk size 0"));
        }
        Ok(Self {
            key: zeroize::Zeroizing::new(key),
            prefix,
            ct_chunk: file.chunk_size as usize + TAG,
            index: 0,
            buf: Vec::new(),
            hash: Sha256::new(),
            expected: file.sha256.0.clone(),
        })
    }

    /// Feeds more of the blob. Returns plaintext of every complete non-final
    /// chunk. The caller must not use the output before [`Self::finish`]
    /// succeeds (the digest covers the whole blob).
    ///
    /// # Errors
    ///
    /// [`E2eeError::Verification`] if a chunk fails to decrypt.
    pub fn update(&mut self, data: &[u8]) -> Result<Vec<u8>, E2eeError> {
        self.hash.update(data);
        self.buf.extend_from_slice(data);
        // Room for the last chunk too, which `finish` adds.
        let mut out = Vec::with_capacity(self.buf.len());
        let mut done = 0;
        // Keep at least one full chunk back: it may be the last one.
        while self.buf.len() - done > self.ct_chunk {
            let chunk = &self.buf[done..done + self.ct_chunk];
            let nonce = chunk_nonce(&self.prefix, self.index, false);
            out.extend(xchacha_open(&self.key, &nonce, b"", chunk)?);
            self.index += 1;
            done += self.ct_chunk;
        }
        // Once: what stays is not moved for every chunk.
        self.buf.drain(..done);
        Ok(out)
    }

    /// Decrypts the final chunk and checks the digest.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Verification`] if the digest differs, the blob was
    /// truncated, or the last chunk fails.
    pub fn finish(self) -> Result<Vec<u8>, E2eeError> {
        if self.hash.finalize().as_slice() != self.expected.as_slice() {
            return Err(E2eeError::Verification("attachment digest mismatch".into()));
        }
        let nonce = chunk_nonce(&self.prefix, self.index, true);
        xchacha_open(&self.key, &nonce, b"", &self.buf)
    }
}

/// Decrypts a whole blob. Checks the digest first (§4.7.3).
///
/// # Errors
///
/// [`E2eeError::Verification`] on digest mismatch, truncation or tampering.
pub fn decrypt_file(file: &FileKey, blob: &[u8]) -> Result<Vec<u8>, E2eeError> {
    if Sha256::digest(blob).as_slice() != file.sha256.as_slice() {
        return Err(E2eeError::Verification("attachment digest mismatch".into()));
    }
    let mut d = FileDecryptor::new(file)?;
    let mut out = d.update(blob)?;
    out.extend(d.finish()?);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(len: usize) {
        let data: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let (file, blob) = encrypt_file([4; 32], [5; 15], &data).unwrap();
        let chunks = if len == 0 {
            1
        } else {
            len.div_ceil(CHUNK_SIZE)
        };
        assert_eq!(blob.len(), len + chunks * TAG);
        assert_eq!(decrypt_file(&file, &blob).unwrap(), data);
        // Streaming in odd pieces gives the same result.
        let mut d = FileDecryptor::new(&file).unwrap();
        let mut out = Vec::new();
        for piece in blob.chunks(1000) {
            out.extend(d.update(piece).unwrap());
        }
        out.extend(d.finish().unwrap());
        assert_eq!(out, data);
    }

    #[test]
    fn sizes() {
        for len in [
            0,
            1,
            CHUNK_SIZE - 1,
            CHUNK_SIZE,
            CHUNK_SIZE + 1,
            3 * CHUNK_SIZE + 7,
        ] {
            round_trip(len);
        }
    }

    #[test]
    fn truncation_is_detected_even_with_matching_digest() {
        let data = vec![1u8; 2 * CHUNK_SIZE + 10];
        let (mut file, blob) = encrypt_file([4; 32], [5; 15], &data).unwrap();
        // Drop the last chunk and fix up the digest: the last-chunk flag
        // still catches it.
        let cut = &blob[..2 * (CHUNK_SIZE + TAG)];
        file.sha256 = B64(Sha256::digest(cut).to_vec());
        assert!(decrypt_file(&file, cut).is_err());
    }

    #[test]
    fn tampering_is_detected() {
        let (file, mut blob) = encrypt_file([4; 32], [5; 15], b"secret").unwrap();
        blob[0] ^= 1;
        assert!(decrypt_file(&file, &blob).is_err());
    }

    /// A whole blob given at once costs as much as one given chunk by chunk, not the square of
    /// its chunks.
    #[test]
    fn a_blob_given_at_once_is_not_copied_for_every_chunk() {
        // Small chunks make many of them: a rest copied per chunk would be 270 GB.
        let (key, prefix, chunk) = ([3; 32], [4; 15], 512);
        let plain: Vec<u8> = (0..16_u32 << 20).map(|i| i.to_le_bytes()[0]).collect();
        let n = plain.len() / chunk;
        let mut blob = Vec::new();
        for (i, piece) in plain.chunks(chunk).enumerate() {
            let nonce = chunk_nonce(&prefix, i as u64, i + 1 == n);
            blob.extend(xchacha_seal(&key, &nonce, b"", piece).unwrap());
        }
        let file = FileKey {
            key: B64(key.to_vec()),
            nonce_prefix: B64(prefix.to_vec()),
            chunk_size: 512,
            sha256: B64(Sha256::digest(&blob).to_vec()),
        };
        let decrypt = |step: usize| {
            let start = std::time::Instant::now();
            let mut decryptor = FileDecryptor::new(&file).unwrap();
            let mut out = Vec::new();
            for piece in blob.chunks(step) {
                out.extend(decryptor.update(piece).unwrap());
            }
            out.extend(decryptor.finish().unwrap());
            assert!(out == plain, "step {step}");
            start.elapsed()
        };
        let pieces = decrypt(chunk + TAG);
        // Other splits give the same file.
        decrypt(1000);
        decrypt(5000);
        let whole = decrypt(blob.len());
        assert!(
            whole < pieces * 3,
            "{whole:?} at once, {pieces:?} in pieces"
        );
    }

    #[test]
    fn the_largest_file_of_a_limit_is_exact() {
        let blob = |n: u64| {
            let plain = vec![0u8; usize::try_from(n).unwrap()];
            encrypt_file([1; 32], [2; 15], &plain).unwrap().1.len() as u64
        };
        let chunk = CHUNK_SIZE as u64;
        for limit in [
            16,
            17,
            1000,
            chunk + 16,
            chunk + 17,
            chunk + 32,
            chunk + 33,
            1 << 20,
        ] {
            let max = max_plaintext(limit);
            assert!(blob(max) <= limit, "{limit}");
            assert!(blob(max + 1) > limit, "{limit}");
        }
        assert_eq!(max_plaintext(0), 0);
        // The default limit of a server (§7).
        assert_eq!(max_plaintext(25 << 20), 26_208_000);
    }
}
