// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The pictures of custom emoji that are used outside their community (§2.16.6). They travel with
//! the message as encrypted attachments and come from another member, so nothing in them is
//! believed before it is checked.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::attachment::{CHUNK_SIZE, FileDecryptor, FileKey};
use crate::{B64, E2eeError};

/// The largest picture (§2.16.1).
pub const MAX_PICTURE: usize = 512 * 1024;
/// The largest encrypted file of a picture: [`MAX_PICTURE`] with a tag for each chunk.
pub const MAX_PICTURE_BLOB: usize = MAX_PICTURE + 8 * 16;
/// The longest side of a picture in pixels.
pub const MAX_PICTURE_SIDE: u32 = 256;
/// The pictures one message or edit may have.
pub const MAX_EXPRESSIONS: usize = 10;
/// The smallest size a picture is padded to.
const MIN_PADDED: usize = 16 * 1024;

/// A picture sent with a message or reaction: where its encrypted file is, and how to open it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Picture {
    /// The attachment on the host of the conversation.
    pub id: String,
    /// Bytes of the picture; the file is longer.
    pub size: u64,
    /// Whether it moves, as the sender says.
    #[serde(default)]
    pub animated: bool,
    /// SHA-256 over the picture. The same picture has the same one in every message, so checked
    /// pictures can be kept by it.
    pub digest: B64,
    /// Key material.
    #[serde(flatten)]
    pub file: FileKey,
}

/// An entry of a body's `expressions`: the picture of what the text refers to by `id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expression {
    /// What it is; `emoji` is the only kind so far.
    pub kind: String,
    /// The id of the emoji in its community.
    pub id: String,
    /// Its name.
    pub name: String,
    /// The picture.
    pub picture: Picture,
}

impl Expression {
    /// The entry of an emoji.
    #[must_use]
    pub fn emoji(id: &str, name: &str, picture: Picture) -> Self {
        Self {
            kind: "emoji".to_owned(),
            id: id.to_owned(),
            name: name.to_owned(),
            picture,
        }
    }

    /// The emoji of a decrypted body: those that can be read, one for each id, not more than
    /// a message may have.
    #[must_use]
    pub fn emoji_of(body: &serde_json::Value) -> Vec<Self> {
        let mut out: Vec<Self> = Vec::new();
        for value in body["expressions"].as_array().into_iter().flatten() {
            if out.len() == MAX_EXPRESSIONS {
                break;
            }
            if let Ok(e) = Self::deserialize(value)
                && e.kind == "emoji"
                && out.iter().all(|known| known.id != e.id)
            {
                out.push(e);
            }
        }
        out
    }
}

/// A kind of file a custom emoji may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PictureKind {
    /// PNG.
    Png,
    /// GIF.
    Gif,
    /// WebP.
    Webp,
}

impl PictureKind {
    /// The media type.
    #[must_use]
    pub fn mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Gif => "image/gif",
            Self::Webp => "image/webp",
        }
    }
}

/// What a picture is, by its bytes.
///
/// # Errors
///
/// [`E2eeError::Malformed`] unless it is a PNG, GIF or WebP file within the limits for emoji.
pub fn check_picture(bytes: &[u8]) -> Result<PictureKind, E2eeError> {
    if bytes.len() > MAX_PICTURE {
        return Err(E2eeError::malformed("the picture is too big"));
    }
    let (kind, width, height) =
        measure(bytes).ok_or_else(|| E2eeError::malformed("not a picture for an emoji"))?;
    let sides = 1..=MAX_PICTURE_SIDE;
    if !sides.contains(&width) || !sides.contains(&height) {
        return Err(E2eeError::malformed("the picture has too many pixels"));
    }
    Ok(kind)
}

/// The kind, width and height in the head of a picture.
fn measure(b: &[u8]) -> Option<(PictureKind, u32, u32)> {
    let little = |from: usize, len: usize| {
        let bytes = b.get(from..from + len)?;
        Some(bytes.iter().rev().fold(0, |n, x| n << 8 | u32::from(*x)))
    };
    let big = |from: usize| Some(u32::from_be_bytes(b.get(from..from + 4)?.try_into().ok()?));
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        let head = b.get(12..16)? == b"IHDR";
        return head.then_some((PictureKind::Png, big(16)?, big(20)?));
    }
    if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        return Some((PictureKind::Gif, little(6, 2)?, little(8, 2)?));
    }
    if !b.starts_with(b"RIFF") || b.get(8..12)? != b"WEBP" {
        return None;
    }
    let (width, height) = match b.get(12..16)? {
        b"VP8X" => (little(24, 3)? + 1, little(27, 3)? + 1),
        b"VP8L" if b.get(20)? == &0x2f => {
            let bits = little(21, 4)?;
            ((bits & 0x3fff) + 1, (bits >> 14 & 0x3fff) + 1)
        }
        b"VP8 " if b.get(23..26)? == b"\x9d\x01\x2a" => {
            (little(26, 2)? & 0x3fff, little(28, 2)? & 0x3fff)
        }
        _ => return None,
    };
    Some((PictureKind::Webp, width, height))
}

/// The picture followed by zero bytes, so that its size does not say which one it is.
///
/// # Errors
///
/// As [`check_picture`].
pub fn pad_picture(bytes: &[u8]) -> Result<Vec<u8>, E2eeError> {
    check_picture(bytes)?;
    let mut padded = bytes.to_vec();
    padded.resize(bytes.len().next_power_of_two().max(MIN_PADDED), 0);
    Ok(padded)
}

impl Picture {
    /// Describes `bytes`, whose padded file was uploaded as `id`.
    #[must_use]
    pub fn new(id: String, bytes: &[u8], animated: bool, file: FileKey) -> Self {
        Self {
            id,
            size: bytes.len() as u64,
            animated,
            digest: Self::digest_of(bytes),
            file,
        }
    }

    /// The digest of a picture.
    #[must_use]
    pub fn digest_of(bytes: &[u8]) -> B64 {
        B64(Sha256::digest(bytes).to_vec())
    }

    /// Opens the encrypted file `blob` and returns the picture, checked.
    ///
    /// # Errors
    ///
    /// [`E2eeError`] if the file is not the one described here, or not a picture for an emoji.
    pub fn open(&self, blob: &[u8]) -> Result<(Vec<u8>, PictureKind), E2eeError> {
        if blob.len() > MAX_PICTURE_BLOB {
            return Err(E2eeError::malformed("the picture is too big"));
        }
        // Many tiny chunks would take long.
        if self.file.chunk_size as usize != CHUNK_SIZE {
            return Err(E2eeError::malformed("chunk size"));
        }
        let mut file = FileDecryptor::new(&self.file)?;
        let mut bytes = file.update(blob)?;
        bytes.extend(file.finish()?);
        let size = usize::try_from(self.size).unwrap_or(usize::MAX);
        if size > bytes.len() {
            return Err(E2eeError::malformed("the picture is incomplete"));
        }
        bytes.truncate(size);
        if Self::digest_of(&bytes) != self.digest {
            return Err(E2eeError::malformed("another picture than announced"));
        }
        let kind = check_picture(&bytes)?;
        Ok((bytes, kind))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attachment::encrypt_file;

    fn png(width: u32, height: u32) -> Vec<u8> {
        let mut b = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        b.extend(width.to_be_bytes());
        b.extend(height.to_be_bytes());
        b.extend(b"the rest");
        b
    }

    fn webp(chunk: &[u8]) -> Vec<u8> {
        [b"RIFF\0\0\0\0WEBP", chunk].concat()
    }

    /// What a sender makes of `file`, whether or not it is a good picture.
    fn sent(bytes: &[u8], file: &[u8]) -> (Picture, Vec<u8>) {
        let (key, blob) = encrypt_file([7; 32], [9; 15], file).unwrap();
        (Picture::new("B1".into(), bytes, false, key), blob)
    }

    #[test]
    fn a_picture_comes_out_as_it_went_in_and_its_size_is_hidden() {
        let picture = png(64, 64);
        let padded = pad_picture(&picture).unwrap();
        assert_eq!(padded.len(), 16 * 1024);
        let (r, blob) = sent(&picture, &padded);
        assert_eq!(r.open(&blob).unwrap(), (picture, PictureKind::Png));

        for (size, wanted) in [(16, 16), (17, 32), (33, 64), (300, 512), (512, 512)] {
            let mut big = png(256, 256);
            big.resize(size * 1024, 1);
            let padded = pad_picture(&big).unwrap();
            assert_eq!(padded.len(), wanted * 1024);
            let (r, blob) = sent(&big, &padded);
            assert!(blob.len() <= MAX_PICTURE_BLOB);
            assert_eq!(r.open(&blob).unwrap().0, big);
        }
    }

    #[test]
    fn a_hostile_picture_is_refused() {
        let good = png(8, 8);
        let (r, blob) = sent(&good, &pad_picture(&good).unwrap());
        // Another file, another picture, more than there is.
        assert!(r.open(&blob[1..]).is_err());
        let mut other = r.clone();
        other.digest = B64(vec![0; 32]);
        assert!(other.open(&blob).is_err());
        let mut longer = r.clone();
        longer.size = 1 << 40;
        assert!(longer.open(&blob).is_err());
        let mut tiny = r.clone();
        tiny.file.chunk_size = 1;
        assert!(tiny.open(&blob).is_err());
        // Too big, although everything else is right.
        let mut big = png(8, 8);
        big.resize(MAX_PICTURE + 1, 0);
        let (r, blob) = sent(&big, &big);
        assert!(r.open(&blob).is_err());
        assert!(pad_picture(&big).is_err());
        // Other kinds of file, and more pixels than an emoji has.
        for bad in [
            b"<svg xmlns='http://www.w3.org/2000/svg'/>".to_vec(),
            b"\xff\xd8\xff\xe0 JFIF".to_vec(),
            Vec::new(),
            png(257, 1),
            png(1, 0),
            png(8, 8)[..18].to_vec(),
        ] {
            let (r, blob) = sent(&bad, &bad);
            assert!(r.open(&blob).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn pictures_are_measured() {
        let kind = |b: &[u8]| check_picture(b).ok();
        assert_eq!(kind(b"GIF89a\x00\x01\x00\x01\0"), Some(PictureKind::Gif));
        assert_eq!(kind(b"GIF89a\x01\x01\x01\x00\0"), None);
        let x = |w: &[u8; 3]| webp(&[b"VP8X\x0a\0\0\0\x02\0\0\0", &w[..], b"\xff\0\0"].concat());
        assert_eq!(kind(&x(b"\xff\0\0")), Some(PictureKind::Webp));
        assert_eq!(kind(&x(b"\0\x01\0")), None);
        // 256 x 256, then 257 x 1.
        assert_eq!(
            kind(&webp(b"VP8L\0\0\0\0\x2f\xff\xc0\x3f\0")),
            Some(PictureKind::Webp)
        );
        assert_eq!(kind(&webp(b"VP8L\0\0\0\0\x2f\0\x01\0\0")), None);
        assert_eq!(
            kind(&webp(b"VP8 \0\0\0\0\0\0\0\x9d\x01\x2a\0\x01\0\x01")),
            Some(PictureKind::Webp)
        );
        assert_eq!(kind(&webp(b"ALPH\0\0\0\0")), None);
    }

    #[test]
    fn a_body_gives_one_emoji_for_an_id_and_not_too_many() {
        let good = png(8, 8);
        let (picture, _) = sent(&good, &good);
        let entry = |id: &str, name: &str| {
            serde_json::to_value(Expression::emoji(id, name, picture.clone())).unwrap()
        };
        let mut sticker = entry("S", "later");
        sticker["kind"] = "sticker".into();
        let list = vec![
            serde_json::json!({ "kind": "emoji", "id": "X" }),
            sticker,
            entry("A", "first"),
            entry("A", "second"),
        ];
        let read = Expression::emoji_of(&serde_json::json!({ "expressions": list }));
        assert_eq!(read, [Expression::emoji("A", "first", picture.clone())]);

        let many: Vec<_> = (0..50).map(|i| entry(&format!("E{i}"), "many")).collect();
        let read = Expression::emoji_of(&serde_json::json!({ "expressions": many }));
        assert_eq!(read.len(), MAX_EXPRESSIONS);
        for old in [
            serde_json::json!({ "text": "x" }),
            serde_json::json!({ "expressions": 1 }),
        ] {
            assert_eq!(Expression::emoji_of(&old), []);
        }
    }
}
