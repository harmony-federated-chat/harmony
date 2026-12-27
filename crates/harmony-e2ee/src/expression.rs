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
/// The frames a picture may have. With [`MAX_PICTURE_SIDE`] that bounds what decoding it takes:
/// 2^25 pixels in all.
pub const MAX_PICTURE_FRAMES: usize = 512;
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
                && crate::content::CustomEmoji::is_plain(&e.name, &e.id)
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
    let head =
        walk_picture(bytes).ok_or_else(|| E2eeError::malformed("not a picture for an emoji"))?;
    let sides = 1..=MAX_PICTURE_SIDE;
    if !sides.contains(&head.width) || !sides.contains(&head.height) {
        return Err(E2eeError::malformed("the picture has too many pixels"));
    }
    Ok(head.kind)
}

/// What [`walk_picture`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PictureHead {
    /// The kind of file.
    pub kind: PictureKind,
    /// The width of the whole picture, which no frame goes beyond.
    pub width: u32,
    /// Its height.
    pub height: u32,
}

/// Goes through all blocks of a PNG, GIF or WebP file without decoding anything. The size in the
/// head alone says nothing: browsers make room for a GIF frame that is bigger than it. `None` if
/// the file is not one of these, is cut off, has a frame outside the picture or more than
/// [`MAX_PICTURE_FRAMES`]. The size of the file and of the picture are the caller's to limit.
#[must_use]
pub fn walk_picture(b: &[u8]) -> Option<PictureHead> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        walk_png(b)
    } else if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        walk_gif(b)
    } else if b.starts_with(b"RIFF") && b.get(8..12)? == b"WEBP" {
        walk_webp(b)
    } else {
        None
    }
}

/// The little-endian number of `len` bytes at `from`.
fn little(b: &[u8], from: usize, len: usize) -> Option<u32> {
    let bytes = b.get(from..from.checked_add(len)?)?;
    Some(bytes.iter().rev().fold(0, |n, x| n << 8 | u32::from(*x)))
}

fn big(b: &[u8], from: usize) -> Option<u32> {
    let bytes = b.get(from..from.checked_add(4)?)?;
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

/// Whether a frame at `at` of `size` is within `canvas`.
fn inside(at: (u32, u32), size: (u32, u32), canvas: (u32, u32)) -> bool {
    let fits = |at: u32, size: u32, canvas: u32| {
        size > 0 && at.checked_add(size).is_some_and(|end| end <= canvas)
    };
    fits(at.0, size.0, canvas.0) && fits(at.1, size.1, canvas.1)
}

fn walk_png(b: &[u8]) -> Option<PictureHead> {
    let (mut pos, mut frames) = (8, 0);
    let mut canvas = None;
    loop {
        let len = big(b, pos)? as usize;
        let end = pos.checked_add(12)?.checked_add(len)?;
        let chunk = b.get(pos..end)?;
        let data = &chunk[8..8 + len];
        match (&chunk[4..8], canvas) {
            (b"IHDR", None) if len == 13 => canvas = Some((big(data, 0)?, big(data, 4)?)),
            (b"IHDR", _) | (_, None) => return None,
            (b"acTL", _) if len != 8 || big(data, 0)? as usize > MAX_PICTURE_FRAMES => {
                return None;
            }
            (b"fcTL", Some(canvas)) => {
                frames += 1;
                if len != 26 {
                    return None;
                }
                let size = (big(data, 4)?, big(data, 8)?);
                let at = (big(data, 12)?, big(data, 16)?);
                if frames > MAX_PICTURE_FRAMES || !inside(at, size, canvas) {
                    return None;
                }
            }
            (b"IEND", Some((width, height))) => {
                let kind = PictureKind::Png;
                return Some(PictureHead {
                    kind,
                    width,
                    height,
                });
            }
            _ => {}
        }
        pos = end;
    }
}

fn walk_gif(b: &[u8]) -> Option<PictureHead> {
    let canvas = (little(b, 6, 2)?, little(b, 8, 2)?);
    // The bytes of a colour table, if the flags announce one.
    let table = |flags: u8| {
        if flags & 0x80 == 0 {
            0
        } else {
            6 << (flags & 7)
        }
    };
    // The position after the sub-blocks that start at `pos`.
    let skip = |mut pos: usize| loop {
        let len = usize::from(*b.get(pos)?);
        pos += len + 1;
        if len == 0 {
            return Some(pos);
        }
    };
    let mut pos = 13 + table(*b.get(10)?);
    let mut frames = 0;
    loop {
        match b.get(pos) {
            // The trailer; some files do without it.
            None | Some(0x3b) => break,
            Some(0) => pos += 1,
            Some(0x21) => {
                if !read_as_declared(b, pos) {
                    return None;
                }
                pos = skip(pos + 2)?;
            }
            Some(0x2c) => {
                let at = (little(b, pos + 1, 2)?, little(b, pos + 3, 2)?);
                let size = (little(b, pos + 5, 2)?, little(b, pos + 7, 2)?);
                frames += 1;
                if frames > MAX_PICTURE_FRAMES || !inside(at, size, canvas) {
                    return None;
                }
                // Past the descriptor, the frame's colour table and the code size.
                pos = skip(pos + 10 + table(*b.get(pos + 9)?) + 1)?;
            }
            Some(_) => return None,
        }
    }
    (frames > 0).then_some(PictureHead {
        kind: PictureKind::Gif,
        width: canvas.0,
        height: canvas.1,
    })
}

/// Whether all browsers follow the lengths of the GIF extension that starts at `pos`. Firefox
/// and `WebKit` read a graphic control block to 4 bytes and a block of the loop extension to 3,
/// whatever it says, and go on from there.
fn read_as_declared(b: &[u8], pos: usize) -> bool {
    match b.get(pos + 1) {
        Some(0xf9) => b.get(pos + 2) == Some(&4),
        Some(0xff) => {
            let name = b.get(pos + 2..pos + 14);
            if !matches!(name, Some(b"\x0bNETSCAPE2.0" | b"\x0bANIMEXTS1.0")) {
                return true;
            }
            let mut at = pos + 14;
            loop {
                match b.get(at) {
                    Some(0) => return true,
                    Some(&len) if len >= 3 => at += usize::from(len) + 1,
                    _ => return false,
                }
            }
        }
        _ => true,
    }
}

/// The chunks of a RIFF list, as `(kind, data)`; `None` in the end if one is cut off.
fn riff_chunks(b: &[u8]) -> impl Iterator<Item = Option<(&[u8], &[u8])>> {
    let mut pos = 0;
    std::iter::from_fn(move || {
        if pos >= b.len() {
            return None;
        }
        let chunk = little(b, pos + 4, 4).and_then(|len| {
            let end = (pos + 8).checked_add(len as usize)?;
            let chunk = (b.get(pos..pos + 4)?, b.get(pos + 8..end)?);
            // An odd length is followed by a byte of padding.
            pos = end + (end & 1);
            Some(chunk)
        });
        if chunk.is_none() {
            pos = b.len();
        }
        Some(chunk)
    })
}

/// The size in the head of a WebP bitstream.
fn bitstream_size(kind: &[u8], data: &[u8]) -> Option<(u32, u32)> {
    if kind == b"VP8L" {
        let bits = little(data, 1, 4)?;
        return (data.first() == Some(&0x2f))
            .then_some(((bits & 0x3fff) + 1, (bits >> 14 & 0x3fff) + 1));
    }
    let size = (little(data, 6, 2)? & 0x3fff, little(data, 8, 2)? & 0x3fff);
    (data.get(3..6)? == b"\x9d\x01\x2a").then_some(size)
}

fn walk_webp(b: &[u8]) -> Option<PictureHead> {
    let mut chunks = riff_chunks(b.get(12..)?).peekable();
    let (kind, data) = (*chunks.peek()?)?;
    let canvas = match kind {
        // Some readers take it to be as long as it should be.
        b"VP8X" if data.len() == 10 => {
            chunks.next();
            (little(data, 4, 3)? + 1, little(data, 7, 3)? + 1)
        }
        b"VP8L" | b"VP8 " => bitstream_size(kind, data)?,
        _ => return None,
    };
    let fits = |size: (u32, u32), within| inside((0, 0), size, within);
    let (mut images, mut frames) = (0, 0);
    for chunk in chunks {
        let (kind, data) = chunk?;
        match kind {
            b"VP8X" => return None,
            b"VP8L" | b"VP8 " => {
                images += 1;
                if !fits(bitstream_size(kind, data)?, canvas) {
                    return None;
                }
            }
            b"ANMF" => {
                frames += 1;
                let at = (little(data, 0, 3)? * 2, little(data, 3, 3)? * 2);
                let size = (little(data, 6, 3)? + 1, little(data, 9, 3)? + 1);
                if frames > MAX_PICTURE_FRAMES || !inside(at, size, canvas) {
                    return None;
                }
                for chunk in riff_chunks(data.get(16..)?) {
                    let (kind, data) = chunk?;
                    match kind {
                        b"VP8X" | b"ANMF" => return None,
                        b"VP8L" | b"VP8 " if !fits(bitstream_size(kind, data)?, size) => {
                            return None;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    (images + frames > 0).then_some(PictureHead {
        kind: PictureKind::Webp,
        width: canvas.0,
        height: canvas.1,
    })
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

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let len = u32::try_from(data.len()).unwrap().to_be_bytes();
        [&len[..], kind, data, b"crc."].concat()
    }

    /// A PNG of this size, with the chunks of `more` before its data.
    fn png_with(width: u32, height: u32, more: &[Vec<u8>]) -> Vec<u8> {
        let mut head = [width.to_be_bytes(), height.to_be_bytes()].concat();
        head.extend([8, 6, 0, 0, 0]);
        [
            b"\x89PNG\r\n\x1a\n".to_vec(),
            chunk(b"IHDR", &head),
            more.concat(),
            chunk(b"IDAT", b"the rest"),
            chunk(b"IEND", b""),
        ]
        .concat()
    }

    fn png(width: u32, height: u32) -> Vec<u8> {
        png_with(width, height, &[])
    }

    /// A PNG padded with a text chunk to `size` bytes.
    fn png_of(size: usize) -> Vec<u8> {
        let empty = png_with(256, 256, &[chunk(b"tEXt", b"")]).len();
        png_with(256, 256, &[chunk(b"tEXt", &vec![1; size - empty])])
    }

    /// An APNG frame at `x`, `y`.
    fn fctl(width: u32, height: u32, x: u32, y: u32) -> Vec<u8> {
        let n = [0, width, height, x, y].map(u32::to_be_bytes).concat();
        chunk(b"fcTL", &[n, vec![0; 6]].concat())
    }

    /// A GIF frame: left, top, width, height.
    fn frame(at: [u16; 4]) -> Vec<u8> {
        let mut b = b"\x21\xf9\x04\0\0\0\0\0\x2c".to_vec();
        b.extend(at.map(u16::to_le_bytes).concat());
        // No colour table of its own, LZW code size 2, one block.
        b.extend(b"\0\x02\x02\x44\x01\0");
        b
    }

    fn gif(width: u16, height: u16, frames: &[Vec<u8>]) -> Vec<u8> {
        let mut b = b"GIF89a".to_vec();
        b.extend(width.to_le_bytes());
        b.extend(height.to_le_bytes());
        // A colour table of two colours.
        b.extend(b"\x80\0\0\0\0\0\xff\xff\xff");
        b.extend(frames.concat());
        b.push(0x3b);
        b
    }

    fn riff(chunks: &[Vec<u8>]) -> Vec<u8> {
        let body = [b"WEBP".to_vec(), chunks.concat()].concat();
        let len = u32::try_from(body.len()).unwrap().to_le_bytes();
        [&b"RIFF"[..], &len, &body].concat()
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn part(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let len = u32::try_from(data.len()).unwrap().to_le_bytes();
        let pad = vec![0; data.len() % 2];
        [&kind[..], &len, data, &pad].concat()
    }

    fn u24(n: u32) -> [u8; 3] {
        let [a, b, c, _] = n.to_le_bytes();
        [a, b, c]
    }

    fn vp8x(width: u32, height: u32) -> Vec<u8> {
        part(
            b"VP8X",
            &[&[2, 0, 0, 0][..], &u24(width - 1), &u24(height - 1)].concat(),
        )
    }

    fn vp8l(width: u32, height: u32) -> Vec<u8> {
        let bits = (width - 1) | (height - 1) << 14;
        part(b"VP8L", &[&[0x2f][..], &bits.to_le_bytes()].concat())
    }

    fn vp8(width: u16, height: u16) -> Vec<u8> {
        let size = [width.to_le_bytes(), height.to_le_bytes()].concat();
        part(b"VP8 ", &[&b"\0\0\0\x9d\x01\x2a"[..], &size].concat())
    }

    /// A WebP frame of this size at `2x`, `2y`, holding `image`.
    fn anmf(x: u32, y: u32, width: u32, height: u32, image: &[u8]) -> Vec<u8> {
        let head = [u24(x), u24(y), u24(width - 1), u24(height - 1)].concat();
        part(b"ANMF", &[&head[..], &[0, 0, 0, 0], image].concat())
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
            let big = png_of(size * 1024);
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
        let big = png_of(MAX_PICTURE + 1);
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

    fn kind(b: &[u8]) -> Option<PictureKind> {
        check_picture(b).ok()
    }

    #[test]
    fn pictures_are_measured() {
        let whole = frame([0, 0, 256, 256]);
        assert_eq!(
            kind(&gif(256, 256, std::slice::from_ref(&whole))),
            Some(PictureKind::Gif)
        );
        assert_eq!(kind(&gif(257, 1, &[frame([0, 0, 1, 1])])), None);
        for (side, wanted) in [(256, Some(PictureKind::Webp)), (257, None)] {
            assert_eq!(kind(&riff(&[vp8l(side, 1)])), wanted);
            assert_eq!(kind(&riff(&[vp8(u16::try_from(side).unwrap(), 1)])), wanted);
            let moving = anmf(0, 0, 1, 1, &vp8l(1, 1));
            assert_eq!(kind(&riff(&[vp8x(side, 1), moving])), wanted);
        }
        assert_eq!(kind(&riff(&[part(b"ALPH", b"")])), None);
        assert_eq!(kind(&png(256, 256)), Some(PictureKind::Png));
    }

    /// A small screen says nothing: browsers make room for the biggest frame.
    #[test]
    fn a_frame_outside_the_picture_is_refused() {
        let small = frame([0, 0, 8, 8]);
        for bad in [[0, 0, 6000, 6000], [1, 0, 8, 8], [0, 8, 1, 1], [0, 0, 0, 1]] {
            // The first frame or a later one.
            assert_eq!(kind(&gif(8, 8, &[frame(bad)])), None, "{bad:?}");
            let later = gif(8, 8, &[small.clone(), frame(bad)]);
            assert_eq!(kind(&later), None, "{bad:?}");
        }
        assert_eq!(
            kind(&png_with(8, 8, &[fctl(4, 4, 4, 4)])),
            Some(PictureKind::Png)
        );
        for bad in [
            fctl(6000, 6000, 0, 0),
            fctl(4, 4, 5, 0),
            fctl(1, 1, 0, u32::MAX),
        ] {
            assert_eq!(kind(&png_with(8, 8, &[bad])), None);
        }
        let webp = |frame: Vec<u8>| kind(&riff(&[vp8x(8, 8), frame]));
        assert_eq!(webp(anmf(2, 2, 4, 4, &vp8l(4, 4))), Some(PictureKind::Webp));
        assert_eq!(webp(anmf(3, 0, 4, 4, &vp8l(4, 4))), None);
        assert_eq!(webp(anmf(0, 0, 6000, 6000, &vp8l(1, 1))), None);
        // What is in a frame, or in a still picture, is measured too.
        assert_eq!(webp(anmf(0, 0, 4, 4, &vp8l(6000, 6000))), None);
        assert_eq!(webp(anmf(0, 0, 4, 4, &vp8(6000, 6000))), None);
        assert_eq!(webp(vp8(6000, 6000)), None);
        assert_eq!(kind(&riff(&[vp8l(1, 1), vp8(6000, 6000)])), None);
    }

    /// Firefox and `WebKit` read some blocks further than their length says (a graphic control
    /// block to 4 bytes, a loop count to 3), and would find a frame where the walker sees only
    /// the data of an extension.
    #[test]
    fn a_block_that_browsers_read_beyond_its_length_is_refused() {
        // The rest of the block as a browser counts it, then the big frame. By the declared
        // lengths that frame is inside another sub-block.
        let hidden = |head: &[u8], beyond: usize| {
            let big = frame([0, 0, 6000, 6000]);
            let mut b = head.to_vec();
            // The length of the sub-block that the walker sees, which browsers take as data.
            b.push(u8::try_from(beyond + big.len()).unwrap());
            b.extend(vec![0; beyond - 1]);
            // Where the browser looks for the next length: none left.
            b.push(0);
            b.extend(big);
            b.push(0);
            gif(8, 8, &[frame([0, 0, 8, 8]), b])
        };
        let control = hidden(b"\x21\xf9\x01\0", 3);
        assert_eq!(kind(&control), None);
        for name in [b"NETSCAPE2.0", b"ANIMEXTS1.0"] {
            let head = [&b"\x21\xff\x0b"[..], name, b"\x01\x01"].concat();
            assert_eq!(kind(&hidden(&head, 2)), None);
            let looping = [&b"\x21\xff\x0b"[..], name, b"\x03\x01\0\0\0"].concat();
            let good = gif(8, 8, &[looping, frame([0, 0, 8, 8])]);
            assert_eq!(kind(&good), Some(PictureKind::Gif));
        }
        // The other chunks with a set length.
        let actl = chunk(b"acTL", &[0; 9]);
        assert_eq!(kind(&png_with(8, 8, &[actl])), None);
        let long = chunk(b"fcTL", &[&fctl(8, 8, 0, 0)[8..34], &[0]].concat());
        assert_eq!(kind(&png_with(8, 8, &[long])), None);
        let mut head = vp8x(8, 8)[8..].to_vec();
        head.extend([0, 0]);
        assert_eq!(kind(&riff(&[part(b"VP8X", &head), vp8l(8, 8)])), None);
    }

    #[test]
    fn a_picture_has_not_too_many_frames_and_is_whole() {
        let frames = |n| vec![frame([0, 0, 1, 1]); n];
        assert!(kind(&gif(8, 8, &frames(MAX_PICTURE_FRAMES))).is_some());
        assert_eq!(kind(&gif(8, 8, &frames(MAX_PICTURE_FRAMES + 1))), None);
        assert_eq!(kind(&gif(8, 8, &[])), None);
        let many = |n| png_with(8, 8, &vec![fctl(1, 1, 0, 0); n]);
        assert!(kind(&many(MAX_PICTURE_FRAMES)).is_some());
        assert_eq!(kind(&many(MAX_PICTURE_FRAMES + 1)), None);
        let many = |n| {
            let mut chunks = vec![anmf(0, 0, 1, 1, &vp8l(1, 1)); n];
            chunks.insert(0, vp8x(8, 8));
            riff(&chunks)
        };
        assert!(kind(&many(MAX_PICTURE_FRAMES)).is_some());
        assert_eq!(kind(&many(MAX_PICTURE_FRAMES + 1)), None);
        // Cut off in a block, and another head after the first.
        let cut = gif(8, 8, &[frame([0, 0, 8, 8])]);
        assert_eq!(kind(&cut[..cut.len() - 4]), None);
        let cut = png(8, 8);
        assert_eq!(kind(&cut[..cut.len() - 4]), None);
        let second = chunk(b"IHDR", &[0, 0, 23, 112, 0, 0, 23, 112, 8, 6, 0, 0, 0]);
        assert_eq!(kind(&png_with(8, 8, &[second])), None);
        let cut = riff(&[vp8l(8, 8)]);
        assert_eq!(kind(&cut[..cut.len() - 2]), None);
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
