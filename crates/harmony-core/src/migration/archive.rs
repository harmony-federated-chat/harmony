// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The polyproto export/import format (core §12.7): a gzipped tar archive.
//!
//! ```text
//! messages.p2mb              JSON array of message batches
//! rawr/<resource id>[.ext]   the actor's RawR resources
//! rawr/access_properties.p2al  JSON array of { "<resource id>": access properties }
//! certs/<n>.pem              the actor's ID-Certs (home server exports)
//! crypt_certs.p2epk          JSON array of the encrypted private key backups
//! ```
//!
//! The tar writer and reader here handle exactly this: regular files with short names. No
//! outside dependency, and it builds for WASM.

use std::io::{Read, Write};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};

use super::{AccessProperties, MessageBatch};
use crate::{fid::Fid, services::KeyBackup};

const MESSAGES: &str = "messages.p2mb";
const ACCESS: &str = "rawr/access_properties.p2al";
const CRYPT_CERTS: &str = "crypt_certs.p2epk";
const BLOCK: usize = 512;

/// Why an archive cannot be written or read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ArchiveError {
    /// Not a gzip stream or not a tar archive.
    #[error("not a valid .tar.gz archive: {0}")]
    Format(String),
    /// More data than the caller allows once unpacked.
    #[error("the archive is larger than allowed")]
    TooLarge,
    /// A member that must be JSON is not.
    #[error("{0}: {1}")]
    Json(&'static str, String),
    /// A file name that cannot be stored.
    #[error("unsupported file name {0:?}")]
    Name(String),
}

/// One `RawR` resource in an export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawrFile {
    /// The resource ID with the extension if one is known.
    pub name: String,
    /// The bytes.
    pub data: Vec<u8>,
    /// Who may read it.
    pub access: AccessProperties,
}

/// The content of an export or import archive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportArchive {
    /// `messages.p2mb`.
    pub messages: Vec<MessageBatch>,
    /// The `rawr` folder.
    pub rawr: Vec<RawrFile>,
    /// The `certs` folder, as PEM texts.
    pub certs: Vec<String>,
    /// `crypt_certs.p2epk`.
    pub crypt_certs: Vec<KeyBackup>,
}

/// `export` + 20 digits + `-` + the actor's FID (core §12.7).
#[must_use]
pub fn export_file_name(fid: &Fid, digits: &str) -> String {
    format!("export{digits}-{fid}")
}

fn octal(value: usize, width: usize) -> Vec<u8> {
    format!("{value:0w$o}\0", w = width - 1).into_bytes()
}

fn write_file(out: &mut Vec<u8>, name: &str, data: &[u8]) -> Result<(), ArchiveError> {
    if name.len() > 100 || !name.is_ascii() {
        return Err(ArchiveError::Name(name.to_owned()));
    }
    let mut header = [0u8; BLOCK];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(&octal(0o644, 8));
    header[108..116].copy_from_slice(&octal(0, 8));
    header[116..124].copy_from_slice(&octal(0, 8));
    header[124..136].copy_from_slice(&octal(data.len(), 12));
    header[136..148].copy_from_slice(&octal(0, 12));
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let sum: usize = header.iter().map(|b| usize::from(*b)).sum();
    header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    header[155] = b' ';
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out.resize(out.len().div_ceil(BLOCK) * BLOCK, 0);
    Ok(())
}

fn json(what: &'static str, value: &impl serde::Serialize) -> Result<Vec<u8>, ArchiveError> {
    serde_json::to_vec(value).map_err(|e| ArchiveError::Json(what, e.to_string()))
}

fn from_json<T: serde::de::DeserializeOwned>(
    what: &'static str,
    data: &[u8],
) -> Result<T, ArchiveError> {
    serde_json::from_slice(data).map_err(|e| ArchiveError::Json(what, e.to_string()))
}

impl ExportArchive {
    /// The archive as `.tar.gz` bytes.
    ///
    /// # Errors
    ///
    /// [`ArchiveError::Name`] for a resource name that is too long or not ASCII.
    pub fn to_tar_gz(&self) -> Result<Vec<u8>, ArchiveError> {
        let mut tar = Vec::new();
        write_file(&mut tar, MESSAGES, &json(MESSAGES, &self.messages)?)?;
        let mut access = Vec::new();
        for file in &self.rawr {
            write_file(&mut tar, &format!("rawr/{}", file.name), &file.data)?;
            access.push(serde_json::json!({ file.name.clone(): file.access }));
        }
        write_file(&mut tar, ACCESS, &json(ACCESS, &access)?)?;
        for (i, pem) in self.certs.iter().enumerate() {
            write_file(&mut tar, &format!("certs/{i:06}.pem"), pem.as_bytes())?;
        }
        write_file(
            &mut tar,
            CRYPT_CERTS,
            &json(CRYPT_CERTS, &self.crypt_certs)?,
        )?;
        tar.resize(tar.len() + 2 * BLOCK, 0);
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar)
            .and_then(|()| gz.finish())
            .map_err(|e| ArchiveError::Format(e.to_string()))
    }

    /// Reads an archive; at most `max_unpacked` bytes may come out of the gzip stream.
    ///
    /// # Errors
    ///
    /// [`ArchiveError`]. Files outside the layout are ignored; unsafe names are refused.
    pub fn from_tar_gz(bytes: &[u8], max_unpacked: usize) -> Result<Self, ArchiveError> {
        let mut tar = Vec::new();
        GzDecoder::new(bytes)
            .take(max_unpacked as u64 + 1)
            .read_to_end(&mut tar)
            .map_err(|e| ArchiveError::Format(e.to_string()))?;
        if tar.len() > max_unpacked {
            return Err(ArchiveError::TooLarge);
        }
        let mut archive = Self::default();
        let mut access: Vec<std::collections::HashMap<String, AccessProperties>> = Vec::new();
        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut at = 0;
        while at + BLOCK <= tar.len() {
            let header = &tar[at..at + BLOCK];
            if header.iter().all(|b| *b == 0) {
                break;
            }
            let field = |r: std::ops::Range<usize>| {
                let raw = &header[r];
                let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
                String::from_utf8_lossy(&raw[..end]).trim().to_owned()
            };
            let name = field(0..100);
            let size = usize::from_str_radix(&field(124..136), 8)
                .map_err(|_| ArchiveError::Format("bad size".into()))?;
            let kind = header[156];
            let start = at + BLOCK;
            let end = start
                .checked_add(size)
                .filter(|e| *e <= tar.len())
                .ok_or_else(|| ArchiveError::Format("truncated".into()))?;
            if matches!(kind, b'0' | 0) {
                if name.starts_with('/') || name.split('/').any(|p| p == "..") {
                    return Err(ArchiveError::Name(name));
                }
                files.push((name, tar[start..end].to_vec()));
            }
            at = start + size.div_ceil(BLOCK) * BLOCK;
        }
        for (name, data) in files {
            match name.as_str() {
                MESSAGES => archive.messages = from_json(MESSAGES, &data)?,
                ACCESS => access = from_json(ACCESS, &data)?,
                CRYPT_CERTS => archive.crypt_certs = from_json(CRYPT_CERTS, &data)?,
                other => {
                    if let Some(resource) = other.strip_prefix("rawr/") {
                        archive.rawr.push(RawrFile {
                            name: resource.to_owned(),
                            data,
                            access: AccessProperties::default(),
                        });
                    } else if other.starts_with("certs/") {
                        archive
                            .certs
                            .push(String::from_utf8_lossy(&data).into_owned());
                    }
                }
            }
        }
        for file in &mut archive.rawr {
            if let Some(props) = access.iter().find_map(|m| m.get(&file.name)) {
                file.access = props.clone();
            }
        }
        Ok(archive)
    }
}
