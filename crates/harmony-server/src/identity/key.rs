// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Where the home server's identity key comes from: an environment variable
//! or a key file, and otherwise a freshly generated key that is written to
//! the key file. The key is never logged.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use harmony_core::keys::SigningKey;

use super::IdentityError;
use crate::config::Secret;

/// Where a key was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOrigin {
    /// Given in `HARMONY_SERVER_KEY`; nothing is written to disk.
    Env,
    /// Read from the key file.
    File,
    /// Generated just now and written to the key file.
    Generated,
}

/// Where to look for the key.
#[derive(Debug)]
pub struct KeySource<'a> {
    /// A PKCS #8 PEM key given directly, which wins over the file.
    pub pem: Option<&'a Secret>,
    /// The key file.
    pub file: &'a Path,
}

/// Loads the key, or creates and stores one on the first start.
///
/// # Errors
///
/// [`IdentityError::Key`] if a given key cannot be parsed or the file cannot be
/// read or written. A key that is present but broken is never replaced.
pub fn load_or_create(source: &KeySource<'_>) -> Result<(SigningKey, KeyOrigin), IdentityError> {
    if let Some(pem) = source.pem {
        let key = SigningKey::from_pkcs8_pem(pem.expose())
            .map_err(|err| IdentityError::Key(format!("HARMONY_SERVER_KEY: {err}")))?;
        return Ok((key, KeyOrigin::Env));
    }
    match fs::read_to_string(source.file) {
        Ok(text) => {
            warn_if_open(source.file);
            let key = SigningKey::from_pkcs8_pem(&text).map_err(|err| {
                let hint = if err == harmony_core::keys::KeyError::UnsupportedAlgorithm {
                    " (an Ed25519-only key from before the hybrid ML-DSA signatures; \
                     there is no migration: remove the key and the stored certificate to start over)"
                } else {
                    ""
                };
                IdentityError::Key(format!("{}: {err}{hint}", source.file.display()))
            })?;
            Ok((key, KeyOrigin::File))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let key = SigningKey::generate(&mut rand::rngs::OsRng);
            write_new(source.file, &key)?;
            Ok((key, KeyOrigin::Generated))
        }
        Err(err) => Err(IdentityError::Key(format!(
            "cannot read {}: {err}",
            source.file.display()
        ))),
    }
}

/// Writes the key with mode 0600 through a temporary file, so a crash never
/// leaves a half-written key behind.
fn write_new(path: &Path, key: &SigningKey) -> Result<(), IdentityError> {
    let fail = |what: &str, err: &dyn std::fmt::Display| {
        IdentityError::Key(format!("cannot {what} {}: {err}", path.display()))
    };
    let pem = key
        .to_pkcs8_pem()
        .map_err(|err| IdentityError::Key(format!("cannot encode the new key: {err}")))?;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(|err| fail("create the directory of", &err))?;
    }
    let mut tmp: PathBuf = path.to_path_buf();
    tmp.set_extension("tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp).map_err(|err| fail("create", &err))?;
    file.write_all(pem.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|err| fail("write", &err))?;
    drop(file);
    fs::rename(&tmp, path).map_err(|err| fail("move the new key to", &err))
}

#[cfg(unix)]
fn warn_if_open(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path)
        && meta.permissions().mode() & 0o077 != 0
    {
        tracing::warn!(
            path = %path.display(),
            "the server key file is readable by other users; run chmod 600 on it"
        );
    }
}

#[cfg(not(unix))]
fn warn_if_open(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn source<'a>(pem: Option<&'a Secret>, file: &'a Path) -> KeySource<'a> {
        KeySource { pem, file }
    }

    #[test]
    fn creates_a_key_file_with_mode_0600_and_reads_it_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data/server-key.pem");
        let (first, origin) = load_or_create(&source(None, &path)).unwrap();
        assert_eq!(origin, KeyOrigin::Generated);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let (second, origin) = load_or_create(&source(None, &path)).unwrap();
        assert_eq!(origin, KeyOrigin::File);
        assert_eq!(first.verifying_key(), second.verifying_key());
        assert!(!path.with_extension("tmp").exists());
    }

    #[test]
    fn the_env_key_wins_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server-key.pem");
        let key = SigningKey::from_test_seed([7; 32]);
        let pem = Secret::new(key.to_pkcs8_pem().unwrap().to_string());
        let (loaded, origin) = load_or_create(&source(Some(&pem), &path)).unwrap();
        assert_eq!(origin, KeyOrigin::Env);
        assert_eq!(loaded.verifying_key(), key.verifying_key());
        assert!(!path.exists());
    }

    #[test]
    fn a_broken_key_is_an_error_and_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server-key.pem");
        fs::write(&path, "not a key").unwrap();
        let err = load_or_create(&source(None, &path)).unwrap_err();
        assert!(matches!(err, IdentityError::Key(_)));
        assert_eq!(fs::read_to_string(&path).unwrap(), "not a key");

        let bad = Secret::new("nope".into());
        assert!(load_or_create(&source(Some(&bad), &path)).is_err());
    }

    #[test]
    fn error_text_never_contains_key_material() {
        let key = SigningKey::from_test_seed([9; 32]);
        let pem = key.to_pkcs8_pem().unwrap().to_string();
        let body: String = pem.lines().filter(|l| !l.starts_with("---")).collect();
        let mut broken = pem.clone();
        broken.insert_str(40, "!!");
        let dir = tempfile::tempdir().unwrap();
        let err =
            load_or_create(&source(Some(&Secret::new(broken)), &dir.path().join("k"))).unwrap_err();
        assert!(!err.to_string().contains(&body[..20]));
    }
}
