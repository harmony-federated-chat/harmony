// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Trusting a private certificate authority, for testing against servers that
//! use one (`make fed-up` makes such a setup, see `docs/federation-testing.md`).
//!
//! The client verifies server certificates against the built-in web roots only,
//! not the operating system's store. [`http_client`] adds the root
//! certificates of the PEM file named by `HARMONY_EXTRA_CA_FILE`. Only HTTPS
//! requests made through this client trust the extra roots; the gateway's
//! `wss://` connections do too (`RootedConnector`).
//!
//! All native TLS uses rustls with the aws-lc-rs provider, which offers the
//! hybrid post-quantum key exchange `X25519MLKEM768` first
//! ([`install_crypto_provider`]). Servers that do not know it fall back to
//! X25519.

use std::path::Path;

/// The environment variable naming the file with extra root certificates.
pub const EXTRA_CA_ENV: &str = "HARMONY_EXTRA_CA_FILE";

/// Installs the process-wide rustls crypto provider: aws-lc-rs with
/// `X25519MLKEM768` preferred. Safe to call any number of times; if another
/// provider was installed first, that one stays.
pub fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// A client that trusts the built-in roots and the certificates in `ca_file`.
///
/// # Errors
///
/// A description of the problem if the file cannot be read, holds no
/// certificate, or the client cannot be built.
pub fn client_with_roots(ca_file: Option<&Path>) -> Result<reqwest::Client, String> {
    install_crypto_provider();
    // A server that does not take the connection must not hold anyone up for ever.
    let mut builder = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .redirect(crate::address::redirect_policy());
    if let Some(path) = ca_file {
        let pem =
            std::fs::read(path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|err| format!("{} is not a PEM bundle: {err}", path.display()))?;
        if certs.is_empty() {
            return Err(format!("{} holds no certificate", path.display()));
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder.build().map_err(|err| err.to_string())
}

/// A client for the process: the roots of `HARMONY_EXTRA_CA_FILE`, if it is set,
/// in addition to the built-in ones.
///
/// # Errors
///
/// As [`client_with_roots`].
pub fn http_client() -> Result<reqwest::Client, String> {
    let file = std::env::var_os(EXTRA_CA_ENV).filter(|v| !v.is_empty());
    client_with_roots(file.as_deref().map(Path::new))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_file_the_default_roots_apply() {
        assert!(client_with_roots(None).is_ok());
    }

    #[test]
    fn a_missing_or_malformed_file_is_reported() {
        let dir = tempfile_dir();
        let err = client_with_roots(Some(&dir.join("nope.pem"))).unwrap_err();
        assert!(err.contains("cannot read"), "{err}");
        std::fs::write(dir.join("empty.pem"), "not a certificate").unwrap();
        let err = client_with_roots(Some(&dir.join("empty.pem"))).unwrap_err();
        assert!(err.contains("certificate") || err.contains("PEM"), "{err}");
    }

    #[test]
    fn a_certificate_file_is_accepted() {
        let key = harmony_core::keys::SigningKey::from_test_seed([1; 32]);
        let csr = harmony_core::certs::IdCsr::home_server("example.org", &key).unwrap();
        let cert = harmony_core::certs::IdCert::self_sign(
            &csr,
            &key,
            harmony_core::certs::Serial::try_from(1).unwrap(),
            harmony_core::certs::ValidityPeriod {
                not_before: 0,
                not_after: 4_000_000_000,
            },
        )
        .unwrap();
        let dir = tempfile_dir();
        std::fs::write(dir.join("ca.pem"), cert.to_pem()).unwrap();
        assert!(client_with_roots(Some(&dir.join("ca.pem"))).is_ok());
    }

    fn tempfile_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("harmony-tls-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
