// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Strict PEM helpers: exactly one object with the expected label.

use der::pem::{LineEnding, decode_vec, encode_string};

use super::CertError;

pub(super) fn decode(pem: &str, label: &str) -> Result<Vec<u8>, CertError> {
    if pem.matches("-----BEGIN ").count() != 1 {
        return Err(CertError::Pem);
    }
    let (l, der) = decode_vec(pem.as_bytes()).map_err(|_| CertError::Pem)?;
    if l != label || !pem.trim_end().ends_with(&format!("-----END {label}-----")) {
        return Err(CertError::Pem);
    }
    Ok(der)
}

pub(super) fn encode(label: &'static str, der: &[u8]) -> String {
    encode_string(label, LineEnding::LF, der).expect("PEM label and line ending are valid")
}
