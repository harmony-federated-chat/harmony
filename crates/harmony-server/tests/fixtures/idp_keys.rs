// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Throwaway ES256 keys for a fake identity provider. Included with `#[path]`
//! by unit and integration tests. Never use these outside tests.

#![allow(dead_code)]

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};

const KEYS: [(&str, &str, &str, &str); 2] = [
    (
        "key-a",
        include_str!("idp_key_a.pem"),
        "brqSzPXACjmimiRmzFCEfk3XGkol74RPTUNNxOCESt8",
        "99MK-sjtBWI8r5rjYFqOBEp1hsvqdeLbTiHlSLSE95w",
    ),
    (
        "key-b",
        include_str!("idp_key_b.pem"),
        "dVOMvQ7yyrZScn0MImKuOHjvQqO5C5PDy3vEfOj2aSA",
        "VbPylahuuRfUdRHFqO5UBVjfpZ6iyAiBtr2RSqZLpSQ",
    ),
];

/// A JWKS with the named keys (`key-a`, `key-b`).
pub fn jwks(kids: &[&str]) -> Value {
    let keys: Vec<Value> = KEYS
        .iter()
        .filter(|(kid, ..)| kids.contains(kid))
        .map(|(kid, _, x, y)| {
            json!({"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
                   "kid": kid, "x": x, "y": y})
        })
        .collect();
    json!({ "keys": keys })
}

/// Signs `claims` with the key `signer`, putting `header_kid` in the header.
pub fn sign_raw(signer: &str, header_kid: Option<&str>, claims: &Value) -> String {
    let (_, pem, ..) = KEYS.iter().find(|(k, ..)| *k == signer).unwrap();
    let mut header = Header::new(Algorithm::ES256);
    header.kid = header_kid.map(str::to_owned);
    jsonwebtoken::encode(
        &header,
        claims,
        &EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
    )
    .unwrap()
}

/// Signs `claims` with the named key. `kid` can be omitted from the header.
pub fn sign_with(kid: &str, claims: &Value, include_kid: bool) -> String {
    sign_raw(kid, include_kid.then_some(kid), claims)
}

/// Signs `claims` with `key-a`.
pub fn sign(claims: &Value) -> String {
    sign_with("key-a", claims, true)
}
