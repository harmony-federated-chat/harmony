// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Validation of the `IdP`'s JWTs: ID tokens (OIDC Core §3.1.3.7, core §6.6.3)
//! and back-channel logout tokens (OIDC Back-Channel Logout 1.0 §2.6). The
//! signing keys come from the `IdP`'s JWKS, cached and refetched when a token
//! names an unknown `kid`.

use std::{
    fmt,
    time::{Duration, Instant},
};

use jsonwebtoken::{
    Algorithm, DecodingKey, Validation,
    jwk::{Jwk, JwkSet},
};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex;

/// Signature algorithms accepted from the `IdP`. Never `none` or HMAC.
const ALLOWED: [Algorithm; 9] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// Clock skew tolerated for `exp` and `iat`.
pub const LEEWAY_SECS: u64 = 30;
/// How old a logout token may be.
const MAX_LOGOUT_AGE_SECS: u64 = 600;

/// The back-channel logout event name.
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Why a token was rejected. The text is for logs, not for clients.
#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    /// Not a JWT, or an unusable header.
    Malformed(String),
    /// The algorithm is not in the allowlist.
    Algorithm,
    /// No key for the `kid`, even after refetching.
    UnknownKey,
    /// The signature does not verify.
    Signature,
    /// A claim is missing or wrong.
    Claim(&'static str),
    /// The JWKS could not be fetched.
    Jwks(String),
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed token: {why}"),
            Self::Algorithm => f.write_str("signature algorithm not allowed"),
            Self::UnknownKey => f.write_str("no matching signing key"),
            Self::Signature => f.write_str("invalid signature"),
            Self::Claim(claim) => write!(f, "invalid or missing claim {claim}"),
            Self::Jwks(why) => write!(f, "cannot fetch the IdP keys: {why}"),
        }
    }
}

impl std::error::Error for TokenError {}

/// How long fetched keys are used before they are fetched again, so that a key the `IdP`
/// withdraws stops being trusted.
const JWKS_MAX_AGE: Duration = Duration::from_hours(1);
/// How long beyond that the old keys stay in use while the `IdP` cannot be asked.
const JWKS_KEEP: Duration = Duration::from_hours(23);

/// A cache of the `IdP`'s signing keys.
pub struct JwksCache {
    url: String,
    http: reqwest::Client,
    min_refetch: Duration,
    max_age: Duration,
    keep: Duration,
    state: Mutex<CacheState>,
}

struct CacheState {
    keys: JwkSet,
    fetched_at: Option<Instant>,
    tried_at: Option<Instant>,
}

#[allow(clippy::missing_fields_in_debug)]
impl fmt::Debug for JwksCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwksCache").field("url", &self.url).finish()
    }
}

impl JwksCache {
    /// A cache for the JWKS at `url`. After a fetch, an unknown `kid` only
    /// triggers another fetch once `min_refetch` has passed, so a flood of
    /// forged tokens cannot turn into a flood of requests to the `IdP`.
    #[must_use]
    pub fn new(url: impl Into<String>, http: reqwest::Client, min_refetch: Duration) -> Self {
        Self {
            url: url.into(),
            http,
            min_refetch,
            max_age: JWKS_MAX_AGE,
            keep: JWKS_KEEP,
            state: Mutex::new(CacheState {
                keys: JwkSet { keys: Vec::new() },
                fetched_at: None,
                tried_at: None,
            }),
        }
    }

    async fn fetch(&self) -> Result<JwkSet, TokenError> {
        let response = self
            .http
            .get(&self.url)
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|err| TokenError::Jwks(err.without_url().to_string()))?;
        if !response.status().is_success() {
            return Err(TokenError::Jwks(format!("status {}", response.status())));
        }
        response
            .json()
            .await
            .map_err(|err| TokenError::Jwks(err.without_url().to_string()))
    }

    fn find(keys: &JwkSet, kid: Option<&str>) -> Option<Jwk> {
        match kid {
            Some(kid) => keys
                .keys
                .iter()
                .find(|k| k.common.key_id.as_deref() == Some(kid))
                .cloned(),
            None if keys.keys.len() == 1 => keys.keys.first().cloned(),
            None => None,
        }
    }

    /// Keys are fetched again after `max_age`, and dropped `keep` later if that fails.
    #[must_use]
    pub fn max_age(mut self, max_age: Duration, keep: Duration) -> Self {
        (self.max_age, self.keep) = (max_age, keep);
        self
    }

    /// The key `kid`, from a set that is fetched again when it is old or does not have it.
    async fn key(&self, kid: Option<&str>) -> Result<Jwk, TokenError> {
        let mut state = self.state.lock().await;
        let age = state.fetched_at.map(|at| at.elapsed());
        let cached = Self::find(&state.keys, kid);
        if age.is_some_and(|age| age < self.max_age)
            && let Some(key) = cached.clone()
        {
            return Ok(key);
        }
        // What is still good enough if the provider cannot be asked now.
        let kept =
            cached.filter(|_| age.is_some_and(|age| age < self.max_age.saturating_add(self.keep)));
        if state
            .tried_at
            .is_some_and(|at| at.elapsed() < self.min_refetch)
        {
            return kept.ok_or(TokenError::UnknownKey);
        }
        let fetched = self.fetch().await;
        // A failed first fetch may be tried again at once.
        if fetched.is_ok() || state.fetched_at.is_some() {
            state.tried_at = Some(Instant::now());
        }
        match fetched {
            Ok(keys) => {
                state.keys = keys;
                state.fetched_at = Some(Instant::now());
                Self::find(&state.keys, kid).ok_or(TokenError::UnknownKey)
            }
            Err(err) => kept.ok_or(err),
        }
    }
}

/// The claims this server looks at.
#[derive(Clone, Debug, Deserialize)]
pub struct Claims {
    /// Issuer.
    pub iss: String,
    /// Subject.
    pub sub: Option<String>,
    /// Audience: a string or an array.
    aud: Value,
    /// Expiry (UNIX seconds).
    pub exp: Option<u64>,
    /// Issued-at (UNIX seconds).
    pub iat: Option<u64>,
    /// Nonce of the authentication request.
    pub nonce: Option<String>,
    /// Time of the authentication event.
    pub auth_time: Option<u64>,
    /// `IdP` session ID.
    pub sid: Option<String>,
    /// Token ID (logout tokens).
    pub jti: Option<String>,
    /// Events (logout tokens).
    pub events: Option<Value>,
}

/// What a caller requires beyond signature, issuer, audience and expiry.
#[derive(Clone, Copy, Debug, Default)]
pub struct Expect<'a> {
    /// The nonce the token must carry.
    pub nonce: Option<&'a str>,
    /// If set, `auth_time` must be present and at most this many seconds old.
    pub max_auth_age: Option<u64>,
}

/// Validates tokens of one `IdP` for one client.
#[derive(Debug)]
pub struct IdTokenValidator {
    issuer: String,
    client_id: String,
    jwks: JwksCache,
}

impl IdTokenValidator {
    /// A validator for tokens of `issuer` made for `client_id`.
    #[must_use]
    pub fn new(issuer: impl Into<String>, client_id: impl Into<String>, jwks: JwksCache) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            jwks,
        }
    }

    /// The expected issuer.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Verifies the signature and returns the claims, nothing else checked.
    async fn verified(&self, token: &str) -> Result<Claims, TokenError> {
        let header = jsonwebtoken::decode_header(token)
            .map_err(|err| TokenError::Malformed(err.to_string()))?;
        if !ALLOWED.contains(&header.alg) {
            return Err(TokenError::Algorithm);
        }
        let jwk = self.jwks.key(header.kid.as_deref()).await?;
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| TokenError::UnknownKey)?;
        let mut validation = Validation::new(header.alg);
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        let data =
            jsonwebtoken::decode::<Claims>(token, &key, &validation).map_err(|err| {
                match err.kind() {
                    jsonwebtoken::errors::ErrorKind::InvalidSignature
                    | jsonwebtoken::errors::ErrorKind::InvalidAlgorithm => TokenError::Signature,
                    jsonwebtoken::errors::ErrorKind::Json(_) => TokenError::Claim("claims"),
                    _ => TokenError::Malformed(err.to_string()),
                }
            })?;
        Ok(data.claims)
    }

    /// `aud` must be exactly this client: a string, or an array of just it
    /// (core §6.6.3 rejects additional audiences).
    fn check_aud(&self, claims: &Claims) -> Result<(), TokenError> {
        let ok = match &claims.aud {
            Value::String(aud) => aud == &self.client_id,
            Value::Array(list) => {
                list.len() == 1 && list[0].as_str() == Some(self.client_id.as_str())
            }
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(TokenError::Claim("aud"))
        }
    }

    fn check_common(&self, claims: &Claims, now: u64) -> Result<(), TokenError> {
        if claims.iss != self.issuer {
            return Err(TokenError::Claim("iss"));
        }
        self.check_aud(claims)?;
        if let Some(iat) = claims.iat
            && iat > now.saturating_add(LEEWAY_SECS)
        {
            return Err(TokenError::Claim("iat"));
        }
        Ok(())
    }

    /// Validates an ID token (OIDC Core §3.1.3.7 plus core §6.6.3): signature,
    /// `iss`, `aud`, `sub`, `exp`, `iat`, and optionally `nonce` and
    /// `auth_time`. `now` is UNIX seconds.
    ///
    /// # Errors
    ///
    /// Returns why the token is not acceptable.
    pub async fn validate_id_token(
        &self,
        token: &str,
        expect: &Expect<'_>,
        now: u64,
    ) -> Result<Claims, TokenError> {
        let claims = self.verified(token).await?;
        self.check_common(&claims, now)?;
        if claims.sub.as_deref().is_none_or(str::is_empty) {
            return Err(TokenError::Claim("sub"));
        }
        let exp = claims.exp.ok_or(TokenError::Claim("exp"))?;
        if exp.saturating_add(LEEWAY_SECS) <= now {
            return Err(TokenError::Claim("exp"));
        }
        if claims.iat.is_none() {
            return Err(TokenError::Claim("iat"));
        }
        if let Some(nonce) = expect.nonce
            && claims.nonce.as_deref() != Some(nonce)
        {
            return Err(TokenError::Claim("nonce"));
        }
        if let Some(max_age) = expect.max_auth_age {
            let auth_time = claims.auth_time.ok_or(TokenError::Claim("auth_time"))?;
            if auth_time > now.saturating_add(LEEWAY_SECS)
                || now.saturating_sub(auth_time) > max_age
            {
                return Err(TokenError::Claim("auth_time"));
            }
        }
        Ok(claims)
    }

    /// Validates a back-channel logout token (OIDC Back-Channel Logout 1.0
    /// §2.6): signature, `iss`, `aud`, `iat`, `jti`, the logout event, no
    /// `nonce`, and `sub` or `sid`; `exp` is checked when present.
    ///
    /// # Errors
    ///
    /// Returns why the token is not acceptable.
    pub async fn validate_logout_token(&self, token: &str, now: u64) -> Result<Claims, TokenError> {
        let claims = self.verified(token).await?;
        self.check_common(&claims, now)?;
        // Bounded well below the time a used `jti` is remembered, also for tokens without `exp`.
        if claims
            .iat
            .is_none_or(|iat| iat.saturating_add(MAX_LOGOUT_AGE_SECS) <= now)
        {
            return Err(TokenError::Claim("iat"));
        }
        if let Some(exp) = claims.exp
            && exp.saturating_add(LEEWAY_SECS) <= now
        {
            return Err(TokenError::Claim("exp"));
        }
        if claims.jti.as_deref().is_none_or(str::is_empty) {
            return Err(TokenError::Claim("jti"));
        }
        let has_event = claims
            .events
            .as_ref()
            .and_then(|events| events.get(BACKCHANNEL_LOGOUT_EVENT))
            .is_some_and(Value::is_object);
        if !has_event {
            return Err(TokenError::Claim("events"));
        }
        if claims.nonce.is_some() {
            return Err(TokenError::Claim("nonce"));
        }
        if claims.sub.is_none() && claims.sid.is_none() {
            return Err(TokenError::Claim("sub"));
        }
        Ok(claims)
    }
}

#[cfg(test)]
#[path = "../../tests/fixtures/idp_keys.rs"]
mod test_keys;

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::{Json, Router, extract::State, routing::get};
    use serde_json::json;

    use super::*;

    use super::test_keys as keys;

    const ISS: &str = "https://idp.test";
    const CLIENT: &str = "harmony";
    const NOW: u64 = 1_800_000_000;

    #[derive(Clone)]
    struct Jwks {
        body: Arc<StdMutex<Value>>,
        hits: Arc<AtomicUsize>,
    }

    /// Serves a JWKS and returns its URL, the body handle and a hit counter.
    async fn serve(initial: Value) -> (String, Jwks) {
        let jwks = Jwks {
            body: Arc::new(StdMutex::new(initial)),
            hits: Arc::new(AtomicUsize::new(0)),
        };
        let app = Router::new()
            .route(
                "/jwks",
                get(|State(j): State<Jwks>| async move {
                    j.hits.fetch_add(1, Ordering::SeqCst);
                    Json(j.body.lock().unwrap().clone())
                }),
            )
            .with_state(jwks.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/jwks", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, jwks)
    }

    async fn validator(min_refetch: Duration) -> (IdTokenValidator, Jwks) {
        let (url, jwks) = serve(keys::jwks(&["key-a"])).await;
        let cache = JwksCache::new(url, crate::tls::client(), min_refetch);
        (IdTokenValidator::new(ISS, CLIENT, cache), jwks)
    }

    fn claims() -> Value {
        json!({"iss": ISS, "aud": CLIENT, "sub": "user-1", "exp": NOW + 300,
               "iat": NOW - 5, "nonce": "n1", "auth_time": NOW - 10})
    }

    fn with(mut base: Value, key: &str, value: Value) -> Value {
        if value.is_null() {
            base.as_object_mut().unwrap().remove(key);
        } else {
            base[key] = value;
        }
        base
    }

    async fn id_token(token: &str, expect: &Expect<'_>) -> Result<Claims, TokenError> {
        let (v, _) = validator(Duration::ZERO).await;
        v.validate_id_token(token, expect, NOW).await
    }

    #[tokio::test]
    async fn accepts_a_valid_token() {
        let expect = Expect {
            nonce: Some("n1"),
            max_auth_age: Some(120),
        };
        let claims = id_token(&keys::sign(&claims()), &expect).await.unwrap();
        assert_eq!(claims.sub.as_deref(), Some("user-1"));
    }

    #[tokio::test]
    async fn rejects_wrong_issuer_and_audience() {
        let e = Expect::default();
        let bad = with(claims(), "iss", json!("https://evil.test"));
        assert_eq!(
            id_token(&keys::sign(&bad), &e).await.unwrap_err(),
            TokenError::Claim("iss")
        );
        let bad = with(claims(), "aud", json!("other"));
        assert_eq!(
            id_token(&keys::sign(&bad), &e).await.unwrap_err(),
            TokenError::Claim("aud")
        );
        let bad = with(claims(), "aud", json!([CLIENT, "other"]));
        assert_eq!(
            id_token(&keys::sign(&bad), &e).await.unwrap_err(),
            TokenError::Claim("aud"),
            "additional audiences are rejected"
        );
        let ok = with(claims(), "aud", json!([CLIENT]));
        assert!(id_token(&keys::sign(&ok), &e).await.is_ok());
    }

    #[tokio::test]
    async fn rejects_expired_and_future_tokens() {
        let e = Expect::default();
        let bad = with(claims(), "exp", json!(NOW - 31));
        assert_eq!(
            id_token(&keys::sign(&bad), &e).await.unwrap_err(),
            TokenError::Claim("exp")
        );
        let skewed = with(claims(), "exp", json!(NOW - 5));
        assert!(
            id_token(&keys::sign(&skewed), &e).await.is_ok(),
            "within leeway"
        );
        let bad = with(claims(), "iat", json!(NOW + 600));
        assert_eq!(
            id_token(&keys::sign(&bad), &e).await.unwrap_err(),
            TokenError::Claim("iat")
        );
        for missing in ["exp", "iat", "sub"] {
            let bad = with(claims(), missing, Value::Null);
            assert!(id_token(&keys::sign(&bad), &e).await.is_err(), "{missing}");
        }
    }

    #[tokio::test]
    async fn accepts_an_id_token_that_is_not_fresh_but_not_expired() {
        let old = with(claims(), "iat", json!(NOW - 1200));
        let got = id_token(&keys::sign(&old), &Expect::default()).await;
        assert!(got.is_ok(), "{got:?}");
    }

    #[tokio::test]
    async fn checks_nonce() {
        let want = Expect {
            nonce: Some("n1"),
            max_auth_age: None,
        };
        let bad = with(claims(), "nonce", json!("other"));
        assert_eq!(
            id_token(&keys::sign(&bad), &want).await.unwrap_err(),
            TokenError::Claim("nonce")
        );
        let bad = with(claims(), "nonce", Value::Null);
        assert_eq!(
            id_token(&keys::sign(&bad), &want).await.unwrap_err(),
            TokenError::Claim("nonce")
        );
    }

    #[tokio::test]
    async fn checks_auth_time_freshness() {
        let want = Expect {
            nonce: None,
            max_auth_age: Some(120),
        };
        let old = with(claims(), "auth_time", json!(NOW - 121));
        assert_eq!(
            id_token(&keys::sign(&old), &want).await.unwrap_err(),
            TokenError::Claim("auth_time")
        );
        let edge = with(claims(), "auth_time", json!(NOW - 120));
        assert!(id_token(&keys::sign(&edge), &want).await.is_ok());
        let missing = with(claims(), "auth_time", Value::Null);
        assert_eq!(
            id_token(&keys::sign(&missing), &want).await.unwrap_err(),
            TokenError::Claim("auth_time")
        );
        let future = with(claims(), "auth_time", json!(NOW + 3600));
        assert!(id_token(&keys::sign(&future), &want).await.is_err());
    }

    #[tokio::test]
    async fn rejects_a_bad_signature() {
        // Signed by key-b but claiming key-a.
        let forged = keys::sign_raw("key-b", Some("key-a"), &claims());
        assert_eq!(
            id_token(&forged, &Expect::default()).await.unwrap_err(),
            TokenError::Signature
        );
    }

    #[tokio::test]
    async fn rejects_unsafe_algorithms() {
        let hs = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(Algorithm::HS256),
            &claims(),
            &jsonwebtoken::EncodingKey::from_secret(b"secret"),
        )
        .unwrap();
        assert_eq!(
            id_token(&hs, &Expect::default()).await.unwrap_err(),
            TokenError::Algorithm
        );
        let none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30.";
        assert!(id_token(none, &Expect::default()).await.is_err());
        assert!(id_token("not a jwt", &Expect::default()).await.is_err());
    }

    #[tokio::test]
    async fn caches_keys_and_refetches_on_an_unknown_kid() {
        let (v, jwks) = validator(Duration::ZERO).await;
        let e = Expect::default();
        let a = keys::sign(&claims());
        v.validate_id_token(&a, &e, NOW).await.unwrap();
        v.validate_id_token(&a, &e, NOW).await.unwrap();
        assert_eq!(jwks.hits.load(Ordering::SeqCst), 1, "cached");

        let b = keys::sign_with("key-b", &claims(), true);
        assert_eq!(
            v.validate_id_token(&b, &e, NOW).await.unwrap_err(),
            TokenError::UnknownKey
        );
        assert_eq!(
            jwks.hits.load(Ordering::SeqCst),
            2,
            "refetched for the unknown kid"
        );

        *jwks.body.lock().unwrap() = keys::jwks(&["key-a", "key-b"]);
        v.validate_id_token(&b, &e, NOW).await.unwrap();
        assert_eq!(jwks.hits.load(Ordering::SeqCst), 3, "rotation picked up");
    }

    #[tokio::test]
    async fn refetching_is_rate_limited() {
        let (v, jwks) = validator(Duration::from_secs(3600)).await;
        let b = keys::sign_with("key-b", &claims(), true);
        for _ in 0..5 {
            assert!(
                v.validate_id_token(&b, &Expect::default(), NOW)
                    .await
                    .is_err()
            );
        }
        assert_eq!(jwks.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_token_without_kid_uses_the_only_key() {
        let (v, _) = validator(Duration::ZERO).await;
        let token = keys::sign_with("key-a", &claims(), false);
        assert!(
            v.validate_id_token(&token, &Expect::default(), NOW)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn an_unreachable_jwks_is_an_error() {
        let cache = JwksCache::new(
            "http://127.0.0.1:1/jwks",
            crate::tls::client(),
            Duration::ZERO,
        );
        let v = IdTokenValidator::new(ISS, CLIENT, cache);
        let err = v
            .validate_id_token(&keys::sign(&claims()), &Expect::default(), NOW)
            .await;
        assert!(matches!(err, Err(TokenError::Jwks(_))));
    }

    #[tokio::test]
    async fn a_withdrawn_key_is_refused_once_the_set_is_old() {
        let (url, jwks) = serve(keys::jwks(&["key-a"])).await;
        let cache = JwksCache::new(url, crate::tls::client(), Duration::ZERO)
            .max_age(Duration::from_millis(200), Duration::from_secs(60));
        let v = IdTokenValidator::new(ISS, CLIENT, cache);
        let token = keys::sign(&claims());
        let e = Expect::default();
        assert!(v.validate_id_token(&token, &e, NOW).await.is_ok());

        *jwks.body.lock().unwrap() = keys::jwks(&["key-b"]);
        assert!(
            v.validate_id_token(&token, &e, NOW).await.is_ok(),
            "fresh set"
        );
        assert_eq!(jwks.hits.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(
            v.validate_id_token(&token, &e, NOW).await.unwrap_err(),
            TokenError::UnknownKey
        );
    }

    #[tokio::test]
    async fn an_old_set_is_kept_for_a_while_when_it_cannot_be_fetched() {
        let (url, jwks) = serve(keys::jwks(&["key-a"])).await;
        let cache = JwksCache::new(url, crate::tls::client(), Duration::ZERO)
            .max_age(Duration::from_millis(100), Duration::from_millis(600));
        let v = IdTokenValidator::new(ISS, CLIENT, cache);
        let token = keys::sign(&claims());
        let e = Expect::default();
        assert!(v.validate_id_token(&token, &e, NOW).await.is_ok());

        *jwks.body.lock().unwrap() = json!("broken");
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(v.validate_id_token(&token, &e, NOW).await.is_ok(), "kept");
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(matches!(
            v.validate_id_token(&token, &e, NOW).await,
            Err(TokenError::Jwks(_))
        ));
    }

    fn logout_claims() -> Value {
        json!({"iss": ISS, "aud": CLIENT, "iat": NOW - 1, "jti": "j1", "sid": "s1",
               "events": {BACKCHANNEL_LOGOUT_EVENT: {}}})
    }

    async fn logout(claims: &Value) -> Result<Claims, TokenError> {
        let (v, _) = validator(Duration::ZERO).await;
        v.validate_logout_token(&keys::sign(claims), NOW).await
    }

    #[tokio::test]
    async fn an_old_logout_token_is_refused() {
        // Its `jti` may be forgotten by now, so it could be replayed.
        let old = with(logout_claims(), "iat", json!(NOW - 700));
        assert_eq!(logout(&old).await.unwrap_err(), TokenError::Claim("iat"));
        let recent = with(logout_claims(), "iat", json!(NOW - 500));
        assert!(logout(&recent).await.is_ok());
    }

    #[tokio::test]
    async fn validates_logout_tokens() {
        assert!(logout(&logout_claims()).await.is_ok());
        let sub_only = with(with(logout_claims(), "sid", Value::Null), "sub", json!("u"));
        assert!(logout(&sub_only).await.is_ok());
        for (key, value) in [
            ("jti", Value::Null),
            ("events", Value::Null),
            ("events", json!({"other": {}})),
            ("nonce", json!("n")),
            ("sid", Value::Null),
            ("iat", Value::Null),
            ("iss", json!("https://evil.test")),
            ("aud", json!("x")),
            ("exp", json!(NOW - 100)),
        ] {
            let bad = with(logout_claims(), key, value.clone());
            assert!(logout(&bad).await.is_err(), "{key}={value}");
        }
    }
}
