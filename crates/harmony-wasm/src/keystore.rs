// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Where the browser keeps a signed-in session: the HSAT, the session's identity key and its
//! ID-Cert, behind the [`KeyStore`] trait.
//!
//! The browser keeps them encrypted with the device's local storage key
//! ([`crate::localstore::EncryptedStore`] on `IndexedDB` and `WebCrypto`); there is no plain
//! store. [`MemoryKeyStore`] is for tests. The methods are async so that a store can use
//! `IndexedDB` or `WebCrypto`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

use harmony_client::login::Enrollment;
use harmony_core::certs::IdCert;
use harmony_core::keys::SigningKey;
use serde::{Deserialize, Serialize};

/// A boxed future of a single-threaded store.
pub type LocalBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// A store failed or holds something it cannot read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("key store: {0}")]
pub struct KeyStoreError(pub String);

/// The version of the record format.
const FORMAT: u32 = 1;

/// A signed-in, enrolled session of one account at one home server. Secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredSession {
    /// The home server's URL.
    pub server_url: String,
    /// The account's FID.
    pub fid: String,
    /// The home server access token.
    pub hsat: String,
    /// The session ID of the ID-Cert.
    pub session_id: String,
    /// The identity key as PKCS #8 PEM.
    pub key_pem: String,
    /// The ID-Cert as PEM.
    pub cert_pem: String,
}

impl std::fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredSession")
            .field("server_url", &self.server_url)
            .field("fid", &self.fid)
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    v: u32,
    #[serde(flatten)]
    session: StoredSession,
}

impl StoredSession {
    /// The session of a finished enrolment.
    ///
    /// # Errors
    ///
    /// If the key cannot be encoded or the certificate names no FID or session ID.
    pub fn from_enrollment(
        server_url: &str,
        hsat: &str,
        enrollment: &Enrollment,
    ) -> Result<Self, KeyStoreError> {
        let cert = &enrollment.cert;
        let fid = cert
            .fid()
            .ok_or_else(|| KeyStoreError("the certificate names no FID".into()))?;
        let key_pem = enrollment
            .key
            .to_pkcs8_pem()
            .map_err(|e| KeyStoreError(format!("key: {e}")))?;
        Ok(Self {
            server_url: server_url.to_owned(),
            fid: fid.to_string(),
            hsat: hsat.to_owned(),
            session_id: enrollment.session_id.to_string(),
            key_pem: key_pem.as_str().to_owned(),
            cert_pem: cert.to_pem(),
        })
    }

    /// The identity key.
    ///
    /// # Errors
    ///
    /// If the stored key is malformed.
    pub fn signing_key(&self) -> Result<SigningKey, KeyStoreError> {
        SigningKey::from_pkcs8_pem(&self.key_pem).map_err(|e| KeyStoreError(format!("key: {e}")))
    }

    /// The ID-Cert.
    ///
    /// # Errors
    ///
    /// If the stored certificate is malformed.
    pub fn cert(&self) -> Result<IdCert, KeyStoreError> {
        IdCert::from_pem(&self.cert_pem).map_err(|e| KeyStoreError(format!("certificate: {e}")))
    }

    /// The session with its renewed certificate, or `None` when the stored one is as new.
    ///
    /// # Errors
    ///
    /// If `cert_pem` is malformed or not a renewal of this session's certificate.
    pub fn with_renewed_cert(&self, cert_pem: &str) -> Result<Option<Self>, KeyStoreError> {
        let new =
            IdCert::from_pem(cert_pem).map_err(|e| KeyStoreError(format!("certificate: {e}")))?;
        let old = self.cert()?;
        if new == old {
            return Ok(None);
        }
        if !new.renews(&old) {
            return Err(KeyStoreError(
                "the certificate belongs to another session".into(),
            ));
        }
        // Another tab may have saved a newer one already.
        if new.validity().not_before < old.validity().not_before {
            return Ok(None);
        }
        Ok(Some(Self {
            cert_pem: new.to_pem(),
            ..self.clone()
        }))
    }

    /// The session as the text a store keeps.
    ///
    /// # Panics
    ///
    /// Never: a session is plain strings.
    #[must_use]
    pub fn encode(&self) -> String {
        let record = Record {
            v: FORMAT,
            session: self.clone(),
        };
        serde_json::to_string(&record).expect("a session is representable as JSON")
    }

    /// A session from [`Self::encode`]'s text.
    ///
    /// # Errors
    ///
    /// If `text` is not a stored session of a known format.
    pub fn decode(text: &str) -> Result<Self, KeyStoreError> {
        let record: Record = serde_json::from_str(text)
            .map_err(|e| KeyStoreError(format!("unreadable session: {e}")))?;
        if record.v != FORMAT {
            return Err(KeyStoreError(format!(
                "unknown session format {}",
                record.v
            )));
        }
        Ok(record.session)
    }
}

/// Keeps sessions by name (for example one per account).
pub trait KeyStore {
    /// The session saved under `name`, if any.
    fn load<'a>(
        &'a self,
        name: &'a str,
    ) -> LocalBoxFuture<'a, Result<Option<StoredSession>, KeyStoreError>>;
    /// Saves `session` under `name`, replacing what was there.
    fn save<'a>(
        &'a self,
        name: &'a str,
        session: &'a StoredSession,
    ) -> LocalBoxFuture<'a, Result<(), KeyStoreError>>;
    /// Forgets the session under `name` (signing out).
    fn remove<'a>(&'a self, name: &'a str) -> LocalBoxFuture<'a, Result<(), KeyStoreError>>;
}

/// A store in memory, for tests.
#[derive(Debug, Default)]
pub struct MemoryKeyStore {
    entries: RefCell<HashMap<String, String>>,
}

impl KeyStore for MemoryKeyStore {
    fn load<'a>(
        &'a self,
        name: &'a str,
    ) -> LocalBoxFuture<'a, Result<Option<StoredSession>, KeyStoreError>> {
        Box::pin(async move {
            self.entries
                .borrow()
                .get(name)
                .map(|text| StoredSession::decode(text))
                .transpose()
        })
    }

    fn save<'a>(
        &'a self,
        name: &'a str,
        session: &'a StoredSession,
    ) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        Box::pin(async move {
            self.entries
                .borrow_mut()
                .insert(name.to_owned(), session.encode());
            Ok(())
        })
    }

    fn remove<'a>(&'a self, name: &'a str) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        Box::pin(async move {
            self.entries.borrow_mut().remove(name);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use harmony_core::certs::{IdCert, IdCsr, Serial, ValidityPeriod};
    use harmony_core::fid::Fid;
    use harmony_core::keys::SigningKey;

    use super::*;

    /// Runs a future that never waits (the memory store's).
    fn ready<T>(future: impl Future<Output = T>) -> T {
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("the future waited"),
        }
    }

    fn enrollment() -> Enrollment {
        enrollment_from(7, 5, 0)
    }

    /// Alice's enrolment with the key of `seed` and a certificate valid from `not_before`.
    fn enrollment_from(seed: u8, serial: u64, not_before: u64) -> Enrollment {
        let key = SigningKey::from_test_seed([seed; 32]);
        let fid: Fid = "alice@example.org".parse().unwrap();
        let session_id = "d0123456789ab".parse().unwrap();
        let validity = ValidityPeriod {
            not_before: 0,
            not_after: 4_000_000_000,
        };
        let own_validity = ValidityPeriod {
            not_before,
            ..validity
        };
        let home_key = SigningKey::from_test_seed([1; 32]);
        let home_csr = IdCsr::home_server("example.org", &home_key).unwrap();
        let home = IdCert::self_sign(&home_csr, &home_key, Serial::try_from(1).unwrap(), validity)
            .unwrap();
        let csr = IdCsr::actor(&fid, session_id, &key).unwrap();
        let cert = IdCert::issue(
            &csr,
            &home,
            &home_key,
            Serial::try_from(serial).unwrap(),
            own_validity,
            not_before + 1,
        )
        .unwrap();
        Enrollment {
            key,
            session_id: "d0123456789ab".parse().unwrap(),
            cert,
        }
    }

    fn session() -> StoredSession {
        StoredSession::from_enrollment("http://localhost:8080", "hsat-1", &enrollment()).unwrap()
    }

    #[test]
    fn an_enrollment_is_kept_with_its_key_and_certificate() {
        let e = enrollment();
        let s = session();
        assert_eq!(s.fid, "alice@example.org");
        assert_eq!(s.session_id, "d0123456789ab");
        assert_eq!(s.hsat, "hsat-1");
        assert_eq!(s.server_url, "http://localhost:8080");
        assert_eq!(
            s.signing_key().unwrap().verifying_key(),
            e.key.verifying_key()
        );
        assert_eq!(s.cert().unwrap(), e.cert);
        // Debug output shows no secret.
        let debug = format!("{s:?}");
        assert!(
            !debug.contains("hsat-1") && !debug.contains("PRIVATE KEY"),
            "{debug}"
        );
    }

    #[test]
    fn a_renewed_certificate_replaces_only_an_older_one_of_the_same_session() {
        let old = session();
        let renewed = enrollment_from(7, 6, 1000).cert;
        let new = old
            .with_renewed_cert(&renewed.to_pem())
            .unwrap()
            .expect("the renewed certificate is taken");
        assert_eq!(new.cert().unwrap(), renewed);
        assert_eq!((&new.hsat, &new.key_pem), (&old.hsat, &old.key_pem));
        // The same one again, or the old one from a slower tab, changes nothing.
        assert_eq!(new.with_renewed_cert(&new.cert_pem).unwrap(), None);
        assert_eq!(new.with_renewed_cert(&old.cert_pem).unwrap(), None);
        // A certificate of another key, or none at all.
        let other = enrollment_from(8, 7, 2000).cert;
        assert!(old.with_renewed_cert(&other.to_pem()).is_err());
        assert!(old.with_renewed_cert("not a certificate").is_err());
    }

    #[test]
    fn the_stored_text_round_trips_and_is_versioned() {
        let s = session();
        let text = s.encode();
        assert!(text.contains("\"v\":1"), "{text}");
        assert_eq!(StoredSession::decode(&text).unwrap(), s);
        assert!(StoredSession::decode("not json").is_err());
        let future = text.replace("\"v\":1", "\"v\":99");
        assert!(StoredSession::decode(&future).is_err());
    }

    #[test]
    fn the_memory_store_saves_loads_and_removes() {
        let store = MemoryKeyStore::default();
        let s = session();
        assert_eq!(ready(store.load("a")).unwrap(), None);
        ready(store.save("a", &s)).unwrap();
        assert_eq!(ready(store.load("a")).unwrap(), Some(s.clone()));
        assert_eq!(ready(store.load("b")).unwrap(), None);
        ready(store.remove("a")).unwrap();
        assert_eq!(ready(store.load("a")).unwrap(), None);
    }
}
