// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Device approval (§4.2.7): which sessions of an actor may receive chat key material.
//!
//! A home server can make sessions for its users (an administrator's login link, a minted
//! session), so a certificate alone does not prove that the user wants the session to read their
//! chats. A new device is therefore *approved* by a signed statement from a key the actor already
//! trusts: the identity key of an approved device, or the vault approver key every holder of the
//! vault key can derive (recovery code, passkey PRF). The statements form a tree rooted at the
//! actor's first device. The home server stores and serves them but cannot forge them.

use std::collections::{BTreeMap, BTreeSet};

use harmony_core::canonical_json;
use harmony_core::keys::{MLDSA_PUBLIC_KEY_LEN, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::history::expand;
use crate::labels::{APPROVAL_VAULT_ED25519, APPROVAL_VAULT_ML_DSA, CTX_APPROVAL};
use crate::signing::{sign_jcs, verify_jcs};
use crate::{B64, E2eeError};

/// Statements per actor a verifier evaluates at most (§7).
pub const MAX_STATEMENTS: usize = 500;

/// What a statement approves (§4.2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    /// The actor's first device approves itself: the root of the tree.
    Root,
    /// A session's identity key.
    Device,
    /// The vault approver key, derived from the vault key (§4.9).
    Vault,
}

/// A signed approval statement (§4.2.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalStatement {
    /// Always `harmony-chat.v0.device-approval`.
    pub context: String,
    /// The actor.
    pub fid: String,
    /// What is approved.
    pub kind: ApprovalKind,
    /// The approved session (`root` and `device`); `null` for `vault`.
    pub session_id: Option<String>,
    /// The approved public key: 32 bytes Ed25519 followed by the ML-DSA-87 key.
    pub subject_key: B64,
    /// SHA-256 fingerprint of the signing key (of `subject_key` for a root).
    pub signer: B64,
    /// How the approval came about, for display: `first_device`, `migration`, `prompt`,
    /// `recovery`, `device_flow`, `code`, `vault` or `reset`.
    pub via: String,
    /// When it was signed (ms).
    pub issued_at: u64,
    /// Hybrid signature (§4.2.6) over the JCS of the object without this field.
    pub signature: B64,
}

#[derive(Serialize)]
struct Tbs<'a> {
    context: &'a str,
    fid: &'a str,
    kind: ApprovalKind,
    session_id: Option<&'a str>,
    subject_key: &'a B64,
    signer: &'a B64,
    via: &'a str,
    issued_at: u64,
}

/// The bytes of a public key in a statement.
#[must_use]
pub fn encode_key(key: &VerifyingKey) -> B64 {
    let mut out = key.ed25519_bytes().to_vec();
    out.extend_from_slice(key.ml_dsa_bytes());
    B64(out)
}

/// Parses [`encode_key`] bytes.
///
/// # Errors
///
/// [`E2eeError::Malformed`] for a wrong length or an invalid key.
pub fn decode_key(bytes: &[u8]) -> Result<VerifyingKey, E2eeError> {
    if bytes.len() != 32 + MLDSA_PUBLIC_KEY_LEN {
        return Err(E2eeError::malformed("approval key length"));
    }
    VerifyingKey::from_parts(&bytes[..32], &bytes[32..])
        .map_err(|_| E2eeError::malformed("approval key"))
}

/// The vault approver key (§4.2.7): both seeds from the vault key `VK` with HKDF-Expand, so
/// every device that holds `VK` (device sync, recovery code, passkey PRF) can sign approvals.
#[must_use]
pub fn vault_approver_key(vault_key: &[u8; 32]) -> SigningKey {
    let ed = expand(vault_key, APPROVAL_VAULT_ED25519);
    let ml = expand(vault_key, APPROVAL_VAULT_ML_DSA);
    SigningKey::from_seeds(*ed, *ml)
}

impl ApprovalStatement {
    /// Signs a statement with `signer`.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if it cannot be canonicalised.
    pub fn sign(
        signer: &SigningKey,
        fid: &str,
        kind: ApprovalKind,
        session_id: Option<&str>,
        subject: &VerifyingKey,
        via: &str,
        issued_at: u64,
    ) -> Result<Self, E2eeError> {
        let mut st = Self {
            context: CTX_APPROVAL.to_owned(),
            fid: fid.to_owned(),
            kind,
            session_id: session_id.map(str::to_owned),
            subject_key: encode_key(subject),
            signer: B64(signer.verifying_key().fingerprint().to_vec()),
            via: via.to_owned(),
            issued_at,
            signature: B64::default(),
        };
        st.signature = B64(sign_jcs(signer, &st.tbs())?);
        Ok(st)
    }

    fn tbs(&self) -> Tbs<'_> {
        Tbs {
            context: &self.context,
            fid: &self.fid,
            kind: self.kind,
            session_id: self.session_id.as_deref(),
            subject_key: &self.subject_key,
            signer: &self.signer,
            via: &self.via,
            issued_at: self.issued_at,
        }
    }

    /// The approved key.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if the bytes are not a key.
    pub fn subject(&self) -> Result<VerifyingKey, E2eeError> {
        decode_key(self.subject_key.as_slice())
    }

    /// Checks the shape (context, kind and session agree) and the signature by `signer`.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Verification`] if anything is wrong.
    pub fn verify_by(&self, signer: &VerifyingKey) -> Result<(), E2eeError> {
        let bad = |why: &str| E2eeError::Verification(why.to_owned());
        if self.context != CTX_APPROVAL {
            return Err(bad("wrong context"));
        }
        if (self.kind == ApprovalKind::Vault) != self.session_id.is_none() {
            return Err(bad("session_id must be set except for the vault key"));
        }
        if self.signer.as_slice() != signer.fingerprint() {
            return Err(bad("signer differs"));
        }
        verify_jcs(signer, &self.tbs(), self.signature.as_slice())
            .map_err(|_| bad("bad approval signature"))
    }

    /// The JCS bytes, as stored and served.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if it cannot be canonicalised.
    pub fn to_jcs(&self) -> Result<Vec<u8>, E2eeError> {
        Ok(canonical_json::to_vec(self)?)
    }
}

/// The approved keys of one actor, evaluated from its statements (§4.2.7).
#[derive(Debug, Clone)]
pub struct ApprovalSet {
    /// Fingerprint of the root key.
    pub root: [u8; 32],
    /// When the root was signed (ms).
    pub root_issued_at: u64,
    /// The root's session.
    pub root_session: String,
    approvers: BTreeMap<[u8; 32], VerifyingKey>,
    devices: BTreeSet<(String, [u8; 32])>,
}

impl ApprovalSet {
    /// Evaluates the statements of `fid`: the newest valid root, then every statement signed
    /// by a key already approved, until nothing changes. Invalid statements, statements of
    /// another actor and statements older than the root are ignored. `None` if there is no
    /// valid root.
    #[must_use]
    pub fn evaluate(fid: &str, statements: &[ApprovalStatement]) -> Option<Self> {
        let statements = &statements[..statements.len().min(MAX_STATEMENTS)];
        let mut root: Option<(&ApprovalStatement, VerifyingKey)> = None;
        for st in statements
            .iter()
            .filter(|s| s.kind == ApprovalKind::Root && s.fid == fid)
        {
            let Ok(key) = st.subject() else { continue };
            if st.verify_by(&key).is_err() {
                continue;
            }
            let newer = root.as_ref().is_none_or(|(r, k)| {
                (st.issued_at, key.fingerprint()) > (r.issued_at, k.fingerprint())
            });
            if newer {
                root = Some((st, key));
            }
        }
        let (root_st, root_key) = root?;
        let mut set = Self {
            root: root_key.fingerprint(),
            root_issued_at: root_st.issued_at,
            root_session: root_st.session_id.clone().unwrap_or_default(),
            approvers: BTreeMap::new(),
            devices: BTreeSet::new(),
        };
        set.devices
            .insert((set.root_session.clone(), root_key.fingerprint()));
        set.approvers.insert(root_key.fingerprint(), root_key);
        let mut pending: Vec<&ApprovalStatement> = statements
            .iter()
            .filter(|s| {
                s.kind != ApprovalKind::Root && s.fid == fid && s.issued_at >= set.root_issued_at
            })
            .collect();
        loop {
            let before = pending.len();
            pending.retain(|st| {
                let Ok(signer) = <[u8; 32]>::try_from(st.signer.as_slice()) else {
                    return false;
                };
                let Some(key) = set.approvers.get(&signer) else {
                    return true;
                };
                let (Ok(()), Ok(subject)) = (st.verify_by(key), st.subject()) else {
                    return false;
                };
                let fp = subject.fingerprint();
                if let (ApprovalKind::Device, Some(session)) = (st.kind, &st.session_id) {
                    set.devices.insert((session.clone(), fp));
                }
                set.approvers.insert(fp, subject);
                false
            });
            if pending.len() == before {
                break;
            }
        }
        Some(set)
    }

    /// Whether `session_id` with identity key `key` is an approved device.
    #[must_use]
    pub fn is_device_approved(&self, session_id: &str, key: &VerifyingKey) -> bool {
        self.devices
            .contains(&(session_id.to_owned(), key.fingerprint()))
    }

    /// Whether `session_id` is approved with any key (the host's view, which does not bind
    /// keys; members do, §4.2.7).
    #[must_use]
    pub fn has_session(&self, session_id: &str) -> bool {
        self.devices.iter().any(|(s, _)| s == session_id)
    }

    /// Whether a key may sign approvals.
    #[must_use]
    pub fn is_approver(&self, fingerprint: &[u8; 32]) -> bool {
        self.approvers.contains_key(fingerprint)
    }

    /// The approved sessions.
    #[must_use]
    pub fn sessions(&self) -> BTreeSet<String> {
        self.devices.iter().map(|(s, _)| s.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FID: &str = "alice@example.org";

    fn key(n: u8) -> SigningKey {
        SigningKey::from_test_seed([n; 32])
    }

    fn root(k: &SigningKey, session: &str, at: u64) -> ApprovalStatement {
        ApprovalStatement::sign(
            k,
            FID,
            ApprovalKind::Root,
            Some(session),
            &k.verifying_key(),
            "first_device",
            at,
        )
        .unwrap()
    }

    fn approve(by: &SigningKey, session: &str, subject: &SigningKey, at: u64) -> ApprovalStatement {
        ApprovalStatement::sign(
            by,
            FID,
            ApprovalKind::Device,
            Some(session),
            &subject.verifying_key(),
            "prompt",
            at,
        )
        .unwrap()
    }

    #[test]
    fn a_chain_from_the_root_approves_devices() {
        let (a, b, c) = (key(1), key(2), key(3));
        let st = vec![
            // Out of order on purpose: evaluation does not depend on it.
            approve(&b, "s3", &c, 30),
            root(&a, "s1", 10),
            approve(&a, "s2", &b, 20),
        ];
        let set = ApprovalSet::evaluate(FID, &st).unwrap();
        assert!(set.is_device_approved("s1", &a.verifying_key()));
        assert!(set.is_device_approved("s2", &b.verifying_key()));
        assert!(set.is_device_approved("s3", &c.verifying_key()));
        // The key is bound: another key for the same session is not approved.
        assert!(!set.is_device_approved("s3", &key(9).verifying_key()));
        assert_eq!(set.sessions().len(), 3);
    }

    #[test]
    fn statements_without_a_path_to_the_root_count_for_nothing() {
        let (a, x, y) = (key(1), key(7), key(8));
        let st = vec![root(&a, "s1", 10), approve(&x, "s8", &y, 20)];
        let set = ApprovalSet::evaluate(FID, &st).unwrap();
        assert!(!set.is_device_approved("s8", &y.verifying_key()));
        assert!(ApprovalSet::evaluate(FID, &[approve(&x, "s8", &y, 20)]).is_none());
    }

    #[test]
    fn forged_tampered_and_foreign_statements_are_ignored() {
        let (a, b) = (key(1), key(2));
        let mut tampered = approve(&a, "s2", &b, 20);
        tampered.session_id = Some("s9".into());
        let mut other_actor = approve(&a, "s3", &key(3), 20);
        other_actor.fid = "mallory@example.org".into();
        let st = vec![root(&a, "s1", 10), tampered, other_actor];
        let set = ApprovalSet::evaluate(FID, &st).unwrap();
        assert!(!set.has_session("s9"));
        assert!(!set.has_session("s2"));
        assert!(!set.has_session("s3"));
    }

    #[test]
    fn the_newest_root_wins_and_cuts_off_the_old_tree() {
        let (a, b, n) = (key(1), key(2), key(5));
        let st = vec![
            root(&a, "s1", 10),
            approve(&a, "s2", &b, 20),
            root(&n, "s5", 30),
        ];
        let set = ApprovalSet::evaluate(FID, &st).unwrap();
        assert_eq!(set.root, n.verifying_key().fingerprint());
        assert!(!set.has_session("s1"));
        assert!(!set.has_session("s2"));
        assert!(set.is_device_approved("s5", &n.verifying_key()));
    }

    #[test]
    fn the_vault_key_approves_like_a_device() {
        let (a, newdev) = (key(1), key(4));
        let vk = [42u8; 32];
        let vault = vault_approver_key(&vk);
        // Deterministic: every holder of VK derives the same key.
        assert_eq!(
            vault.verifying_key().fingerprint(),
            vault_approver_key(&vk).verifying_key().fingerprint()
        );
        let vault_st = ApprovalStatement::sign(
            &a,
            FID,
            ApprovalKind::Vault,
            None,
            &vault.verifying_key(),
            "vault",
            15,
        )
        .unwrap();
        let recovered = ApprovalStatement::sign(
            &vault,
            FID,
            ApprovalKind::Device,
            Some("s4"),
            &newdev.verifying_key(),
            "recovery",
            40,
        )
        .unwrap();
        let set = ApprovalSet::evaluate(FID, &[root(&a, "s1", 10), vault_st, recovered]).unwrap();
        assert!(set.is_device_approved("s4", &newdev.verifying_key()));
        // A vault key is an approver, not a device.
        assert!(set.is_approver(&vault.verifying_key().fingerprint()));
        assert_eq!(set.sessions().len(), 2);
    }

    #[test]
    fn shape_rules_hold() {
        let a = key(1);
        // A vault statement with a session, or a device statement without one, is invalid.
        let bad = ApprovalStatement::sign(
            &a,
            FID,
            ApprovalKind::Device,
            None,
            &key(2).verifying_key(),
            "prompt",
            20,
        )
        .unwrap();
        assert!(bad.verify_by(&a.verifying_key()).is_err());
        let st = root(&a, "s1", 10);
        let json = st.to_jcs().unwrap();
        let back: ApprovalStatement = serde_json::from_slice(&json).unwrap();
        assert_eq!(back, st);
        assert!(back.verify_by(&a.verifying_key()).is_ok());
        assert!(decode_key(&[0; 10]).is_err());
    }
}
