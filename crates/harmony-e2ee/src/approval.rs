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
//!
//! An approver takes a key's power away with a [`Revocation`]. How approvals and revocations add
//! up is in [`ApprovalSet::evaluate`].

use std::collections::{BTreeMap, BTreeSet};

use harmony_core::canonical_json;
use harmony_core::keys::{MLDSA_PUBLIC_KEY_LEN, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::history::expand;
use crate::labels::{APPROVAL_VAULT_ED25519, APPROVAL_VAULT_ML_DSA, CTX_APPROVAL, CTX_REVOCATION};
use crate::signing::{sign_jcs, verify_jcs};
use crate::{B64, E2eeError};

/// Approvals per actor a verifier evaluates at most (§7).
pub const MAX_STATEMENTS: usize = 500;
/// Revocations per root a verifier evaluates at most (§7), counted apart from the approvals.
pub const MAX_REVOCATIONS: usize = 50;
/// Keys one revocation names at most.
pub const MAX_REVOKED: usize = 32;
/// Statements one revocation keeps at most.
pub const MAX_KEEP: usize = 500;
/// Revocations of any kind that are read from a server's answer at most.
const MAX_READ: usize = 500;

/// A key's fingerprint, or the hash that names a statement.
type Hash = [u8; 32];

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

    /// The hash that names this statement in [`Revocation::keep`].
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if it cannot be canonicalised.
    pub fn hash(&self) -> Result<[u8; 32], E2eeError> {
        hash_of(&self.tbs())
    }
}

fn hash_of<T: Serialize>(tbs: &T) -> Result<Hash, E2eeError> {
    Ok(Sha256::digest(canonical_json::to_vec(tbs)?).into())
}

/// A signed statement that takes away the power of keys (§4.2.7): they are approved no more, and
/// nothing they signed counts except what `keep` lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    /// Always `harmony-chat.v0.device-revocation`.
    pub context: String,
    /// The actor.
    pub fid: String,
    /// Fingerprint of the root it was made under; under another root it means nothing.
    pub root: B64,
    /// Fingerprints of the keys it revokes, at most [`MAX_REVOKED`].
    pub revoked: Vec<B64>,
    /// Hashes of the statements by those keys that stay valid, at most [`MAX_KEEP`].
    pub keep: Vec<B64>,
    /// `signed_out` or `lost`, for display.
    pub reason: String,
    /// SHA-256 fingerprint of the signing key.
    pub signer: B64,
    /// When it was signed (ms), for display.
    pub issued_at: u64,
    /// Hybrid signature (§4.2.6) over the JCS of the object without this field.
    pub signature: B64,
}

#[derive(Serialize)]
struct RevocationTbs<'a> {
    context: &'a str,
    fid: &'a str,
    root: &'a B64,
    revoked: &'a [B64],
    keep: &'a [B64],
    reason: &'a str,
    signer: &'a B64,
    issued_at: u64,
}

impl Revocation {
    /// Signs a revocation with `signer`. [`ApprovalSet::statements_by`] says what there is to
    /// keep.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if there are too many keys or statements, or none to revoke.
    pub fn sign(
        signer: &SigningKey,
        fid: &str,
        root: &[u8; 32],
        revoked: &[[u8; 32]],
        keep: &[[u8; 32]],
        reason: &str,
        issued_at: u64,
    ) -> Result<Self, E2eeError> {
        let list = |hashes: &[Hash]| hashes.iter().map(|h| B64(h.to_vec())).collect();
        let mut st = Self {
            context: CTX_REVOCATION.to_owned(),
            fid: fid.to_owned(),
            root: B64(root.to_vec()),
            revoked: list(revoked),
            keep: list(keep),
            reason: reason.to_owned(),
            signer: B64(signer.verifying_key().fingerprint().to_vec()),
            issued_at,
            signature: B64::default(),
        };
        if !st.well_formed() {
            return Err(E2eeError::malformed("revocation"));
        }
        st.signature = B64(sign_jcs(signer, &st.tbs())?);
        Ok(st)
    }

    fn tbs(&self) -> RevocationTbs<'_> {
        RevocationTbs {
            context: &self.context,
            fid: &self.fid,
            root: &self.root,
            revoked: &self.revoked,
            keep: &self.keep,
            reason: &self.reason,
            signer: &self.signer,
            issued_at: self.issued_at,
        }
    }

    fn well_formed(&self) -> bool {
        self.context == CTX_REVOCATION
            && (1..=MAX_REVOKED).contains(&self.revoked.len())
            && self.keep.len() <= MAX_KEEP
            && self.reason.len() <= 64
            && self
                .revoked
                .iter()
                .chain(&self.keep)
                .all(|h| h.0.len() == 32)
    }

    /// Checks the shape and the signature by `signer`.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Verification`] if anything is wrong.
    pub fn verify_by(&self, signer: &VerifyingKey) -> Result<(), E2eeError> {
        let bad = |why: &str| E2eeError::Verification(why.to_owned());
        if !self.well_formed() || self.signer.as_slice() != signer.fingerprint() {
            return Err(bad("wrong revocation"));
        }
        verify_jcs(signer, &self.tbs(), self.signature.as_slice())
            .map_err(|_| bad("bad revocation signature"))
    }

    /// Whether it revokes the key with this fingerprint.
    #[must_use]
    pub fn revokes(&self, fingerprint: &[u8; 32]) -> bool {
        self.revoked.iter().any(|k| k.as_slice() == fingerprint)
    }

    /// The JCS bytes, as stored and served.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if it cannot be canonicalised.
    pub fn to_jcs(&self) -> Result<Vec<u8>, E2eeError> {
        Ok(canonical_json::to_vec(self)?)
    }

    /// The hash that names this statement in [`Revocation::keep`] of a later one.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if it cannot be canonicalised.
    pub fn hash(&self) -> Result<[u8; 32], E2eeError> {
        hash_of(&self.tbs())
    }
}

/// The statements of one actor, as its provider serves them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Statements {
    /// Who approved what.
    pub approvals: Vec<ApprovalStatement>,
    /// Whose power was taken away.
    pub revocations: Vec<Revocation>,
}

impl From<Vec<ApprovalStatement>> for Statements {
    fn from(approvals: Vec<ApprovalStatement>) -> Self {
        Self {
            approvals,
            revocations: Vec::new(),
        }
    }
}

impl Statements {
    /// Reads the served list (§5.10.7). What it does not know is left out, and so is everything
    /// above the limits.
    #[must_use]
    pub fn from_items(items: &[serde_json::Value]) -> Self {
        let mut out = Self::default();
        for item in items {
            if item["context"] == CTX_REVOCATION {
                if out.revocations.len() < MAX_READ
                    && let Ok(st) = Revocation::deserialize(item)
                {
                    out.revocations.push(st);
                }
            } else if out.approvals.len() < MAX_STATEMENTS
                && let Ok(st) = ApprovalStatement::deserialize(item)
            {
                out.approvals.push(st);
            }
        }
        out
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.approvals.is_empty() && self.revocations.is_empty()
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
    approvers: BTreeSet<Hash>,
    devices: BTreeSet<(String, Hash)>,
    disputed: BTreeSet<Hash>,
    in_force: Vec<Revocation>,
    /// The signer and the hash of every statement that surely counts.
    counting: Vec<(Hash, Hash)>,
}

/// An approval with a valid signature by a key that has, or had, a chain from the root.
struct Approval<'a> {
    signer: Hash,
    subject: Hash,
    /// The session, if the subject is a device.
    session: Option<&'a str>,
    hash: Hash,
    /// The revocations (by index) that make it void.
    void_by: Vec<usize>,
}

/// A revocation of the same kind, or one this device pinned.
struct Revoking<'a> {
    st: &'a Revocation,
    signer: Hash,
    hash: Hash,
    pinned: bool,
    void_by: Vec<usize>,
}

/// What counts if a certain set of revocations applies.
struct Outcome {
    /// The root and the keys that a counting approval names, revoked or not.
    named: BTreeSet<Hash>,
    approvals: BTreeSet<usize>,
    revocations: BTreeSet<usize>,
}

impl ApprovalSet {
    /// Evaluates the statements of `fid`. `pinned` are the revocations this device accepted
    /// earlier ([`Self::in_force`]): they apply from the start, also if they are not served any
    /// more. `None` if there is no valid root.
    ///
    /// The newest valid root is the start. An approval by an approved key approves its subject.
    /// Invalid statements, those of another actor and approvals older than the root are ignored.
    ///
    /// A revocation *in force* takes a key's approval away and makes void what the key signed,
    /// other revocations included, except what it lists in `keep`. Dates play no part, as the
    /// holder of a key writes any date. So whether a revocation is in force can depend on another
    /// one, and [`settle`] works out what is sure and what is only possible. Approved is what is
    /// sure. A key that is only possibly approved is [disputed](Self::is_disputed), such as those
    /// of two devices that revoke each other.
    #[must_use]
    pub fn evaluate(fid: &str, statements: &Statements, pinned: &[Revocation]) -> Option<Self> {
        let approvals = &statements.approvals[..statements.approvals.len().min(MAX_STATEMENTS)];
        let (root_st, root_key) = newest_root(fid, approvals)?;
        let root = root_key.fingerprint();
        // The signatures are checked here, once. Everything after it is about sets of hashes.
        let (approvals, keys) = reachable(fid, root_st.issued_at, root_key, approvals);
        let revocations = usable(fid, &root, &keys, &statements.revocations, pinned);
        Some(Self::combine(root_st, root, approvals, revocations))
    }

    /// What follows from checked statements.
    fn combine(
        root_st: &ApprovalStatement,
        root: Hash,
        mut approvals: Vec<Approval<'_>>,
        mut revocations: Vec<Revoking<'_>>,
    ) -> Self {
        mark_void(&mut approvals, &mut revocations);
        let (sure, possible) = settle(root, &approvals, &revocations);

        let revoked = |by: &Outcome, key: &Hash| {
            by.revocations
                .iter()
                .any(|i| revocations[*i].st.revokes(key))
        };
        let approvers: BTreeSet<Hash> = sure
            .named
            .iter()
            .filter(|key| !revoked(&possible, key))
            .copied()
            .collect();
        let disputed = possible
            .named
            .iter()
            .filter(|key| !revoked(&sure, key) && !approvers.contains(*key))
            .copied()
            .collect();
        let root_session = root_st.session_id.clone().unwrap_or_default();
        let devices = std::iter::once((root_session.clone(), root))
            .chain(sure.approvals.iter().filter_map(|i| {
                let a = &approvals[*i];
                Some((a.session?.to_owned(), a.subject))
            }))
            .filter(|(_, key)| approvers.contains(key))
            .collect();
        let counting = (sure.approvals.iter())
            .map(|i| (approvals[*i].signer, approvals[*i].hash))
            .chain(
                (sure.revocations.iter()).map(|i| (revocations[*i].signer, revocations[*i].hash)),
            )
            .collect();
        Self {
            root,
            root_issued_at: root_st.issued_at,
            root_session,
            approvers,
            devices,
            disputed,
            in_force: (sure.revocations.iter())
                .map(|i| revocations[*i].st.clone())
                .collect(),
            counting,
        }
    }

    /// Whether `session_id` with identity key `key` is an approved device.
    #[must_use]
    pub fn is_device_approved(&self, session_id: &str, key: &VerifyingKey) -> bool {
        self.is_fingerprint_approved(session_id, &key.fingerprint())
    }

    /// [`Self::is_device_approved`] by the key's fingerprint.
    #[must_use]
    pub fn is_fingerprint_approved(&self, session_id: &str, fingerprint: &[u8; 32]) -> bool {
        self.devices
            .contains(&(session_id.to_owned(), *fingerprint))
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
        self.approvers.contains(fingerprint)
    }

    /// The approved sessions.
    #[must_use]
    pub fn sessions(&self) -> BTreeSet<String> {
        self.devices.iter().map(|(s, _)| s.clone()).collect()
    }

    /// The approved devices: session and fingerprint of the identity key.
    #[must_use]
    pub const fn devices(&self) -> &BTreeSet<(String, [u8; 32])> {
        &self.devices
    }

    /// Whether the actor's devices contradict each other about this key. It is not approved.
    #[must_use]
    pub fn is_disputed(&self, fingerprint: &[u8; 32]) -> bool {
        self.disputed.contains(fingerprint)
    }

    /// Whether the actor's devices contradict each other about any key.
    #[must_use]
    pub fn has_disputes(&self) -> bool {
        !self.disputed.is_empty()
    }

    /// The revocations that are surely in force: what a device pins.
    #[must_use]
    pub fn in_force(&self) -> &[Revocation] {
        &self.in_force
    }

    /// The revocation in force that names this key.
    #[must_use]
    pub fn revoked_by(&self, fingerprint: &[u8; 32]) -> Option<&Revocation> {
        self.in_force.iter().find(|r| r.revokes(fingerprint))
    }

    /// The hashes of the counting statements that `keys` signed: what a revocation of these keys
    /// lists in `keep` if everything they did so far is to stay.
    #[must_use]
    pub fn statements_by(&self, keys: &[[u8; 32]]) -> Vec<[u8; 32]> {
        (self.counting.iter())
            .filter(|(signer, _)| keys.contains(signer))
            .map(|(_, hash)| *hash)
            .collect()
    }
}

/// The valid root with the greatest date, the larger fingerprint if two have the same.
fn newest_root<'a>(
    fid: &str,
    approvals: &'a [ApprovalStatement],
) -> Option<(&'a ApprovalStatement, VerifyingKey)> {
    (approvals.iter())
        .filter(|s| s.kind == ApprovalKind::Root && s.fid == fid)
        .filter_map(|st| {
            let key = st.subject().ok()?;
            st.verify_by(&key).ok()?;
            Some((st, key))
        })
        .max_by_key(|(st, key)| (st.issued_at, key.fingerprint(), &st.session_id))
}

/// The approvals with a chain of valid signatures from the root, and the keys on it. This is what
/// would count without revocations; with them it can only be less.
fn reachable<'a>(
    fid: &str,
    since: u64,
    root: VerifyingKey,
    approvals: &'a [ApprovalStatement],
) -> (Vec<Approval<'a>>, BTreeMap<Hash, VerifyingKey>) {
    let mut keys = BTreeMap::from([(root.fingerprint(), root)]);
    let mut found = Vec::new();
    let mut pending: Vec<&ApprovalStatement> = approvals
        .iter()
        .filter(|s| s.kind != ApprovalKind::Root && s.fid == fid && s.issued_at >= since)
        .collect();
    loop {
        let before = pending.len();
        pending.retain(|st| {
            let Ok(signer) = Hash::try_from(st.signer.as_slice()) else {
                return false;
            };
            let Some(key) = keys.get(&signer) else {
                return true;
            };
            if let (Ok(()), Ok(subject), Ok(hash)) = (st.verify_by(key), st.subject(), st.hash()) {
                found.push(Approval {
                    signer,
                    subject: subject.fingerprint(),
                    session: st.session_id.as_deref(),
                    hash,
                    void_by: Vec::new(),
                });
                keys.insert(subject.fingerprint(), subject);
            }
            false
        });
        if pending.len() == before {
            return (found, keys);
        }
    }
}

/// The revocations of this root that can be in force: the pinned ones, which were checked when
/// they were pinned, and those with a valid signature by one of `keys`. Others do not use up the
/// limit.
fn usable<'a>(
    fid: &str,
    root: &Hash,
    keys: &BTreeMap<Hash, VerifyingKey>,
    served: &'a [Revocation],
    pinned: &'a [Revocation],
) -> Vec<Revoking<'a>> {
    let mut seen = BTreeSet::new();
    let mut check = |st: &'a Revocation, pinned: bool| {
        if st.fid != fid || st.root.as_slice() != root || !st.well_formed() {
            return None;
        }
        let signer = Hash::try_from(st.signer.as_slice()).ok()?;
        if !pinned {
            st.verify_by(keys.get(&signer)?).ok()?;
        }
        let hash = st.hash().ok()?;
        seen.insert(hash).then_some(Revoking {
            st,
            signer,
            hash,
            pinned,
            void_by: Vec::new(),
        })
    };
    let mut out: Vec<_> = (pinned.iter())
        .filter_map(|st| check(st, true))
        .take(MAX_REVOCATIONS)
        .collect();
    out.extend(
        (served.iter().take(MAX_READ))
            .filter_map(|st| check(st, false))
            .take(MAX_REVOCATIONS),
    );
    out
}

/// Notes for each statement which revocations make it void: those that revoke its signer and do
/// not keep it. A revocation never makes itself void.
fn mark_void(approvals: &mut [Approval<'_>], revocations: &mut [Revoking<'_>]) {
    type Hashes<'a> = BTreeSet<&'a [u8]>;
    let rules: Vec<(Hashes<'_>, Hashes<'_>)> = (revocations.iter())
        .map(|r| {
            (
                r.st.revoked.iter().map(B64::as_slice).collect(),
                r.st.keep.iter().map(B64::as_slice).collect(),
            )
        })
        .collect();
    let void_by = |signer: &Hash, hash: &Hash| -> Vec<usize> {
        (rules.iter().enumerate())
            .filter(|(_, (revoked, keep))| {
                revoked.contains(signer.as_slice()) && !keep.contains(hash.as_slice())
            })
            .map(|(i, _)| i)
            .collect()
    };
    for a in approvals {
        a.void_by = void_by(&a.signer, &a.hash);
    }
    for (own, r) in revocations.iter_mut().enumerate() {
        r.void_by = void_by(&r.signer, &r.hash);
        r.void_by.retain(|i| *i != own);
    }
}

/// What surely counts, and what possibly counts.
///
/// The more revocations apply, the less counts. So if only the sure ones apply, what counts is all
/// that *possibly* counts; and if every possible one applies, what is left counts *surely*. The
/// revocations among the latter are the sure ones of the next round. Starting from the pinned ones,
/// each round can only add sure revocations and take possible ones away, so it ends after at most
/// one round per revocation, and where it ends does not depend on any order.
fn settle(
    root: Hash,
    approvals: &[Approval<'_>],
    revocations: &[Revoking<'_>],
) -> (Outcome, Outcome) {
    let mut surely: BTreeSet<usize> = (revocations.iter().enumerate())
        .filter(|(_, r)| r.pinned)
        .map(|(i, _)| i)
        .collect();
    loop {
        let possible = outcome(root, approvals, revocations, &surely);
        let sure = outcome(root, approvals, revocations, &possible.revocations);
        if sure.revocations == surely {
            return (sure, possible);
        }
        surely = sure.revocations;
    }
}

/// What counts if exactly the revocations in `applied` apply: every statement on a chain from the
/// root that none of them makes void. A pinned revocation always counts.
fn outcome(
    root: Hash,
    approvals: &[Approval<'_>],
    revocations: &[Revoking<'_>],
    applied: &BTreeSet<usize>,
) -> Outcome {
    let stands = |void_by: &[usize]| !void_by.iter().any(|i| applied.contains(i));
    let mut named = BTreeSet::from([root]);
    let mut counting = BTreeSet::new();
    let mut todo = vec![root];
    while let Some(signer) = todo.pop() {
        for (i, a) in approvals.iter().enumerate() {
            if a.signer == signer && stands(&a.void_by) {
                counting.insert(i);
                if named.insert(a.subject) {
                    todo.push(a.subject);
                }
            }
        }
    }
    let revocations = (revocations.iter().enumerate())
        .filter(|(_, r)| r.pinned || (named.contains(&r.signer) && stands(&r.void_by)))
        .map(|(i, _)| i)
        .collect();
    Outcome {
        named,
        approvals: counting,
        revocations,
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

    fn eval(approvals: &[ApprovalStatement]) -> Option<ApprovalSet> {
        ApprovalSet::evaluate(FID, &approvals.to_vec().into(), &[])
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
        let set = eval(&st).unwrap();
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
        let set = eval(&st).unwrap();
        assert!(!set.is_device_approved("s8", &y.verifying_key()));
        assert!(eval(&[approve(&x, "s8", &y, 20)]).is_none());
    }

    #[test]
    fn forged_tampered_and_foreign_statements_are_ignored() {
        let (a, b) = (key(1), key(2));
        let mut tampered = approve(&a, "s2", &b, 20);
        tampered.session_id = Some("s9".into());
        let mut other_actor = approve(&a, "s3", &key(3), 20);
        other_actor.fid = "mallory@example.org".into();
        let st = vec![root(&a, "s1", 10), tampered, other_actor];
        let set = eval(&st).unwrap();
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
        let set = eval(&st).unwrap();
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
        let set = eval(&[root(&a, "s1", 10), vault_st, recovered]).unwrap();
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

    // ----- revocations -----

    type Fp = [u8; 32];

    fn fp(k: &SigningKey) -> Fp {
        k.verifying_key().fingerprint()
    }

    fn revoke(
        by: &SigningKey,
        root: &SigningKey,
        revoked: &[&SigningKey],
        keep: &[Fp],
    ) -> Revocation {
        let revoked: Vec<Fp> = revoked.iter().map(|k| fp(k)).collect();
        Revocation::sign(by, FID, &fp(root), &revoked, keep, "signed_out", 50).unwrap()
    }

    fn eval_with(
        approvals: &[ApprovalStatement],
        revocations: &[Revocation],
        pinned: &[Revocation],
    ) -> ApprovalSet {
        let st = Statements {
            approvals: approvals.to_vec(),
            revocations: revocations.to_vec(),
        };
        ApprovalSet::evaluate(FID, &st, pinned).unwrap()
    }

    /// Root `a` approved `b` and `c`.
    fn family() -> (SigningKey, SigningKey, SigningKey, Vec<ApprovalStatement>) {
        let (a, b, c) = (key(1), key(2), key(3));
        let st = vec![
            root(&a, "s1", 10),
            approve(&a, "s2", &b, 20),
            approve(&a, "s3", &c, 21),
        ];
        (a, b, c, st)
    }

    #[test]
    fn a_revoked_key_approves_nothing_more_even_backdated() {
        let (a, b, c, mut st) = family();
        let r = revoke(&a, &a, &[&b], &[]);
        // Signed after the revocation, dated before it.
        st.push(approve(&b, "s9", &key(9), 11));
        let set = eval_with(&st, std::slice::from_ref(&r), &[]);
        assert!(!set.has_session("s2") && !set.has_session("s9"));
        assert!(!set.is_approver(&fp(&b)) && !set.is_approver(&fp(&key(9))));
        assert!(set.is_device_approved("s1", &a.verifying_key()));
        assert!(set.is_device_approved("s3", &c.verifying_key()));
        assert_eq!(set.revoked_by(&fp(&b)), Some(&r));
        assert!(!set.is_disputed(&fp(&b)));
    }

    #[test]
    fn a_revoked_root_stays_the_start_of_the_tree() {
        let (a, b, c, st) = family();
        // `b` was approved by the root it revokes: it keeps that, and forgets `c`.
        let r = revoke(&b, &a, &[&a], &[st[1].hash().unwrap()]);
        let set = eval_with(&st, &[r], &[]);
        assert_eq!(set.root, fp(&a));
        assert!(!set.has_session("s1"));
        assert!(set.is_device_approved("s2", &b.verifying_key()));
        assert!(!set.has_session("s3"));
        // Another device approves the dropped one again.
        let mut st = st;
        st.push(approve(&b, "s3", &c, 60));
        let r = revoke(&b, &a, &[&a], &[st[1].hash().unwrap()]);
        assert!(eval_with(&st, &[r], &[]).is_device_approved("s3", &c.verifying_key()));
    }

    #[test]
    fn a_device_that_signs_out_keeps_what_it_approved() {
        let (a, b, _, st) = family();
        let keep = eval_with(&st, &[], &[]).statements_by(&[fp(&a)]);
        assert_eq!(keep.len(), 2);
        let r = revoke(&a, &a, &[&a], &keep);
        let set = eval_with(&st, &[r], &[]);
        assert!(!set.has_session("s1"));
        assert!(set.is_device_approved("s2", &b.verifying_key()) && set.has_session("s3"));
    }

    #[test]
    fn of_two_honest_revokers_only_what_both_keep_stays() {
        let (a, b, c, mut st) = family();
        st.push(approve(&a, "s4", &key(4), 22));
        st.push(approve(&a, "s5", &key(5), 23));
        let h: Vec<Fp> = st.iter().map(|s| s.hash().unwrap()).collect();
        let by_b = revoke(&b, &a, &[&a], &[h[1], h[2], h[3]]);
        let by_c = revoke(&c, &a, &[&a], &[h[1], h[2], h[4]]);
        let set = eval_with(&st, &[by_b, by_c], &[]);
        let left: Vec<_> = set.sessions().into_iter().collect();
        assert_eq!(left, ["s2", "s3"]);
        assert_eq!(set.in_force().len(), 2);
    }

    #[test]
    fn devices_that_revoke_each_other_are_disputed_until_one_is_pinned() {
        let (a, b, c, st) = family();
        let h: Vec<Fp> = st.iter().map(|s| s.hash().unwrap()).collect();
        let by_a = revoke(&a, &a, &[&b], &[]);
        let by_b = revoke(&b, &a, &[&a], &[h[1], h[2]]);
        let both = [by_a.clone(), by_b.clone()];
        let set = eval_with(&st, &both, &[]);
        assert!(set.is_disputed(&fp(&a)) && set.is_disputed(&fp(&b)));
        assert!(!set.has_session("s1") && !set.has_session("s2"));
        // Both keep `c`, so nobody contradicts it.
        assert!(set.is_device_approved("s3", &c.verifying_key()));
        assert_eq!(set.in_force(), []);
        for (pin, left) in [(by_a, "s1"), (by_b, "s2")] {
            let set = eval_with(&st, &both, std::slice::from_ref(&pin));
            assert!(set.has_session(left));
            assert_eq!(set.sessions().len(), 2);
            assert_eq!(set.in_force(), [pin]);
        }
    }

    #[test]
    fn an_earlier_revocation_stays_if_it_is_kept() {
        let (a, b, c, st) = family();
        let h: Vec<Fp> = st.iter().map(|s| s.hash().unwrap()).collect();
        // `b` revoked `c`; then `a` revokes `b`.
        let first = revoke(&b, &a, &[&c], &[]);
        let keeping = revoke(&a, &a, &[&b], &[first.hash().unwrap()]);
        let set = eval_with(&st, &[first.clone(), keeping], &[]);
        assert_eq!(set.sessions().len(), 1);
        // Without it the revocation of `c` is void too.
        let set = eval_with(&st, &[first.clone(), revoke(&a, &a, &[&b], &[])], &[]);
        assert!(set.has_session("s3") && !set.has_session("s2"));
        // What there is to keep includes revocations.
        let set = eval_with(&st, std::slice::from_ref(&first), &[]);
        assert_eq!(set.statements_by(&[fp(&b)]), [first.hash().unwrap()]);
        assert_eq!(set.statements_by(&[fp(&a)]), [h[1], h[2]]);
    }

    #[test]
    fn a_pinned_revocation_applies_without_being_served() {
        let (a, b, _, st) = family();
        let r = revoke(&a, &a, &[&b], &[]);
        assert!(!eval_with(&st, &[], std::slice::from_ref(&r)).has_session("s2"));
        // Under another root it means nothing.
        let n = key(5);
        let fresh = [root(&n, "s5", 100), approve(&n, "s2", &b, 110)];
        assert!(eval_with(&fresh, &[], &[r]).has_session("s2"));
    }

    #[test]
    fn a_revoked_vault_key_is_no_approver() {
        let (a, _, _, mut st) = family();
        let vault = vault_approver_key(&[42; 32]);
        let vk = vault.verifying_key();
        st.push(
            ApprovalStatement::sign(&a, FID, ApprovalKind::Vault, None, &vk, "vault", 15).unwrap(),
        );
        st.push(approve(&vault, "s9", &key(9), 16));
        assert!(eval_with(&st, &[], &[]).has_session("s9"));
        let set = eval_with(&st, &[revoke(&a, &a, &[&vault], &[])], &[]);
        assert!(!set.is_approver(&vk.fingerprint()) && !set.has_session("s9"));
    }

    #[test]
    fn junk_does_not_push_a_revocation_out() {
        let (a, b, _, st) = family();
        let x = key(7);
        let real = revoke(&a, &a, &[&b], &[]);
        let mut forged = real.clone();
        forged.revoked = vec![B64(fp(&a).to_vec())];
        let mut junk = vec![forged];
        // By a key nobody approved, and the same one again and again.
        for _ in 0..MAX_REVOCATIONS + 5 {
            junk.push(revoke(&x, &a, &[&a], &[]));
        }
        junk.push(real);
        let mut many = st.clone();
        many.resize(MAX_STATEMENTS + 20, approve(&x, "s8", &key(8), 30));
        let set = eval_with(&many, &junk, &[]);
        assert!(set.has_session("s1") && !set.has_session("s2") && set.has_session("s3"));
        assert_eq!(set.in_force().len(), 1);
    }

    #[test]
    fn the_limits_and_the_shape_of_a_revocation_hold() {
        let a = key(1);
        let sign = |revoked: usize, keep: usize| {
            let (r, k) = (vec![[1; 32]; revoked], vec![[2; 32]; keep]);
            Revocation::sign(&a, FID, &fp(&a), &r, &k, "lost", 5)
        };
        assert!(sign(0, 0).is_err() && sign(MAX_REVOKED + 1, 0).is_err());
        assert!(sign(1, MAX_KEEP + 1).is_err());
        let ok = sign(MAX_REVOKED, MAX_KEEP).unwrap();
        ok.verify_by(&a.verifying_key()).unwrap();
        // Served in one list; what is unknown is left out.
        let items = [
            serde_json::to_value(&ok).unwrap(),
            serde_json::json!({ "context": "harmony-chat.v0.something-new" }),
            serde_json::to_value(root(&a, "s1", 10)).unwrap(),
        ];
        let read = Statements::from_items(&items);
        assert_eq!((read.approvals.len(), read.revocations.len()), (1, 1));
        // A changed list breaks the signature; a signature is not part of the name.
        let mut other = ok.clone();
        other.keep.pop();
        assert!(other.verify_by(&a.verifying_key()).is_err());
        assert_ne!(other.hash().unwrap(), ok.hash().unwrap());
        other = ok.clone();
        other.signature = B64(vec![1]);
        assert_eq!(other.hash().unwrap(), ok.hash().unwrap());
    }

    /// Numbers with a fixed seed.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, below: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            usize::try_from((z ^ (z >> 31)) % below as u64).unwrap()
        }

        fn shuffle<T>(&mut self, items: &mut [T]) {
            for i in (1..items.len()).rev() {
                items.swap(i, self.roll(i + 1));
            }
        }
    }

    /// The approved keys as they were computed before there were revocations.
    fn before_revocations(root: Fp, edges: &[(Fp, Fp)]) -> BTreeSet<Fp> {
        let mut keys = BTreeSet::from([root]);
        while edges
            .iter()
            .any(|(s, o)| keys.contains(s) && keys.insert(*o))
        {}
        keys
    }

    /// The rule of §4.2.7 word for word: what is named and in force if `applied` is in force.
    fn rule(
        root: Fp,
        edges: &[(Fp, Fp, Fp)],
        revocations: &[(Revocation, Fp)],
        applied: &BTreeSet<usize>,
    ) -> (BTreeSet<Fp>, BTreeSet<usize>) {
        let stands = |signer: &[u8], hash: Fp, own: Option<usize>| {
            applied.iter().filter(|i| Some(**i) != own).all(|i| {
                let r = &revocations[*i].0;
                !r.revoked.iter().any(|k| k.as_slice() == signer)
                    || r.keep.iter().any(|k| k.as_slice() == hash)
            })
        };
        let edges: Vec<(Fp, Fp)> = edges
            .iter()
            .filter(|(signer, _, hash)| stands(signer, *hash, None))
            .map(|(signer, subject, _)| (*signer, *subject))
            .collect();
        let named = before_revocations(root, &edges);
        let in_force = (0..revocations.len())
            .filter(|i| {
                let (r, hash) = &revocations[*i];
                named.iter().any(|k| k.as_slice() == r.signer.as_slice())
                    && stands(r.signer.as_slice(), *hash, Some(*i))
            })
            .collect();
        (named, in_force)
    }

    /// [`eval_with`] without checking signatures, which takes most of the time.
    fn quick(st: &[ApprovalStatement], served: &[Revocation], pin: Option<usize>) -> ApprovalSet {
        let hash = |b: &B64| -> Fp { b.as_slice().try_into().unwrap() };
        let approvals = st
            .iter()
            .filter(|s| s.kind != ApprovalKind::Root)
            .map(|s| Approval {
                signer: hash(&s.signer),
                subject: Sha256::digest(s.subject_key.as_slice()).into(),
                session: s.session_id.as_deref(),
                hash: s.hash().unwrap(),
                void_by: Vec::new(),
            })
            .collect();
        let revocations = served
            .iter()
            .enumerate()
            .map(|(i, r)| Revoking {
                st: r,
                signer: hash(&r.signer),
                hash: r.hash().unwrap(),
                pinned: pin == Some(i),
                void_by: Vec::new(),
            })
            .collect();
        ApprovalSet::combine(&st[0], hash(&st[0].signer), approvals, revocations)
    }

    /// Small random families, always the same ones.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn random_families_follow_the_rules() {
        let keys: Vec<SigningKey> = (1..=5).map(key).collect();
        let outsider = key(8);
        let first = root(&keys[0], "s0", 10);
        let start = fp(&keys[0]);
        let mut dice = Dice(20_261_222);
        let (mut disputes, mut contradictory, mut effective) = (0, 0, 0);
        let signed: Vec<Vec<ApprovalStatement>> = (keys.iter())
            .map(|by| {
                (keys.iter().enumerate())
                    .map(|(of, k)| approve(by, &format!("s{of}"), k, 20))
                    .collect()
            })
            .collect();
        for round in 0..400 {
            let mut st = vec![first.clone()];
            for _ in 0..=dice.roll(6) {
                // More by the first ones, so that most have a chain from the root.
                let most = dice.roll(5) + 1;
                let (by, of) = (dice.roll(most), dice.roll(5));
                st.push(signed[by][of].clone());
            }
            let mut revocations = Vec::new();
            for _ in 0..dice.roll(5) {
                let mut known: Vec<Fp> = st.iter().map(|s| s.hash().unwrap()).collect();
                known.extend(revocations.iter().map(|r: &Revocation| r.hash().unwrap()));
                known.retain(|_| dice.roll(3) > 0);
                let mut revoked = vec![&keys[dice.roll(5)]];
                if dice.roll(3) == 0 {
                    revoked.push(&keys[dice.roll(5)]);
                }
                revocations.push(revoke(&keys[dice.roll(5)], &keys[0], &revoked, &known));
            }
            let set = quick(&st, &revocations, None);

            // Without revocations nothing is different from before.
            let edges: Vec<(Fp, Fp, Fp)> = st[1..]
                .iter()
                .map(|s| {
                    let by = s.signer.as_slice().try_into().unwrap();
                    (
                        by,
                        Sha256::digest(s.subject_key.as_slice()).into(),
                        s.hash().unwrap(),
                    )
                })
                .collect();
            let hashed: Vec<(Revocation, Fp)> = (revocations.iter())
                .map(|r| (r.clone(), r.hash().unwrap()))
                .collect();
            let pairs: Vec<(Fp, Fp)> = edges.iter().map(|(s, o, _)| (*s, *o)).collect();
            let old = before_revocations(start, &pairs);
            let plain = quick(&st, &[], None);
            assert_eq!(plain.approvers, old, "round {round}");
            assert!(plain.disputed.is_empty());
            assert!(set.approvers.is_subset(&old));
            effective += usize::from(set.approvers != old);

            // Whatever is approved is approved in every way to read the revocations that does not
            // contradict itself, and what is not even disputed is approved in none.
            let mut readings = 0;
            for bits in 0..1_usize << revocations.len() {
                let applied: BTreeSet<usize> = (0..revocations.len())
                    .filter(|i| bits & (1 << i) != 0)
                    .collect();
                let (named, in_force) = rule(start, &edges, &hashed, &applied);
                if in_force != applied {
                    continue;
                }
                readings += 1;
                for k in keys.iter().map(fp) {
                    let approved =
                        named.contains(&k) && !applied.iter().any(|i| revocations[*i].revokes(&k));
                    assert!(approved || !set.is_approver(&k), "round {round}");
                    assert!(
                        !approved || set.is_approver(&k) || set.is_disputed(&k),
                        "round {round}"
                    );
                }
            }
            if set.disputed.is_empty() {
                assert!(readings <= 1 || set.in_force.len() < revocations.len());
            } else {
                disputes += 1;
            }
            contradictory += usize::from(readings != 1);

            // Neither the order nor statements of keys without approval matter. With signatures.
            if round % 20 == 0 {
                let mut mixed = st.clone();
                mixed.push(approve(&outsider, "s8", &keys[1], 20));
                mixed.push(approve(&outsider, "s1", &keys[1], 20));
                dice.shuffle(&mut mixed);
                let mut more = revocations.clone();
                more.push(revoke(&outsider, &keys[0], &[&keys[0], &keys[1]], &[]));
                dice.shuffle(&mut more);
                let again = eval_with(&mixed, &more, &[]);
                assert_eq!(again.approvers, set.approvers, "round {round}");
                assert_eq!(again.devices, set.devices, "round {round}");
                assert_eq!(again.disputed, set.disputed, "round {round}");
            }
            let mut shuffled = revocations.clone();
            dice.shuffle(&mut shuffled);
            dice.shuffle(&mut st[1..]);
            let again = quick(&st, &shuffled, None);
            assert_eq!(again.devices, set.devices, "round {round}");
            assert_eq!(again.disputed, set.disputed, "round {round}");

            // A pinned revocation always holds, also against all others.
            if !revocations.is_empty() {
                let i = dice.roll(revocations.len());
                let pin = &revocations[i];
                let set = quick(&st, &revocations, Some(i));
                for k in keys.iter().map(fp).filter(|k| pin.revokes(k)) {
                    assert!(
                        !set.is_approver(&k) && !set.is_disputed(&k),
                        "round {round}"
                    );
                }
                assert!(set.in_force().contains(pin));
            }
        }
        // The dice made interesting families.
        assert!(
            disputes > 20 && contradictory > 10 && effective > 100,
            "{disputes} {contradictory} {effective}"
        );
    }
}
