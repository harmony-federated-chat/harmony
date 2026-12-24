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

/// Approvals per actor a verifier evaluates at most (§7): more than fit into the 6 MiB a
/// provider takes.
pub const MAX_STATEMENTS: usize = 700;
/// Revocations per root that are kept at most (§7), not counting the first of each signer.
pub const MAX_REVOCATIONS: usize = 50;
/// Keys one revocation names at most.
pub const MAX_REVOKED: usize = 32;
/// Statements one revocation keeps at most.
pub const MAX_KEEP: usize = 500;
/// How far ahead of the reader's clock (ms) a statement may be dated.
pub const MAX_AHEAD_MS: u64 = 24 * 3600 * 1000;
/// Revocations by one signer that are kept at most, so that one stolen key does not use up all.
pub const MAX_PER_SIGNER: usize = 25;
/// Approvals that come with a revocation by message at most.
pub const MAX_CHAIN: usize = 32;
/// Served revocations whose signature a verifier checks at most.
const MAX_READ: usize = 500;
/// Most bytes of approvals that are kept of an actor. A provider serves at most 6 MiB since the
/// newest root (§7).
const MAX_KEPT_BYTES: usize = 8 * 1024 * 1024;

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

#[cfg(test)]
thread_local! {
    /// How often statements were hashed and evaluated, which is what costs time.
    static COUNTS: std::cell::Cell<(u32, u32)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(test)]
pub(crate) fn hashed() -> u32 {
    COUNTS.with(|c| c.get().0)
}

#[cfg(test)]
pub(crate) fn evaluated() -> u32 {
    COUNTS.with(|c| c.get().1)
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
    /// Reads the served list (§5.10.7). What it does not know is left out, and so are approvals
    /// above the limits: who is named only there is not approved. Revocations are all kept, since
    /// leaving one out would trust a revoked key ([`ApprovalSet::evaluate`]).
    #[must_use]
    pub fn from_items(items: &[serde_json::Value]) -> Self {
        let mut out = Self::default();
        let mut bytes = 0;
        for item in items {
            if item["context"] == CTX_REVOCATION {
                if let Ok(st) = Revocation::deserialize(item) {
                    out.revocations.push(st);
                }
            } else if out.approvals.len() < MAX_STATEMENTS
                && let Ok(st) = ApprovalStatement::deserialize(item)
                && bytes + item.to_string().len() <= MAX_KEPT_BYTES
            {
                bytes += item.to_string().len();
                out.approvals.push(st);
            }
        }
        out
    }

    /// How much room they take, about: what they are as JSON.
    #[must_use]
    pub fn size(&self) -> usize {
        let len = |v: serde_json::Result<Vec<u8>>| v.map_or(0, |v| v.len());
        (self.approvals.iter().map(|s| len(serde_json::to_vec(s))))
            .chain(self.revocations.iter().map(|s| len(serde_json::to_vec(s))))
            .sum()
    }

    /// Hashes them whole. A name or a signature alone does not say what a statement contains
    /// before that was checked.
    pub(crate) fn digest(&self, h: &mut Sha256) {
        #[cfg(test)]
        COUNTS.with(|c| c.set((c.get().0 + 1, c.get().1)));
        let mut put = |bytes: &[u8]| {
            h.update((bytes.len() as u64).to_be_bytes());
            h.update(bytes);
        };
        put(&(self.approvals.len() as u64).to_be_bytes());
        for st in &self.approvals {
            let ApprovalStatement {
                context,
                fid,
                kind,
                session_id,
                subject_key,
                signer,
                via,
                issued_at,
                signature,
            } = st;
            put(context.as_bytes());
            put(fid.as_bytes());
            put(&[*kind as u8, u8::from(session_id.is_some())]);
            put(session_id.as_deref().unwrap_or_default().as_bytes());
            put(subject_key.as_slice());
            put(signer.as_slice());
            put(via.as_bytes());
            put(&issued_at.to_be_bytes());
            put(signature.as_slice());
        }
        for st in &self.revocations {
            let Revocation {
                context,
                fid,
                root,
                revoked,
                keep,
                reason,
                signer,
                issued_at,
                signature,
            } = st;
            put(context.as_bytes());
            put(fid.as_bytes());
            put(root.as_slice());
            for list in [revoked, keep] {
                put(&(list.len() as u64).to_be_bytes());
                for k in list {
                    put(k.as_slice());
                }
            }
            put(reason.as_bytes());
            put(signer.as_slice());
            put(&issued_at.to_be_bytes());
            put(signature.as_slice());
        }
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.approvals.is_empty() && self.revocations.is_empty()
    }
}

/// A revocation that came by message (§4.6.5), with the approvals that lead from the root to its
/// signer, the root first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    /// The revocation.
    pub revocation: Revocation,
    /// How its signer was approved.
    pub approvals: Vec<ApprovalStatement>,
}

impl Claim {
    /// Checks what can be told without the actor's list: every approval is by the key the one
    /// before it names, from the root on, the last one names the signer, and all signatures hold.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Verification`] if anything is wrong.
    pub fn verify(&self, now: u64) -> Result<(), E2eeError> {
        let bad = |why: &str| E2eeError::Verification(why.to_owned());
        let usual = |fid: &str, at: u64| fid == self.revocation.fid && !too_far_ahead(at, now);
        if self.approvals.len() > MAX_CHAIN {
            return Err(bad("too many approvals"));
        }
        let mut signer: Option<VerifyingKey> = None;
        for st in &self.approvals {
            let subject = st.subject()?;
            let is_root = st.kind == ApprovalKind::Root;
            if !usual(&st.fid, st.issued_at) || is_root != signer.is_none() {
                return Err(bad("no chain of approvals"));
            }
            st.verify_by(signer.as_ref().unwrap_or(&subject))?;
            if is_root && subject.fingerprint() != self.revocation.root.as_slice() {
                return Err(bad("another root"));
            }
            signer = Some(subject);
        }
        if !usual(&self.revocation.fid, self.revocation.issued_at) {
            return Err(bad("wrong revocation"));
        }
        let signer = signer.ok_or_else(|| bad("no root"))?;
        self.revocation.verify_by(&signer)
    }
}

/// What whoever evaluates an actor's statements knows besides them.
#[derive(Debug, Clone, Copy, Default)]
pub struct View<'a> {
    /// The time (ms). What is dated [too far ahead](too_far_ahead) of it is ignored.
    pub now: u64,
    /// The root accepted last: its fingerprint and date.
    pub root: Option<([u8; 32], u64)>,
    /// The revocations accepted earlier ([`ApprovalSet::pins`]): they apply from the start,
    /// also if they are not served any more.
    pub pinned: &'a [Revocation],
    /// The signers who revoked more than was kept ([`ApprovalSet::overfull`]).
    pub overfull: &'a [B64],
    /// Revocations that came only by message.
    pub claims: &'a [Claim],
}

impl<'a> View<'a> {
    /// Who has seen nothing of the actor before.
    #[must_use]
    pub fn at(now: u64) -> Self {
        Self {
            now,
            ..Self::default()
        }
    }

    /// The same with revocations accepted earlier.
    #[must_use]
    pub const fn pinning(self, pinned: &'a [Revocation]) -> Self {
        Self { pinned, ..self }
    }
}

/// Whether `issued_at` is further ahead of the time `now` than a clock that is a little off
/// explains: more than 24 hours. A root dated years ahead would make every later one an older one.
#[must_use]
pub const fn too_far_ahead(issued_at: u64, now: u64) -> bool {
    issued_at > now.saturating_add(MAX_AHEAD_MS)
}

/// The approved keys of one actor, evaluated from its statements (§4.2.7).
#[derive(Debug, Clone)]
pub struct ApprovalSet {
    /// Fingerprint of the root key.
    pub root: [u8; 32],
    /// The date (ms) the root counts from: that of [`View::root`] if it is the same key.
    pub root_issued_at: u64,
    /// The root's session.
    pub root_session: String,
    approvers: BTreeSet<Hash>,
    devices: BTreeSet<(String, Hash)>,
    disputed: BTreeSet<Hash>,
    in_force: Vec<Revocation>,
    /// Those that are superfluous only because of one that is dated ahead.
    waiting: Vec<Revocation>,
    /// The hashes of all revocations surely in force, also of those not in `in_force`.
    applied: BTreeSet<Hash>,
    overfull: BTreeSet<Hash>,
    crowded: bool,
    /// The signer and the hash of every statement that surely counts, and fits.
    counting: Vec<(Hash, Hash)>,
    /// The same of the revocations that are superfluous only because of a later one: whoever
    /// ignores that one for its date needs them. Those of the latest first.
    spare: Vec<(Hash, Hash)>,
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
    /// It came only with a revocation by message: it says who that one's signer is, no more.
    told: bool,
}

/// Where a revocation comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Served,
    /// This device accepted it earlier.
    Pinned,
    /// It came only by message.
    Told,
}

/// A revocation of the same kind, or one this device pinned.
struct Revoking<'a> {
    st: &'a Revocation,
    signer: Hash,
    hash: Hash,
    source: Source,
    void_by: Vec<usize>,
}

impl<'a> Revoking<'a> {
    const fn new(st: &'a Revocation, signer: Hash, hash: Hash, source: Source) -> Self {
        Self {
            st,
            signer,
            hash,
            source,
            void_by: Vec::new(),
        }
    }
}

/// What did not fit.
#[derive(Default)]
struct Limits {
    /// More was served than is checked.
    unread: bool,
    overfull: BTreeSet<Hash>,
}

/// What counts if a certain set of revocations applies.
struct Outcome {
    /// The root and the keys that a counting approval names, revoked or not.
    named: BTreeSet<Hash>,
    approvals: BTreeSet<usize>,
    revocations: BTreeSet<usize>,
}

impl ApprovalSet {
    /// Evaluates the statements of `fid`, given what is known besides them. `None` if there is no
    /// valid root.
    ///
    /// The newest valid root is the start; the root key that `view` names keeps its date. An
    /// approval by an approved key approves its subject. Invalid statements, those of another
    /// actor, approvals older than the root and what is dated too far ahead are ignored.
    ///
    /// A revocation *in force* takes a key's approval away and makes void what the key signed,
    /// other revocations included, except what it lists in `keep`. Dates play no part, as the
    /// holder of a key writes any date. So whether a revocation is in force can depend on another
    /// one, and [`settle`] works out what is sure and what is only possible. Approved is what is
    /// sure. A key that is only possibly approved is [disputed](Self::is_disputed), such as those
    /// of two devices that revoke each other.
    ///
    /// A revocation that came by message ([`View::claims`]) is never in force. It makes disputed
    /// what it would take away, unless a served one takes the power of its signer.
    ///
    /// If more is in force than is kept ([`Self::overfull`], [`Self::is_crowded`]), or more is
    /// served than is checked, everybody is disputed: what is left out may be the revocation that counts.
    #[must_use]
    pub fn evaluate(fid: &str, statements: &Statements, view: &View<'_>) -> Option<Self> {
        #[cfg(test)]
        COUNTS.with(|c| c.set((c.get().0, c.get().1 + 1)));
        let usual =
            |st: &&ApprovalStatement| st.fid == fid && !too_far_ahead(st.issued_at, view.now);
        let approvals: Vec<_> = (statements.approvals.iter())
            .filter(usual)
            .take(MAX_STATEMENTS)
            .collect();
        let (root_st, root_key, since) = newest_root(&approvals, view.root)?;
        let root = root_key.fingerprint();
        // The signatures are checked here, once. Everything after it is about sets of hashes.
        let mut keys = BTreeMap::from([(root, root_key)]);
        let mut found = reachable(since, &mut keys, approvals);
        let (mut revocations, unread) = usable(fid, &root, &keys, &statements.revocations, view);
        for claim in view.claims {
            let more = claim.approvals.iter().filter(usual).collect();
            let more = reachable(since, &mut keys, more);
            found.extend(more.into_iter().map(|a| Approval { told: true, ..a }));
        }
        let told = (view.claims.iter())
            .filter_map(|c| candidate(fid, &root, &c.revocation, view.now))
            .filter(|(signer, st)| keys.get(signer).is_some_and(|k| st.verify_by(k).is_ok()));
        for (signer, st) in told {
            let known = |r: &Revoking<'_>| r.st.hash().ok() == st.hash().ok();
            if let Ok(hash) = st.hash()
                && !revocations.iter().any(known)
            {
                revocations.push(Revoking::new(st, signer, hash, Source::Told));
            }
        }
        let limits = Limits {
            unread,
            // Like the pinned ones they are of one root.
            overfull: (view.overfull.iter())
                .filter(|_| view.root.is_some_and(|(known, _)| known == root))
                .filter_map(|k| k.as_slice().try_into().ok())
                .collect(),
        };
        Some(Self::combine(
            (root_st, root, since),
            found,
            revocations,
            limits,
            view.now,
        ))
    }

    /// What follows from checked statements. The root comes with its key and the date it counts
    /// from.
    fn combine(
        (root_st, root, since): (&ApprovalStatement, Hash, u64),
        mut approvals: Vec<Approval<'_>>,
        mut revocations: Vec<Revoking<'_>>,
        limits: Limits,
        now: u64,
    ) -> Self {
        mark_void(&mut approvals, &mut revocations);
        let (sure, possible) = settle(root, &approvals, &revocations);
        let revoked =
            |by: &BTreeSet<usize>, key: &Hash| by.iter().any(|i| revocations[*i].st.revokes(key));

        // What came by message counts if its signer has a chain and no sure revocation is
        // against it, and then as if it were possible.
        let mut against = possible.revocations.clone();
        against.extend(
            (outcome(root, &approvals, &revocations, &sure.revocations, true).revocations)
                .into_iter()
                .filter(|i| revocations[*i].source == Source::Told),
        );
        let left = outcome(root, &approvals, &revocations, &against, false);

        let replaced = superseded(&approvals, &revocations, &sure.revocations, u64::MAX);
        let (in_force, excess) = kept(&revocations, &sure.revocations, &replaced);
        let by_now = superseded(&approvals, &revocations, &sure.revocations, now);
        let (waiting, crowded) = waiting(&revocations, &replaced, &by_now);
        let mut overfull = limits.overfull;
        overfull.retain(|k| !is_settled(k, &approvals, &revocations, &in_force, &possible));
        overfull.extend(excess);

        let mut approvers = BTreeSet::new();
        if overfull.is_empty() && !crowded && !limits.unread {
            approvers = (left.named.iter())
                .filter(|key| !revoked(&against, key))
                .copied()
                .collect();
        }
        let disputed = (possible.named.iter())
            .filter(|key| !revoked(&sure.revocations, key) && !approvers.contains(*key))
            .copied()
            .collect();
        let root_session = root_st.session_id.clone().unwrap_or_default();
        let devices = std::iter::once((root_session.clone(), root))
            .chain(left.approvals.iter().filter_map(|i| {
                let a = &approvals[*i];
                Some((a.session?.to_owned(), a.subject))
            }))
            .filter(|(_, key)| approvers.contains(key))
            .collect();
        let counting = (sure.approvals.iter())
            .map(|i| (approvals[*i].signer, approvals[*i].hash))
            .chain((in_force.iter()).map(|i| (revocations[*i].signer, revocations[*i].hash)))
            .collect();
        let whenever = superseded(&approvals, &revocations, &sure.revocations, 0);
        let mut spare: Vec<(usize, usize)> = (replaced.iter())
            .filter(|(earlier, _)| !whenever.contains_key(earlier))
            .map(|(earlier, later)| (*earlier, *later))
            .collect();
        spare.sort_by_key(|(earlier, later)| {
            let at = |i: &usize| revocations[*i].st.issued_at;
            std::cmp::Reverse((at(later), at(earlier), revocations[*earlier].hash))
        });
        Self {
            root,
            root_issued_at: since,
            root_session,
            approvers,
            devices,
            disputed,
            in_force: (in_force.iter())
                .map(|i| revocations[*i].st.clone())
                .collect(),
            waiting: (waiting.iter())
                .map(|i| revocations[*i].st.clone())
                .collect(),
            applied: (sure.revocations.iter())
                .map(|i| revocations[*i].hash)
                .collect(),
            overfull,
            crowded,
            counting,
            spare: (spare.iter())
                .map(|(i, _)| (revocations[*i].signer, revocations[*i].hash))
                .collect(),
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

    /// The keys the actor's devices contradict each other about.
    #[must_use]
    pub const fn disputed(&self) -> &BTreeSet<[u8; 32]> {
        &self.disputed
    }

    /// Whether the actor's devices contradict each other about any key.
    #[must_use]
    pub fn has_disputes(&self) -> bool {
        !self.disputed.is_empty()
    }

    /// The revocations that are surely in force, without the [`superseded`] ones and as far as
    /// they are kept: at most [`MAX_PER_SIGNER`] of a signer, and [`MAX_REVOCATIONS`] besides the
    /// first of each.
    #[must_use]
    pub fn in_force(&self) -> &[Revocation] {
        &self.in_force
    }

    /// What a device pins: [`Self::in_force`], and what is superfluous only because of one that
    /// is dated after the reader's clock. If the clock goes back, that one can be [too far
    /// ahead](too_far_ahead), and the earlier one must still be there. At most
    /// [`MAX_REVOCATIONS`] of a signer wait like that; with more it is [overfull](Self::overfull).
    #[must_use]
    pub fn pins(&self) -> Vec<Revocation> {
        self.in_force.iter().chain(&self.waiting).cloned().collect()
    }

    /// The signers of revocations that did not fit, now or earlier ([`View::overfull`]). While
    /// there are any, every key is disputed: which one is left out must not be up to the server.
    /// It ends with another root, or once the signer is revoked and nothing it signed is kept that
    /// is not known here.
    #[must_use]
    pub const fn overfull(&self) -> &BTreeSet<[u8; 32]> {
        &self.overfull
    }

    /// Whether everybody is disputed because a signer has too many revocations that wait for the
    /// date of another one. That is up to the clock and ends by itself, so it is not remembered.
    #[must_use]
    pub const fn is_crowded(&self) -> bool {
        self.crowded
    }

    /// The revocation in force that names this key.
    #[must_use]
    pub fn revoked_by(&self, fingerprint: &[u8; 32]) -> Option<&Revocation> {
        self.in_force.iter().find(|r| r.revokes(fingerprint))
    }

    /// Whether `r` is surely in force, also if a later one says the same and more, so that
    /// [`Self::in_force`] does not have it any more.
    #[must_use]
    pub fn applies(&self, r: &Revocation) -> bool {
        r.hash().is_ok_and(|h| self.applied.contains(&h))
    }

    /// The hashes of the counting statements that `keys` signed: what a revocation of these keys
    /// must list in `keep` if everything they did so far is to stay.
    #[must_use]
    pub fn statements_by(&self, keys: &[[u8; 32]]) -> Vec<[u8; 32]> {
        (self.counting.iter())
            .filter(|(signer, _)| keys.contains(signer))
            .map(|(_, hash)| *hash)
            .collect()
    }

    /// [`Self::statements_by`], and as far as they fit the revocations by `keys` that are
    /// superfluous because of one with a later date. Somebody whose clock is behind may ignore
    /// that one, and the earlier one must not be void then.
    #[must_use]
    pub fn keep_for(&self, keys: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let mut keep = self.statements_by(keys);
        let room = MAX_KEEP.saturating_sub(keep.len());
        let spare = self.spare.iter().filter(|(by, _)| keys.contains(by));
        keep.extend(spare.map(|(_, hash)| *hash).take(room));
        keep
    }
}

impl ApprovalSet {
    /// The approvals in `statements` that surely count.
    pub(crate) fn counted<'a>(
        &'a self,
        statements: &'a Statements,
    ) -> impl Iterator<Item = &'a ApprovalStatement> {
        (statements.approvals.iter())
            .filter(|s| s.kind != ApprovalKind::Root)
            .filter(|s| {
                s.hash()
                    .is_ok_and(|h| self.counting.iter().any(|(_, c)| *c == h))
            })
    }

    /// The keys of the approved vault approvers.
    #[must_use]
    pub fn vault_keys(&self, statements: &Statements) -> BTreeSet<[u8; 32]> {
        (self.counted(statements))
            .filter(|s| s.kind == ApprovalKind::Vault)
            .filter_map(|s| Some(s.subject().ok()?.fingerprint()))
            .filter(|k| self.is_approver(k))
            .collect()
    }

    /// The counting approvals that `keys` signed, and those by whom they approved, and so on.
    #[must_use]
    pub fn approved_through<'a>(
        &'a self,
        statements: &'a Statements,
        keys: &BTreeSet<[u8; 32]>,
    ) -> Vec<&'a ApprovalStatement> {
        let mut signers = keys.clone();
        let mut pending: Vec<_> = self.counted(statements).collect();
        let mut out = Vec::new();
        loop {
            let before = pending.len();
            pending.retain(|st| {
                if !signers.iter().any(|k| st.signer.as_slice() == k) {
                    return true;
                }
                if let Ok(subject) = st.subject() {
                    signers.insert(subject.fingerprint());
                    out.push(*st);
                }
                false
            });
            if pending.len() == before {
                return out;
            }
        }
    }

    /// The approvals that lead from the root to `key`, the root first: what a [`Claim`] of that
    /// signer carries. `None` if there are none, or more than fit.
    #[must_use]
    pub fn chain_to(
        &self,
        statements: &Statements,
        key: &[u8; 32],
    ) -> Option<Vec<ApprovalStatement>> {
        let root = (statements.approvals.iter())
            .filter(|s| s.kind == ApprovalKind::Root && s.signer.as_slice() == self.root)
            .find(|s| s.subject().is_ok_and(|k| s.verify_by(&k).is_ok()))?;
        // The shortest way, from the root on: who approved whom first.
        let mut by: BTreeMap<Hash, &ApprovalStatement> = BTreeMap::new();
        let mut reached = vec![self.root];
        let mut next = 0;
        while let Some(signer) = reached.get(next).copied() {
            next += 1;
            for st in self
                .counted(statements)
                .filter(|s| s.signer.as_slice() == signer)
            {
                let subject = st.subject().ok()?.fingerprint();
                if !reached.contains(&subject) {
                    by.insert(subject, st);
                    reached.push(subject);
                }
            }
        }
        let mut chain = Vec::new();
        let mut at = *key;
        while at != self.root {
            let st = by.get(&at)?;
            chain.push((*st).clone());
            at = st.signer.as_slice().try_into().ok()?;
        }
        chain.push(root.clone());
        chain.reverse();
        (chain.len() <= MAX_CHAIN).then_some(chain)
    }
}

/// The valid root with the greatest date, the larger fingerprint if two have the same; with its key
/// and the date it counts from. The key of the known root cannot date itself anew: that would drop
/// every approval made since, without anybody being told.
fn newest_root<'a>(
    approvals: &[&'a ApprovalStatement],
    known: Option<(Hash, u64)>,
) -> Option<(&'a ApprovalStatement, VerifyingKey, u64)> {
    (approvals.iter())
        .filter(|s| s.kind == ApprovalKind::Root)
        .filter_map(|st| {
            let key = st.subject().ok()?;
            st.verify_by(&key).ok()?;
            let since = known
                .filter(|(root, _)| *root == key.fingerprint())
                .map_or(st.issued_at, |(_, at)| at);
            Some((*st, key, since))
        })
        .max_by_key(|(st, key, since)| {
            let same = st.issued_at == *since;
            (*since, key.fingerprint(), same, &st.session_id)
        })
}

/// The date and the key of the root that whoever sees these statements for the first time takes.
#[must_use]
pub fn last_root(fid: &str, statements: &Statements, now: u64) -> Option<([u8; 32], u64)> {
    let set = ApprovalSet::evaluate(fid, statements, &View::at(now))?;
    Some((set.root, set.root_issued_at))
}

/// The approvals with a chain of valid signatures from `keys`, which gains the keys on it. This is
/// what would count without revocations; with them it can only be less.
fn reachable<'a>(
    since: u64,
    keys: &mut BTreeMap<Hash, VerifyingKey>,
    approvals: Vec<&'a ApprovalStatement>,
) -> Vec<Approval<'a>> {
    let mut found = Vec::new();
    let mut pending = approvals;
    pending.retain(|s| s.kind != ApprovalKind::Root && s.issued_at >= since);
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
                    told: false,
                });
                keys.insert(subject.fingerprint(), subject);
            }
            false
        });
        if pending.len() == before {
            return found;
        }
    }
}

/// A revocation of this root by its shape, with its signer.
fn candidate<'a>(
    fid: &str,
    root: &Hash,
    st: &'a Revocation,
    now: u64,
) -> Option<(Hash, &'a Revocation)> {
    let usual = st.fid == fid
        && st.root.as_slice() == root
        && !too_far_ahead(st.issued_at, now)
        && st.well_formed();
    if !usual {
        return None;
    }
    Some((Hash::try_from(st.signer.as_slice()).ok()?, st))
}

/// The revocations of this root that can be in force: the pinned ones, which were checked when
/// they were pinned, and those with a valid signature by one of `keys`; and whether there were
/// more than are checked. A signer's first one is checked before the second of another, so that
/// nobody can push out those of others.
fn usable<'a>(
    fid: &str,
    root: &Hash,
    keys: &BTreeMap<Hash, VerifyingKey>,
    served: &'a [Revocation],
    view: &View<'a>,
) -> (Vec<Revoking<'a>>, bool) {
    let mut seen = BTreeSet::new();
    let mut out: Vec<_> = (view.pinned.iter())
        .filter_map(|st| candidate(fid, root, st, view.now))
        .filter_map(|(signer, st)| Some(Revoking::new(st, signer, st.hash().ok()?, Source::Pinned)))
        .filter(|r| seen.insert(r.hash))
        .collect();
    let mut by_signer: BTreeMap<Hash, usize> = BTreeMap::new();
    let mut copies = BTreeSet::new();
    let mut check: Vec<_> = (served.iter())
        .filter_map(|st| candidate(fid, root, st, view.now))
        .filter_map(|(signer, st)| {
            let hash = st.hash().ok()?;
            let new = keys.contains_key(&signer)
                && !seen.contains(&hash)
                && copies.insert((hash, st.signature.as_slice()));
            if !new {
                return None;
            }
            let nth = by_signer.entry(signer).or_default();
            *nth += 1;
            Some((*nth, signer, hash, st))
        })
        .collect();
    check.sort_by_key(|(nth, ..)| *nth);
    let unread = check.len() > MAX_READ;
    for (_, signer, hash, st) in check.into_iter().take(MAX_READ) {
        let valid = keys.get(&signer).is_some_and(|k| st.verify_by(k).is_ok());
        if valid && seen.insert(hash) {
            out.push(Revoking::new(st, signer, hash, Source::Served));
        }
    }
    (out, unread)
}

/// The revocations in force that another one in force makes superfluous, each with that one, which
/// is not superfluous itself. It is by the same signer, revokes at least the same keys, and keeps
/// nothing that they signed and the earlier one does not keep. So as long as it applies, the
/// earlier one changes nothing. A kept hash of an unknown statement may be one of those keys'.
///
/// It is dated neither after `now` nor after the earlier one, or it could be ignored for its date
/// while the earlier one is not. `u64::MAX` leaves that out.
fn superseded(
    approvals: &[Approval<'_>],
    revocations: &[Revoking<'_>],
    sure: &BTreeSet<usize>,
    now: u64,
) -> BTreeMap<usize, usize> {
    let signers: BTreeMap<&[u8], &Hash> = (approvals.iter().map(|a| (&a.hash[..], &a.signer)))
        .chain(revocations.iter().map(|r| (&r.hash[..], &r.signer)))
        .collect();
    let says_all = |later: usize, earlier: usize| {
        let (later, earlier) = (&revocations[later], &revocations[earlier]);
        later.signer == earlier.signer
            && later.st.issued_at <= now.max(earlier.st.issued_at)
            && (earlier.st.revoked.iter()).all(|k| later.st.revoked.contains(k))
            && (later.st.keep.iter()).all(|h| {
                (signers.get(h.as_slice())).is_some_and(|by| !earlier.st.revokes(by))
                    || earlier.st.keep.contains(h)
            })
    };
    // Of two that say the same the known one stays.
    let rank = |i: usize| (revocations[i].source == Source::Pinned, revocations[i].hash);
    let better =
        |a: usize, b: usize| a != b && says_all(a, b) && (rank(a) > rank(b) || !says_all(b, a));
    let mut by: BTreeMap<usize, usize> = BTreeMap::new();
    for i in sure {
        // Whatever is better than a better one is better, too: this ends at the best.
        let mut best = *i;
        while let Some(next) = sure.iter().find(|other| better(**other, best)) {
            best = *next;
        }
        if best != *i {
            by.insert(*i, best);
        }
    }
    by
}

/// Which of the revocations in force are kept, and the signers of the others. Those kept before
/// stay, or what `replaced` them takes their place. Of the new ones the first of each signer comes
/// first: a stolen key that signs many, or approves others that do, cannot keep out the first one
/// of another device.
fn kept(
    revocations: &[Revoking<'_>],
    sure: &BTreeSet<usize>,
    replaced: &BTreeMap<usize, usize>,
) -> (Vec<usize>, BTreeSet<Hash>) {
    let pinned = |i: &usize| revocations[*i].source == Source::Pinned;
    let heirs: BTreeSet<usize> = (replaced.iter())
        .filter(|(earlier, _)| pinned(earlier))
        .map(|(_, later)| *later)
        .collect();
    let mut count: BTreeMap<Hash, usize> = BTreeMap::new();
    let (mut kept, new): (Vec<usize>, Vec<usize>) = (sure.iter())
        .filter(|i| !replaced.contains_key(i))
        .partition(|i| pinned(i) || heirs.contains(i));
    for i in &kept {
        *count.entry(revocations[*i].signer).or_default() += 1;
    }
    let (first, more): (Vec<usize>, Vec<usize>) = {
        let mut signers: BTreeSet<Hash> = count.keys().copied().collect();
        (new.into_iter()).partition(|i| signers.insert(revocations[*i].signer))
    };
    let mut further: usize = count.values().map(|n| n - 1).sum();
    let mut excess = BTreeSet::new();
    for i in first {
        if count.len() > MAX_STATEMENTS {
            excess.insert(revocations[i].signer);
        } else {
            count.insert(revocations[i].signer, 1);
            kept.push(i);
        }
    }
    for i in more {
        let signer = revocations[i].signer;
        match count.get_mut(&signer) {
            Some(n) if *n < MAX_PER_SIGNER && further < MAX_REVOCATIONS => {
                *n += 1;
                further += 1;
                kept.push(i);
            }
            _ => {
                excess.insert(signer);
            }
        }
    }
    (kept, excess)
}

/// The revocations that are `replaced`, but not `by_now`, and whether a signer has too many. They
/// count for no other limit, as they say nothing more. Those known before stay, however many: what
/// they say must not be lost when the clock goes back.
fn waiting(
    revocations: &[Revoking<'_>],
    replaced: &BTreeMap<usize, usize>,
    by_now: &BTreeMap<usize, usize>,
) -> (Vec<usize>, bool) {
    let mut all: Vec<usize> = (replaced.keys().copied())
        .filter(|i| !by_now.contains_key(i))
        .collect();
    all.sort_by_key(|i| {
        let r = &revocations[*i];
        (r.source != Source::Pinned, r.st.issued_at, r.hash)
    });
    let mut count: BTreeMap<Hash, usize> = BTreeMap::new();
    all.retain(|i| {
        let n = count.entry(revocations[*i].signer).or_default();
        *n += 1;
        *n <= MAX_REVOCATIONS || (revocations[*i].source == Source::Pinned && *n <= MAX_READ)
    });
    let crowded = count.values().any(|n| *n > MAX_REVOCATIONS);
    (all, crowded)
}

/// Whether what `signer` signed beyond the limit counts for nothing by now: a kept revocation takes
/// its power and keeps nothing that is not known here, or its approval is served and void.
fn is_settled(
    signer: &Hash,
    approvals: &[Approval<'_>],
    revocations: &[Revoking<'_>],
    kept: &[usize],
    possible: &Outcome,
) -> bool {
    let known: BTreeSet<&[u8]> = (approvals.iter().filter(|a| !a.told))
        .map(|a| &a.hash[..])
        .chain((revocations.iter().filter(|r| r.source != Source::Told)).map(|r| &r.hash[..]))
        .collect();
    kept.iter().any(|i| {
        let st = revocations[*i].st;
        st.revokes(signer) && st.keep.iter().all(|h| known.contains(h.as_slice()))
    }) || (!possible.named.contains(signer)
        && approvals.iter().any(|a| !a.told && a.subject == *signer))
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
        .filter(|(_, r)| r.source == Source::Pinned)
        .map(|(i, _)| i)
        .collect();
    loop {
        let possible = outcome(root, approvals, revocations, &surely, false);
        let sure = outcome(root, approvals, revocations, &possible.revocations, false);
        if sure.revocations == surely {
            return (sure, possible);
        }
        surely = sure.revocations;
    }
}

/// What counts if exactly the revocations in `applied` apply: every statement on a chain from the
/// root that none of them makes void. A pinned revocation always counts, and what came only by
/// message counts with `told`.
fn outcome(
    root: Hash,
    approvals: &[Approval<'_>],
    revocations: &[Revoking<'_>],
    applied: &BTreeSet<usize>,
    told: bool,
) -> Outcome {
    let stands = |void_by: &[usize]| !void_by.iter().any(|i| applied.contains(i));
    let mut named = BTreeSet::from([root]);
    let mut counting = BTreeSet::new();
    let mut todo = vec![root];
    while let Some(signer) = todo.pop() {
        for (i, a) in approvals.iter().enumerate() {
            if a.signer == signer && (told || !a.told) && stands(&a.void_by) {
                counting.insert(i);
                if named.insert(a.subject) {
                    todo.push(a.subject);
                }
            }
        }
    }
    let revocations = (revocations.iter().enumerate())
        .filter(|(_, r)| match r.source {
            Source::Pinned => true,
            Source::Told if !told => false,
            Source::Served | Source::Told => named.contains(&r.signer) && stands(&r.void_by),
        })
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
    const NOW: u64 = 1000;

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
        ApprovalSet::evaluate(FID, &approvals.to_vec().into(), &View::at(NOW))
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
        ApprovalSet::evaluate(FID, &st, &View::at(NOW).pinning(pinned)).unwrap()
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
    fn everything_a_provider_serves_is_evaluated() {
        const SERVED: usize = 6 * 1024 * 1024;
        let (a, b) = (key(1), key(2));
        let mut least = approve(&a, "", &b, 0);
        (least.fid, least.via) = (String::new(), String::new());
        let len = |st: &ApprovalStatement| serde_json::to_vec(st).unwrap().len();
        assert!(MAX_STATEMENTS * len(&least) >= SERVED);
        // As many ordinary ones as a provider takes, the root on top.
        let n = SERVED / len(&approve(&a, "s000", &b, 20));
        let mut items = vec![serde_json::to_value(root(&a, "s1", 10)).unwrap()];
        for i in 0..n {
            let st = approve(&a, &format!("s{:03}", i + 2), &b, 20);
            items.push(serde_json::to_value(st).unwrap());
        }
        let statements = Statements::from_items(&items);
        assert_eq!(statements.approvals.len(), n + 1);
        let start = std::time::Instant::now();
        let set = ApprovalSet::evaluate(FID, &statements, &View::at(NOW)).unwrap();
        eprintln!("{} approvals evaluated in {:?}", n + 1, start.elapsed());
        assert!(set.has_session(&format!("s{:03}", n + 1)));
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
        quick_pinning(st, served, pin.map_or(&[], |i| &served[i..=i]), u64::MAX)
    }

    /// The same with any revocations pinned, served or not.
    fn quick_pinning(
        st: &[ApprovalStatement],
        served: &[Revocation],
        pinned: &[Revocation],
        now: u64,
    ) -> ApprovalSet {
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
                told: false,
            })
            .collect();
        let others = served.iter().filter(|r| !pinned.contains(r));
        let revocations = (pinned.iter().map(|r| (r, Source::Pinned)))
            .chain(others.map(|r| (r, Source::Served)))
            .map(|(r, source)| Revoking::new(r, hash(&r.signer), r.hash().unwrap(), source))
            .collect();
        let root = (&st[0], hash(&st[0].signer), st[0].issued_at);
        ApprovalSet::combine(root, approvals, revocations, Limits::default(), now)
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
                let by = |r: &Revocation| {
                    r.signer == pin.signer && pin.revoked.iter().all(|k| r.revoked.contains(k))
                };
                assert!(set.in_force().iter().any(by), "round {round}");
            }
        }
        // The dice made interesting families.
        assert!(
            disputes > 20 && contradictory > 10 && effective > 100,
            "{disputes} {contradictory} {effective}"
        );
    }

    // ----- limits, dates and claims -----

    /// `n` revocations by `by`, each of another key that nobody knows.
    fn worthless(by: &SigningKey, root: &SigningKey, n: u8) -> Vec<Revocation> {
        (0..n)
            .map(|i| Revocation::sign(by, FID, &fp(root), &[[i; 32]], &[], "lost", 40).unwrap())
            .collect()
    }

    fn overfull(set: &ApprovalSet) -> Vec<B64> {
        set.overfull().iter().map(|k| B64(k.to_vec())).collect()
    }

    /// What a device that accepted `before` makes of these statements.
    fn eval_after(
        before: &ApprovalSet,
        approvals: &[ApprovalStatement],
        revocations: &[Revocation],
    ) -> ApprovalSet {
        eval_later(before, approvals, revocations, NOW)
    }

    /// The same at another time.
    fn eval_later(
        before: &ApprovalSet,
        approvals: &[ApprovalStatement],
        revocations: &[Revocation],
        now: u64,
    ) -> ApprovalSet {
        let st = Statements {
            approvals: approvals.to_vec(),
            revocations: revocations.to_vec(),
        };
        let view = View {
            root: Some((before.root, before.root_issued_at)),
            pinned: &before.pins(),
            overfull: &overfull(before),
            ..View::at(now)
        };
        ApprovalSet::evaluate(FID, &st, &view).unwrap()
    }

    #[test]
    fn a_revocation_behind_many_by_the_revoked_key_applies() {
        let (a, _, c, st) = family();
        let real = revoke(&a, &a, &[&c], &[]);
        let mut served = worthless(&c, &a, 60);
        served.push(real.clone());
        let set = eval_with(&st, &served, &[]);
        assert_eq!(set.in_force(), [real]);
        assert!(set.has_session("s1") && set.has_session("s2") && !set.has_session("s3"));
        assert!(!set.has_disputes());
    }

    #[test]
    fn more_than_fits_is_disputed_and_never_ignored() {
        let (a, _, c, st) = family();
        // The thief with `c`, before `a` notices.
        let many = worthless(&c, &a, 60);
        let full = eval_with(&st, &many, &[]);
        assert!(full.sessions().is_empty() && full.is_disputed(&fp(&a)));
        assert_eq!(full.in_force().len(), MAX_PER_SIGNER);
        // It stays so when they are not served any more.
        let still = eval_after(&full, &st, &[]);
        assert!(still.sessions().is_empty() && still.has_disputes());
        // The own revocation of `a` still fits, and settles it: the rest was void.
        let real = revoke(&a, &a, &[&c], &[]);
        let mut served = many.clone();
        served.push(real.clone());
        for served in [&served[..], std::slice::from_ref(&real)] {
            let set = eval_after(&still, &st, served);
            assert!(!set.has_disputes() && set.overfull().is_empty());
            assert!(set.has_session("s1") && set.has_session("s2") && !set.has_session("s3"));
            assert!(set.in_force().contains(&real));
            // Also when the server drops it again.
            let later = eval_after(&set, &st, &[]);
            assert!(later.has_session("s1") && !later.has_session("s3"));
        }
        // One that may keep something this device did not get settles nothing.
        let real = revoke(&a, &a, &[&c], &[[9; 32]]);
        assert!(eval_after(&still, &st, &[real]).has_disputes());
        // A fresh start does.
        let n = key(5);
        let mut fresh = st.clone();
        fresh.push(root(&n, "s5", 100));
        let set = eval_after(&still, &fresh, &many);
        assert!(!set.has_disputes() && set.has_session("s5"));
    }

    #[test]
    fn the_first_revocation_of_everybody_fits() {
        let (a, _, c, mut st) = family();
        // The thief approves many keys that revoke in turn.
        let mut served = worthless(&c, &a, 25);
        for n in 10..90 {
            let k = key(n);
            st.push(approve(&c, &format!("x{n}"), &k, 30));
            served.extend(worthless(&k, &a, 3));
        }
        let full = eval_with(&st, &served, &[]);
        assert!(full.sessions().is_empty() && full.has_disputes());
        let real = revoke(&a, &a, &[&c], &[]);
        served.push(real.clone());
        for served in [&served[..], std::slice::from_ref(&real)] {
            let set = eval_after(&full, &st, served);
            assert!(set.in_force().contains(&real), "it is kept");
            let left: Vec<_> = set.sessions().into_iter().collect();
            assert_eq!(left, ["s1", "s2"]);
            assert!(!set.has_disputes());
        }
    }

    #[test]
    fn more_than_can_be_checked_is_disputed_as_long_as_it_is_served() {
        let (a, _, c, st) = family();
        let mut junk = Vec::new();
        for i in 0..MAX_READ + 5 {
            let mut r = revoke(&a, &a, &[&c], &[]);
            r.issued_at = 100 + i as u64;
            junk.push(r);
        }
        let set = eval_with(&st, &junk, &[]);
        assert!(set.sessions().is_empty() && set.has_disputes());
        // It takes no key to write that, so nothing is left of it.
        assert!(set.overfull().is_empty() && set.in_force().is_empty());
        assert_eq!(eval_after(&set, &st, &[]).sessions().len(), 3);
    }

    #[test]
    fn what_is_dated_far_ahead_is_ignored() {
        let (a, b, c, mut st) = family();
        let limit = NOW + MAX_AHEAD_MS;
        let mut late = revoke(&a, &a, &[&b], &[]);
        late = Revocation::sign(&a, FID, &fp(&a), &[fp(&b)], &[], &late.reason, limit + 1).unwrap();
        st.push(root(&key(5), "s5", (1 << 53) - 1));
        st.push(root(&key(6), "s6", limit + 1));
        st.push(approve(&a, "s7", &key(7), limit + 1));
        st.push(approve(&a, "s8", &key(8), limit));
        let set = eval_with(&st, &[late], &[]);
        assert_eq!(set.root, fp(&a));
        assert!(set.has_session("s2") && set.has_session("s8") && !set.has_session("s7"));
        assert!(set.is_device_approved("s3", &c.verifying_key()));
        assert!(eval(&st[3..5]).is_none());
        // A clock that is a little off is no reason.
        st.push(root(&key(9), "s9", limit));
        assert_eq!(eval(&st).unwrap().root, fp(&key(9)));
    }

    #[test]
    fn the_root_key_does_not_date_itself_anew() {
        let (a, _, _, mut st) = family();
        let known = eval(&st).unwrap();
        st.push(root(&a, "s1", 100));
        let set = eval_after(&known, &st, &[]);
        assert_eq!((set.root_issued_at, set.sessions().len()), (10, 3));
        // Also if only the later one is served.
        assert_eq!(eval_after(&known, &st[1..], &[]).sessions().len(), 3);
        // Another key with a later date than the known one starts fresh all the same.
        st.push(root(&key(5), "s5", 50));
        assert_eq!(eval_after(&known, &st, &[]).root, fp(&key(5)));
    }

    #[test]
    #[allow(clippy::many_single_char_names)]
    fn a_claim_makes_doubtful_what_it_would_take_and_is_never_in_force() {
        let (a, b, c, mut st) = family();
        st.push(approve(&b, "s4", &key(4), 22));
        let with = |served: &[Revocation], claims: &[Claim]| {
            let statements = Statements {
                approvals: st.clone(),
                revocations: served.to_vec(),
            };
            let view = View {
                claims,
                ..View::at(NOW)
            };
            ApprovalSet::evaluate(FID, &statements, &view).unwrap()
        };
        let claim = |revocation: Revocation, approvals: &[ApprovalStatement]| Claim {
            revocation,
            approvals: approvals.to_vec(),
        };
        let by_a = claim(revoke(&a, &a, &[&b], &[]), &st[..1]);
        let set = with(&[], std::slice::from_ref(&by_a));
        assert!(set.is_disputed(&fp(&b)) && set.is_disputed(&fp(&key(4))));
        assert!(set.has_session("s1") && set.has_session("s3"));
        assert_eq!(set.in_force(), []);
        // What is served goes before it: `b` was revoked, so it has no say.
        let by_b = claim(revoke(&b, &a, &[&a, &c], &[]), &st[..2]);
        let served = [by_a.revocation.clone()];
        for claims in [&[by_b.clone(), by_a.clone()][..], &[by_a, by_b.clone()]] {
            let set = with(&served, claims);
            assert!(set.has_session("s1") && set.has_session("s3") && !set.has_disputes());
            assert_eq!(set.in_force(), served);
        }
        // Its signer counts by the approvals that came with it, and those approve nobody.
        let (x, y) = (key(7), key(8));
        let vouched = [
            st[0].clone(),
            st[1].clone(),
            approve(&b, "s7", &x, 23),
            approve(&x, "s8", &y, 24),
        ];
        let by_y = claim(revoke(&y, &a, &[&c], &[]), &vouched);
        let set = with(&[], std::slice::from_ref(&by_y));
        assert!(set.is_disputed(&fp(&c)) && !set.has_session("s7") && !set.is_disputed(&fp(&x)));
        // Without a chain it is nothing.
        let alone = claim(by_y.revocation, &vouched[..2]);
        assert!(!with(&[], &[alone]).has_disputes());
        let stranger = claim(revoke(&x, &a, &[&c], &[]), &[root(&x, "s7", 5)]);
        assert!(!with(&[], &[stranger]).has_disputes());
    }

    // ----- revocations that say what an earlier one said -----

    fn revoke_at(
        by: &SigningKey,
        root: &SigningKey,
        revoked: &[Fp],
        keep: &[Fp],
        at: u64,
    ) -> Revocation {
        Revocation::sign(by, FID, &fp(root), revoked, keep, "signed_out", at).unwrap()
    }

    #[test]
    fn one_device_can_revoke_for_years_if_it_names_the_earlier_keys_again() {
        let (a, _, _, mut st) = family();
        let devices: Vec<SigningKey> = (10..45).map(key).collect();
        let mut served = Vec::new();
        let mut before = eval(&st).unwrap();
        for (n, k) in devices.iter().enumerate() {
            st.push(approve(&a, &format!("x{n}"), k, 30));
            // Up to 32 fit; from there on it starts again.
            let from = n / MAX_REVOKED * MAX_REVOKED;
            let named: Vec<Fp> = devices[from..=n].iter().map(fp).collect();
            served.push(revoke_at(&a, &a, &named, &[], 40 + n as u64));
            before = eval_after(&before, &st, &served);
            let first = eval_with(&st, &served, &[]);
            for set in [&before, &first] {
                assert!(!set.has_disputes(), "{n}");
                assert_eq!(set.in_force().len(), 1 + n / MAX_REVOKED, "{n}");
                assert_eq!(set.sessions().len(), 3, "{n}");
            }
        }
        // It holds without being served, also what only the first ones said.
        let set = eval_after(&before, &st, &[]);
        assert_eq!(set.sessions().len(), 3);
    }

    #[test]
    fn a_family_at_the_limit_recovers_with_the_next_revocation() {
        let (a, _, _, mut st) = family();
        let devices: Vec<SigningKey> = (10..).map(key).take(MAX_PER_SIGNER + 1).collect();
        for (n, k) in devices.iter().enumerate() {
            st.push(approve(&a, &format!("x{n}"), k, 30));
        }
        let mut served: Vec<_> = (devices[..MAX_PER_SIGNER].iter())
            .map(|k| revoke(&a, &a, &[k], &[]))
            .collect();
        let full = eval_with(&st, &served, &[]);
        assert_eq!(full.in_force().len(), MAX_PER_SIGNER);
        // As it was: one more by itself is one too many.
        let last = &devices[MAX_PER_SIGNER];
        served.push(revoke(&a, &a, &[last], &[]));
        assert!(eval_after(&full, &st, &served).has_disputes());
        let named: Vec<Fp> = devices.iter().map(fp).collect();
        served[MAX_PER_SIGNER] = revoke_at(&a, &a, &named, &[], 60);
        for set in [
            eval_after(&full, &st, &served),
            eval_with(&st, &served, &[]),
        ] {
            assert_eq!(set.in_force(), &served[MAX_PER_SIGNER..]);
            assert!(!set.has_disputes() && set.sessions().len() == 3);
        }
    }

    #[test]
    fn only_what_says_at_least_as_much_takes_the_place_of_another() {
        let (a, b, c, mut st) = family();
        st.push(approve(&c, "s4", &key(4), 30));
        st.push(approve(&b, "s5", &key(5), 30));
        let (by_c, by_b) = (st[3].hash().unwrap(), st[4].hash().unwrap());
        let both = [fp(&b), fp(&c)];
        let earlier = revoke_at(&a, &a, &[fp(&c)], &[], 40);
        let kept_after = |later: &Revocation| {
            let served = [earlier.clone(), later.clone()];
            let known = eval_with(&st, &served[..1], &[]);
            let set = eval_after(&known, &st, &served);
            assert!(!set.is_approver(&fp(&c)) && !set.has_session("s4"));
            assert!(set.in_force().contains(later));
            set.in_force().contains(&earlier)
        };
        assert!(!kept_after(&revoke_at(&a, &a, &both, &[], 50)));
        // What the other keys signed may be kept: the earlier one says nothing about it.
        assert!(!kept_after(&revoke_at(&a, &a, &both, &[by_b], 50)));
        // It keeps something the earlier one does not, or that nobody can say who signed it.
        assert!(kept_after(&revoke_at(&a, &a, &both, &[by_c], 50)));
        assert!(kept_after(&revoke_at(&a, &a, &both, &[[9; 32]], 50)));
        // It leaves out a key.
        assert!(kept_after(&revoke_at(&a, &a, &[fp(&b)], &[], 50)));
        // Another device says it: that one's word can be taken away later.
        let other = revoke_at(&b, &a, &[fp(&c), fp(&key(4))], &[], 50);
        assert!(kept_after(&other));
        // The same said twice: one is kept, and it is the one that is known.
        assert!(kept_after(&earlier));
        let again = revoke_at(&a, &a, &[fp(&c)], &[], 50);
        for (first, second) in [(&earlier, &again), (&again, &earlier)] {
            let known = eval_with(&st, std::slice::from_ref(first), &[]);
            let set = eval_after(&known, &st, &[first.clone(), second.clone()]);
            assert_eq!(set.in_force(), std::slice::from_ref(first));
        }
    }

    /// One that takes the place of a pinned one takes its room as well: nobody can get in between
    /// and leave neither.
    #[test]
    fn a_pinned_revocation_is_never_lost_to_the_limit() {
        let (a, b, c, mut st) = family();
        // Everything there is room for, by several.
        let mut served = worthless(&a, &a, 24);
        served.push(revoke(&a, &a, &[&c], &[]));
        served.extend(worthless(&b, &a, 25));
        for n in 10..13 {
            st.push(approve(&b, &format!("x{n}"), &key(n), 30));
        }
        served.extend(worthless(&key(10), &a, 3));
        let known = eval_with(&st, &served, &[]);
        assert!(!known.has_disputes());
        assert_eq!(known.in_force().len(), MAX_REVOCATIONS + 3);
        let later = revoke_at(&a, &a, &[fp(&c), fp(&key(12))], &[], 60);
        // Others of the same request want the room, and come first.
        let mut after = worthless(&key(11), &a, 3);
        after.extend(served);
        after.push(later.clone());
        let set = eval_after(&known, &st, &after);
        assert!(set.has_disputes() && set.in_force().contains(&later));
        assert!(!overfull(&set).contains(&B64(fp(&a).to_vec())));
    }

    /// The one in its place is dated ahead, and then the clock goes back a little: it is ignored
    /// again, and what the earlier one says must not be lost with it.
    #[test]
    fn what_is_superfluous_for_one_dated_ahead_stays_until_then() {
        const T: u64 = 10 * MAX_AHEAD_MS;
        let (a, b, c, st) = family();
        let date = T + MAX_AHEAD_MS;
        let earlier = revoke_at(&a, &a, &[fp(&c)], &[], 40);
        let later = revoke_at(&a, &a, &[fp(&b), fp(&c)], &[], date);
        let both = [earlier.clone(), later.clone()];
        let new = eval(&st).unwrap();
        for first in [&both[..1], &both[1..], &both[..]] {
            let mut set = eval_later(&new, &st, first, T);
            set = eval_later(&set, &st, &both, T);
            assert_eq!(set.in_force(), &both[1..], "it says nothing more");
            assert_eq!(set.pins().len(), 2);
            let back = eval_later(&set, &st, &[], T - 1);
            assert!(back.is_approver(&fp(&b)) && !back.is_approver(&fp(&c)));
            assert_eq!(back.pins(), &both[..1]);
            // Right again: it stays, and later it is not needed any more.
            let again = eval_later(&back, &st, &[], T);
            assert!(!again.is_approver(&fp(&c)));
            for now in [date - 1, date] {
                set = eval_later(&set, &st, &[], now);
                assert_eq!(set.pins().len(), if now < date { 2 } else { 1 });
                assert!(!set.is_approver(&fp(&b)) && !set.is_approver(&fp(&c)));
            }
            assert_eq!(set.pins(), &both[1..]);
        }
        // One that is dated further ahead itself is ignored first.
        let ahead = revoke_at(&a, &a, &[fp(&c)], &[], date);
        let set = eval_later(&new, &st, &[ahead, later.clone()], T);
        assert_eq!(set.pins(), [later]);
    }

    /// A reader whose clock is behind finds many like that. They are no reason to doubt anybody,
    /// up to a limit of their own.
    #[test]
    fn those_that_wait_count_for_themselves() {
        let (a, _, _, mut st) = family();
        let devices: Vec<SigningKey> = (10..70).map(key).collect();
        let (mut served, mut pins) = (Vec::new(), Vec::new());
        for (n, k) in devices.iter().enumerate() {
            st.push(quick_approve(&a, &format!("x{n}"), k));
            let from = n / MAX_REVOKED * MAX_REVOKED;
            let named: Vec<Fp> = devices[from..=n].iter().map(fp).collect();
            let mut r = quick_revoke(&a, fp(&a), &named, &[]);
            r.issued_at = NOW + 1 + n as u64;
            served.push(r);
            let full = n - n / MAX_REVOKED > MAX_REVOCATIONS;
            let known = quick_pinning(&st, &served, &pins, NOW);
            for set in [&known, &quick_pinning(&st, &served, &[], NOW)] {
                assert_eq!(set.has_disputes(), full, "{n}");
                assert_eq!(set.is_crowded(), full, "{n}");
                assert!(set.overfull().is_empty(), "{n}");
                assert_eq!(set.sessions().len(), if full { 0 } else { 3 }, "{n}");
            }
            pins = known.pins();
        }
    }

    /// Too many that wait are a matter of the clock: it ends by itself, and nothing is remembered.
    #[test]
    fn too_many_that_wait_are_only_too_many_until_the_clock_is_past_them() {
        const N: u8 = 60;
        let (a, _, c, mut st) = family();
        let devices: Vec<SigningKey> = (10..10 + N).map(key).collect();
        let mut served = vec![quick_revoke(&a, fp(&a), &[fp(&c)], &[])];
        let mut named = vec![fp(&c)];
        for (n, k) in devices.iter().enumerate() {
            st.push(quick_approve(&a, &format!("x{n}"), k));
            if named.len() == MAX_REVOKED {
                named = vec![fp(&c)];
            }
            named.push(fp(k));
            let mut r = quick_revoke(&a, fp(&a), &named, &[]);
            r.issued_at = NOW + 1 + n as u64;
            served.push(r);
        }
        let end = NOW + u64::from(N);
        // At once, and one after the other.
        let mut one_by_one = quick_pinning(&st, &served[..1], &[], NOW);
        for n in 1..=served.len() {
            one_by_one = quick_pinning(&st, &served[..n], &one_by_one.pins(), NOW);
        }
        for (gradual, full) in [
            (true, one_by_one),
            (false, quick_pinning(&st, &served, &[], NOW)),
        ] {
            assert!(full.sessions().is_empty() && full.is_disputed(&fp(&a)));
            assert!(full.is_crowded() && full.overfull().is_empty());
            for (now, sessions) in [(NOW, 0), (end, 2), (end + 7 * MAX_AHEAD_MS, 2)] {
                let set = quick_pinning(&st, &served, &full.pins(), now);
                assert_eq!(set.sessions().len(), sessions, "{now}");
                assert_eq!(set.is_crowded(), sessions == 0);
            }
            if gradual {
                // What was pinned before is not given up for the number.
                assert!(full.pins().contains(&served[0]));
                assert_eq!(full.pins().len(), served.len());
            }
        }
    }

    /// Who revokes a device keeps also what another statement of that device has made superfluous:
    /// for whom that one is dated too far ahead, the earlier one is the one that counts.
    #[test]
    fn a_revocation_keeps_what_waits_for_a_later_date() {
        const T: u64 = 10 * MAX_AHEAD_MS;
        let (a, b, c, st) = family();
        let first = revoke_at(&b, &a, &[fp(&c)], &[], T - 5);
        let thief = revoke_at(&b, &a, &[fp(&c), fp(&key(9))], &[], T + MAX_AHEAD_MS);
        let mut served = vec![first.clone(), thief.clone()];
        let set = eval_later(&eval(&st).unwrap(), &st, &served, T);
        let must = [thief.hash().unwrap()];
        assert_eq!(set.statements_by(&[fp(&b)]), must);
        let keep = set.keep_for(&[fp(&b)]);
        assert_eq!(keep, [must[0], first.hash().unwrap()]);
        served.push(revoke_at(&a, &a, &[fp(&b)], &keep, T));
        // The clock of this one is behind: it ignores the thief's.
        let new = eval(&st).unwrap();
        let behind = eval_later(&new, &st, &served, T - 1);
        assert!(!behind.is_approver(&fp(&c)) && !behind.is_approver(&fp(&b)));
        assert!(!behind.has_disputes() && behind.has_session("s1"));
        // The same if it goes back.
        let at_once = eval_later(&new, &st, &served, T);
        assert!(!eval_later(&at_once, &st, &served, T - 1).is_approver(&fp(&c)));

        // One in whose place is one of the same date or an earlier one is not needed.
        let same = revoke_at(&b, &a, &[fp(&c), fp(&key(9))], &[], T - 5);
        let set = eval_later(&new, &st, &[first, same.clone()], T);
        assert_eq!(set.keep_for(&[fp(&b)]), [same.hash().unwrap()]);
    }

    /// As many as fit, those first that are ignored the longest.
    #[test]
    fn what_must_be_kept_comes_before_what_waits() {
        let (a, b, _, mut st) = family();
        for n in 0..MAX_KEEP - 3 {
            let mut one = quick_approve(&b, &format!("x{n}"), &key(5));
            one.issued_at = 30;
            st.push(one);
        }
        let mut served = Vec::new();
        for n in 1..=6_u8 {
            let named: Vec<Fp> = (100..100 + n).map(|i| [i; 32]).collect();
            let mut r = quick_revoke(&b, fp(&a), &named, &[]);
            r.issued_at = 40 + u64::from(n);
            served.push(r);
        }
        let set = quick_pinning(&st, &served, &[], NOW);
        let must = set.statements_by(&[fp(&b)]);
        assert_eq!(must.len(), MAX_KEEP - 2);
        let keep = set.keep_for(&[fp(&b)]);
        assert_eq!(keep.len(), MAX_KEEP);
        assert_eq!(keep[..must.len()], must);
        assert!(keep[must.len()..].iter().all(|h| !must.contains(h)));
    }

    /// No honest server serves a key as that of a device and of the backup. If one does, the key
    /// has no more power than either, and one revocation takes all of it.
    #[test]
    fn a_key_in_both_roles_loses_both_at_once() {
        let (a, b, _, mut st) = family();
        let backup = vault_approver_key(&[7; 32]);
        let vault = ApprovalStatement::sign(
            &a,
            FID,
            ApprovalKind::Vault,
            None,
            &backup.verifying_key(),
            "vault",
            22,
        );
        st.push(vault.unwrap());
        st.push(approve(&backup, "x", &backup, 23));
        let all = Statements::from(st.clone());
        let set = eval(&st).unwrap();
        assert!(set.has_session("x") && set.vault_keys(&all).contains(&fp(&backup)));
        for by in [&a, &b, &backup] {
            let keep = set.keep_for(&[fp(&backup)]);
            let gone = eval_with(&st, &[revoke(by, &a, &[&backup], &keep)], &[]);
            assert!(!gone.is_approver(&fp(&backup)) && !gone.has_session("x"));
            assert!(gone.vault_keys(&all).is_empty());
            assert_eq!(gone.sessions().len(), 3);
        }
    }

    // ----- random families -----

    /// The end of the two-sided computation of §4.2.7, by [`rule`] alone: what surely counts and
    /// what possibly does.
    type Counting = (BTreeSet<Fp>, BTreeSet<usize>);

    fn both_sides(
        root: Fp,
        edges: &[(Fp, Fp, Fp)],
        revocations: &[(Revocation, Fp)],
        pinned: &BTreeSet<usize>,
    ) -> (Counting, Counting) {
        let mut surely = pinned.clone();
        let rule = |applied: &BTreeSet<usize>| {
            let (named, mut in_force) = rule(root, edges, revocations, applied);
            in_force.extend(pinned);
            (named, in_force)
        };
        loop {
            let possible = rule(&surely);
            let sure = rule(&possible.1);
            if sure.1 == surely {
                return (sure, possible);
            }
            surely = sure.1;
        }
    }

    fn edge(s: &ApprovalStatement) -> (Fp, Fp, Fp) {
        (
            s.signer.as_slice().try_into().unwrap(),
            Sha256::digest(s.subject_key.as_slice()).into(),
            s.hash().unwrap(),
        )
    }

    /// Whether `later` says all that `earlier` says, word for word as in §4.2.7.
    fn says_all(later: &Revocation, earlier: &Revocation, signers: &BTreeMap<Fp, B64>) -> bool {
        let has = |list: &[B64], x: &B64| list.contains(x);
        later.signer == earlier.signer
            && (earlier.revoked.iter()).all(|k| has(&later.revoked, k))
            && (later.keep.iter().filter(|h| !has(&earlier.keep, h)))
                .all(|h| (signers.get(h.as_slice())).is_some_and(|by| !has(&earlier.revoked, by)))
    }

    /// Who pins only what is left ([`superseded`]) comes to the same as who pins everything that
    /// was ever in force, whatever is served in each round: one of several signers, with lists to
    /// keep that differ, a server that leaves things out, and a thief among them. The dates lie up
    /// to 30 hours ahead, and the reader's clock goes on and back by less than a day.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn leaving_out_what_is_said_again_changes_nothing() {
        const HOUR: u64 = 3600 * 1000;
        const START: u64 = 1000 * HOUR;
        let keys: Vec<SigningKey> = (1..=6).map(key).collect();
        let start = fp(&keys[0]);
        let mut dice = Dice(20_261_225);
        let (mut left_out, mut lasting, mut waited) = (0, 0, 0);
        for round in 0..1200 {
            let mut st = vec![root(&keys[0], "s0", 10)];
            let mut revocations: Vec<Revocation> = Vec::new();
            // Everything that was ever in force, and what the new rule leaves of it.
            let (mut all, mut few) = (BTreeSet::new(), Vec::new());
            for step in 0..6 {
                for _ in 0..=dice.roll(4) {
                    let most = dice.roll(6) + 1;
                    let (by, of) = (dice.roll(most), dice.roll(6));
                    st.push(quick_approve(&keys[by], &format!("s{of}"), &keys[of]));
                }
                for _ in 0..dice.roll(3) {
                    let by = &keys[dice.roll(3)];
                    let mut keep: Vec<Fp> = st.iter().map(|s| s.hash().unwrap()).collect();
                    keep.extend(revocations.iter().map(|r| r.hash().unwrap()));
                    let most = dice.roll(3);
                    keep.retain(|_| dice.roll(3) < most);
                    let mut named = vec![fp(&keys[dice.roll(6)])];
                    // Mostly it names again what the same key revoked before.
                    if dice.roll(4) > 0 {
                        for r in revocations.iter().filter(|r| r.signer.as_slice() == fp(by)) {
                            named.extend(r.revoked.iter().map(|k| Fp::try_from(&k.0[..]).unwrap()));
                        }
                    }
                    named.sort_unstable();
                    named.dedup();
                    let mut r = quick_revoke(by, start, &named, &keep);
                    r.issued_at = START + HOUR * dice.roll(50) as u64;
                    if !revocations.contains(&r) {
                        revocations.push(r);
                    }
                }
                let now = START + HOUR * dice.roll(24) as u64;
                let usual = |r: &Revocation| !too_far_ahead(r.issued_at, now);
                // The server leaves out what it likes.
                let mut served = vec![st[0].clone()];
                served.extend(st[1..].iter().filter(|_| dice.roll(5) > 0).cloned());
                let shown: BTreeSet<usize> = (0..revocations.len())
                    .filter(|i| dice.roll(5) > 0 && usual(&revocations[*i]))
                    .collect();
                all.retain(|i: &usize| usual(&revocations[*i]));
                few.retain(usual);
                let there: Vec<usize> = shown.union(&all).copied().collect();
                let hashed: Vec<_> = (there.iter())
                    .map(|i| (revocations[*i].clone(), revocations[*i].hash().unwrap()))
                    .collect();
                let pinned = (0..there.len()).filter(|i| all.contains(&there[*i]));
                let edges: Vec<_> = served[1..].iter().map(edge).collect();
                let (sure, possible) = both_sides(start, &edges, &hashed, &pinned.collect());
                let revoked = |by: &Counting, k: &Fp| by.1.iter().any(|i| hashed[*i].0.revokes(k));
                let approved: BTreeSet<Fp> = (sure.0.iter())
                    .filter(|k| !revoked(&possible, k))
                    .copied()
                    .collect();
                let disputed: BTreeSet<Fp> = (possible.0.iter())
                    .filter(|k| !revoked(&sure, k) && !approved.contains(*k))
                    .copied()
                    .collect();
                let shown: Vec<_> = shown.iter().map(|i| revocations[*i].clone()).collect();
                let set = quick_pinning(&served, &shown, &few, now);
                assert_eq!(set.approvers, approved, "round {round}, {step}");
                assert_eq!(set.disputed, disputed, "round {round}, {step}");
                all = sure.1.iter().map(|i| there[*i]).collect();
                lasting += usize::from(!few.is_empty() && !approved.is_empty());
                few = set.pins();
                waited += usize::from(few.len() > set.in_force().len());
                // What is left is among it, and says the rest.
                assert!(
                    few.iter()
                        .all(|r| all.iter().any(|i| revocations[*i] == *r))
                );
                left_out += usize::from(few.len() < all.len());
            }
        }
        assert!(
            left_out > 300 && lasting > 2000 && waited > 200,
            "{left_out} {lasting} {waited}"
        );
    }

    /// Several readers get the revocations of one device in any order and in any parts, with clocks
    /// that go on and back by less than a day. Then the server shows none any more: each one still
    /// comes to what all of them say that are not dated too far ahead for the clock.
    #[test]
    fn readers_agree_in_whatever_order_revocations_arrive() {
        const HOUR: u64 = 3600 * 1000;
        const START: u64 = 1000 * HOUR;
        let keys: Vec<SigningKey> = (1..=6).map(key).collect();
        let start = fp(&keys[0]);
        let mut st = vec![root(&keys[0], "s0", 10)];
        st.extend((1..6).map(|of| quick_approve(&keys[0], &format!("s{of}"), &keys[of])));
        let mut dice = Dice(20_261_226);
        let mut mattered = 0;
        for round in 0..1500 {
            let mut revocations: Vec<Revocation> = Vec::new();
            for _ in 0..2 + dice.roll(4) {
                let mut named: Vec<Fp> = (keys[1..].iter().map(fp))
                    .filter(|_| dice.roll(3) == 0)
                    .collect();
                if let Some(last) = revocations.last().filter(|_| dice.roll(3) > 0) {
                    named.extend(last.revoked.iter().map(|k| Fp::try_from(&k.0[..]).unwrap()));
                }
                named.sort_unstable();
                named.dedup();
                if !named.is_empty() {
                    let mut r = quick_revoke(&keys[0], start, &named, &[]);
                    r.issued_at = START + HOUR * dice.roll(47) as u64;
                    revocations.push(r);
                }
            }
            let end = START + HOUR * dice.roll(24) as u64;
            let usual = |r: &Revocation, now| !too_far_ahead(r.issued_at, now);
            let expected: BTreeSet<Fp> = (keys.iter().map(fp))
                .filter(|k| !(revocations.iter()).any(|r| usual(r, end) && r.revokes(k)))
                .collect();
            for reader in 0..4 {
                let mut pins: Vec<Revocation> = Vec::new();
                let mut look = |shown: &[Revocation], now| {
                    let shown: Vec<_> = shown.iter().filter(|r| usual(r, now)).cloned().collect();
                    pins.retain(|r| usual(r, now));
                    let set = quick_pinning(&st, &shown, &pins, now);
                    pins = set.pins();
                    set
                };
                let mut order = revocations.clone();
                for i in (1..order.len()).rev() {
                    order.swap(i, dice.roll(i + 1));
                }
                let mut from = 0;
                while from < order.len() {
                    let to = (from + 1 + dice.roll(3)).min(order.len());
                    look(&order[from..to], START + HOUR * dice.roll(24) as u64);
                    from = to;
                }
                // Whatever was dropped for its date is served once more, and then nothing.
                look(&order, end);
                let set = look(&[], end);
                assert_eq!(set.approvers, expected, "round {round}, {reader}");
                let earlier = look(&[], START);
                let expected: BTreeSet<Fp> = (keys.iter().map(fp))
                    .filter(|k| !(revocations.iter()).any(|r| usual(r, START) && r.revokes(k)))
                    .collect();
                assert_eq!(earlier.approvers, expected, "round {round}, {reader}");
                mattered += usize::from(set.approvers != earlier.approvers);
            }
        }
        assert!(mattered > 200, "{mattered}");
    }

    /// Approved and disputed are exactly what the rule says, not only within its bounds.
    #[test]
    fn random_families_come_to_exactly_what_the_rule_says() {
        let keys: Vec<SigningKey> = (1..=6).map(key).collect();
        let start = fp(&keys[0]);
        let signed: Vec<Vec<ApprovalStatement>> = (keys.iter())
            .map(|by| {
                (keys.iter().enumerate())
                    .map(|(of, k)| approve(by, &format!("s{of}"), k, 20))
                    .collect()
            })
            .collect();
        let mut dice = Dice(20_261_223);
        let (mut partly, mut rounds) = (0, 0);
        for round in 0..1500 {
            let mut st = vec![root(&keys[0], "s0", 10)];
            for _ in 0..4 + dice.roll(8) {
                let most = dice.roll(6) + 1;
                st.push(signed[dice.roll(most)][dice.roll(6)].clone());
            }
            let mut revocations: Vec<Revocation> = Vec::new();
            for _ in 0..dice.roll(6) {
                let mut known: Vec<Fp> = st.iter().map(|s| s.hash().unwrap()).collect();
                known.extend(revocations.iter().map(|r| r.hash().unwrap()));
                known.retain(|_| dice.roll(3) > 0);
                let (by, of) = (dice.roll(6), dice.roll(6));
                let r = quick_revoke(&keys[by], start, &[fp(&keys[of])], &known);
                if !revocations.contains(&r) {
                    revocations.push(r);
                }
            }
            let edges: Vec<_> = st[1..].iter().map(edge).collect();
            let hashed: Vec<_> = (revocations.iter())
                .map(|r| (r.clone(), r.hash().unwrap()))
                .collect();
            let (sure, possible) = both_sides(start, &edges, &hashed, &BTreeSet::new());
            let revoked = |by: &Counting, k: &Fp| by.1.iter().any(|i| revocations[*i].revokes(k));
            let approved: BTreeSet<Fp> = (sure.0.iter())
                .filter(|k| !revoked(&possible, k))
                .copied()
                .collect();
            let disputed: BTreeSet<Fp> = (possible.0.iter())
                .filter(|k| !revoked(&sure, k) && !approved.contains(*k))
                .copied()
                .collect();
            let set = quick(&st, &revocations, None);
            assert_eq!(set.approvers, approved, "round {round}");
            assert_eq!(set.disputed, disputed, "round {round}");
            let in_force: Vec<_> = sure.1.iter().map(|i| &revocations[*i]).collect();
            assert!(set.in_force.iter().all(|r| in_force.contains(&r)));
            let signers: BTreeMap<Fp, B64> = (st[1..].iter())
                .map(|s| (s.hash().unwrap(), s.signer.clone()))
                .chain((revocations.iter()).map(|r| (r.hash().unwrap(), r.signer.clone())))
                .collect();
            for (n, r) in in_force.iter().enumerate() {
                let others = || in_force.iter().enumerate().filter(|(i, _)| *i != n);
                if set.in_force.contains(r) {
                    let more =
                        |o: &&Revocation| says_all(o, r, &signers) && !says_all(r, o, &signers);
                    assert!(!others().any(|(_, o)| more(o)), "round {round}");
                } else {
                    let by = |o: &Revocation| set.in_force.contains(o) && says_all(o, r, &signers);
                    assert!(others().any(|(_, o)| by(o)), "round {round}");
                }
            }
            partly += usize::from(!disputed.is_empty() && approved.len() > 1);
            rounds += usize::from(sure.1.len() > 1);
        }
        assert!(partly > 25 && rounds > 100, "{partly} {rounds}");
    }

    /// A pinned revocation holds against everything the revoked key and the keys it approved can
    /// sign, and against a server that leaves out what it likes: nobody is approved who would not
    /// be, and with all of the honest statements the result is exactly the honest one.
    #[test]
    fn a_pinned_revocation_holds_against_all_the_thief_can_sign() {
        let honest: Vec<SigningKey> = (1..=4).map(key).collect();
        let evil: Vec<SigningKey> = (11..=14).map(key).collect();
        let start = fp(&honest[0]);
        let mut dice = Dice(20_261_224);
        let mut attacks = 0;
        for round in 0..1500 {
            // An honest family; one of its devices is stolen, any but the one that revokes it.
            let mut st = vec![root(&honest[0], "s0", 10)];
            for of in 1..4 {
                st.push(quick_approve(
                    &honest[dice.roll(of)],
                    &format!("s{of}"),
                    &honest[of],
                ));
            }
            let stolen = dice.roll(4);
            let by = (stolen + 1 + dice.roll(3)) % 4;
            let all: Vec<Fp> = st[1..].iter().map(|s| s.hash().unwrap()).collect();
            let pin = quick_revoke(&honest[by], start, &[fp(&honest[stolen])], &all);
            let expected = quick(&st, std::slice::from_ref(&pin), Some(0));
            assert_eq!(expected.devices.len(), 3);

            // The attack: statements by the stolen key and its creatures.
            let thieves: Vec<&SigningKey> = std::iter::once(&honest[stolen]).chain(&evil).collect();
            let everybody: Vec<&SigningKey> = honest.iter().chain(&evil).collect();
            let mut served = st.clone();
            for _ in 0..dice.roll(6) {
                let of = dice.roll(everybody.len());
                let who = thieves[dice.roll(thieves.len())];
                served.push(quick_approve(who, &format!("x{of}"), everybody[of]));
            }
            let mut revocations = vec![pin.clone()];
            for _ in 0..dice.roll(6) {
                let mut keep: Vec<Fp> = served[1..].iter().map(|s| s.hash().unwrap()).collect();
                keep.extend(revocations.iter().map(|r| r.hash().unwrap()));
                keep.retain(|_| dice.roll(2) > 0);
                let mut of = vec![fp(everybody[dice.roll(everybody.len())])];
                // Also one that says what the pinned one or an earlier one of theirs says.
                if dice.roll(2) == 0 {
                    let earlier = &revocations[dice.roll(revocations.len())];
                    of.extend(
                        earlier
                            .revoked
                            .iter()
                            .map(|k| Fp::try_from(&k.0[..]).unwrap()),
                    );
                }
                let who = thieves[dice.roll(thieves.len())];
                let r = quick_revoke(who, start, &of, &keep);
                if !revocations.contains(&r) {
                    revocations.push(r);
                }
            }
            attacks += usize::from(revocations.len() > 1 && served.len() > st.len());
            let set = quick(&served, &revocations, Some(0));
            assert_eq!(set.devices, expected.devices, "round {round}");
            assert_eq!(set.approvers, expected.approvers, "round {round}");
            assert_eq!(set.disputed, expected.disputed, "round {round}");
            assert_eq!(set.in_force, expected.in_force, "round {round}");
            // Some of the honest statements are withheld.
            let mut less = vec![served[0].clone()];
            less.extend(served[1..].iter().filter(|_| dice.roll(4) > 0).cloned());
            let set = quick(&less, &revocations, Some(0));
            assert!(set.devices.is_subset(&expected.devices), "round {round}");
        }
        assert!(attacks > 500, "{attacks}");
    }

    /// [`approve`] without a signature, for [`quick`].
    fn quick_approve(by: &SigningKey, session: &str, subject: &SigningKey) -> ApprovalStatement {
        ApprovalStatement {
            context: CTX_APPROVAL.to_owned(),
            fid: FID.to_owned(),
            kind: ApprovalKind::Device,
            session_id: Some(session.to_owned()),
            subject_key: encode_key(&subject.verifying_key()),
            signer: B64(fp(by).to_vec()),
            via: "prompt".to_owned(),
            issued_at: 20,
            signature: B64::default(),
        }
    }

    /// [`Revocation::sign`] without a signature, for [`quick`].
    fn quick_revoke(by: &SigningKey, root: Fp, revoked: &[Fp], keep: &[Fp]) -> Revocation {
        let list = |hashes: &[Fp]| hashes.iter().map(|h| B64(h.to_vec())).collect();
        Revocation {
            context: CTX_REVOCATION.to_owned(),
            fid: FID.to_owned(),
            root: B64(root.to_vec()),
            revoked: list(revoked),
            keep: list(keep),
            reason: "lost".to_owned(),
            signer: B64(fp(by).to_vec()),
            issued_at: 50,
            signature: B64::default(),
        }
    }
}
