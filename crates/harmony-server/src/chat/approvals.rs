// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Device approval (spec §4.2.7, §5.10.7). The provider stores the approval statements its
//! actors' devices sign and serves them to anyone; it marks a device `approved` once a chain
//! leads to it. Hosts fetch the statements of foreign actors from their provider. Only approved
//! devices are in `D(g)` (spec §4.3.3), so unapproved ones get no lease, no Welcome, no
//! GroupInfo and none of the key packages of others.
//!
//! A [`Revocation`] takes a key's power away and ends the sessions of that key. The provider
//! knows which statement came first, so it evaluates every request with the revocations in force
//! as pinned and refuses what would make them doubtful for somebody who sees the list later.
//!
//! The host's flag does not bind keys: a provider could make a certificate with another key for
//! an approved session. Members check that binding themselves (`harmony_e2ee` engine).

use std::collections::BTreeSet;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use harmony_core::fid::Fid;
use harmony_e2ee::B64;
use harmony_e2ee::approval::{
    self, ApprovalKind, ApprovalSet, ApprovalStatement, MAX_STATEMENTS, Revocation, Statements,
    View,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;

use super::{
    auth::{Caller, ChatJson},
    error::{ChatCode, ChatError, ChatResult},
    ids::{b64u, now_ms},
    keys::ensure_personal_group,
    scope,
    state::ChatState,
    util,
};
use crate::{auth, gateway::SessionKey, repo::sessions::USABLE};

/// How often a host asks a provider again about an unapproved foreign device.
const FOREIGN_RECHECK_MS: i64 = 10_000;
/// How often about an approved one: its approval may have been revoked.
const FOREIGN_APPROVED_RECHECK_MS: i64 = 600_000;
/// How long after a certificate was invalidated: a client ends the session first and publishes
/// the revocation after it.
const INVALIDATED_RECHECK: Duration = Duration::from_secs(3);
/// The most that the approvals of one actor since its newest root may take together. An
/// ordinary one takes 10 KB, so about 600. Revocations are not counted: taking away stays
/// possible.
const MAX_APPROVAL_BYTES: usize = 6 * 1024 * 1024;
/// Statements per request.
const MAX_PER_REQUEST: usize = 50;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/approvals/{fid}", get(served))
        .route("/me/approvals", post(publish))
        .route("/me/approvals/request", post(request))
        .route("/me/approvals/verify", post(verify))
}

/// The stored statements of a local actor, oldest first, from its newest root on. What came before
/// that means nothing any more.
async fn load(db: impl sqlx::PgExecutor<'_>, fid: &str) -> ChatResult<Vec<Value>> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT statement FROM chat_device_approvals WHERE fid = $1 AND id >= COALESCE( \
         (SELECT max(id) FROM chat_device_approvals WHERE fid = $1 AND kind = 'root'), 0) \
         ORDER BY id",
    )
    .bind(fid)
    .fetch_all(db)
    .await?;
    Ok(rows
        .iter()
        .filter_map(|r| serde_json::from_str(r).ok())
        .collect())
}

/// One at a time for the statements of an actor, until the transaction ends. Such locks count for
/// the whole database, which servers with a schema each may share (the tests do).
pub(crate) async fn lock(db: &mut PgConnection, fid: &str) -> ChatResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext(current_schema() || $1))")
        .bind(format!("approvals:{fid}"))
        .execute(db)
        .await?;
    Ok(())
}

/// Whether a revocation of this actor ever named the key, also one from before its newest root:
/// that one is not served any more, and who had the key still has it.
pub(crate) async fn was_revoked(
    db: &mut PgConnection,
    fid: &str,
    key: &[u8; 32],
) -> ChatResult<bool> {
    let all: Vec<String> = sqlx::query_scalar(
        "SELECT statement FROM chat_device_approvals WHERE fid = $1 AND kind = 'revoke'",
    )
    .bind(fid)
    .fetch_all(db)
    .await?;
    Ok((all.iter())
        .filter_map(|s| serde_json::from_str::<Revocation>(s).ok())
        .any(|r| r.revokes(key)))
}

/// The approver keys of vaults that count now.
pub(crate) async fn vault_keys(db: &mut PgConnection, fid: &str) -> ChatResult<BTreeSet<[u8; 32]>> {
    let statements = Statements::from_items(&load(db, fid).await?);
    let set = ApprovalSet::evaluate(fid, &statements, &View::at(clock()));
    Ok(set.map_or_else(BTreeSet::new, |s| s.vault_keys(&statements)))
}

/// Whether `issued_at` is further in the future than a clock that is a little off explains.
fn too_far_ahead(issued_at: u64) -> bool {
    approval::too_far_ahead(issued_at, clock())
}

/// This server's time, as statements are dated.
fn clock() -> u64 {
    u64::try_from(now_ms()).unwrap_or_default()
}

fn is_local(state: &ChatState, fid: &str) -> bool {
    fid.ends_with(&format!("@{}", state.config().domain))
}

/// `GET /approvals/{fid}`: public, like certificates (core §9.6).
async fn served(
    State(state): State<ChatState>,
    Path(fid): Path<String>,
) -> ChatResult<Json<Value>> {
    let fid = util::fid("fid", &fid)?;
    if !is_local(&state, &fid) {
        return Err(ChatError::not_found());
    }
    // A client signs no revocation for a server that does not say that it takes them.
    Ok(Json(json!({
        "items": load(state.pool(), &fid).await?,
        "revocations": true,
    })))
}

#[derive(Deserialize)]
struct PublishBody {
    statements: Vec<Value>,
    #[serde(default)]
    reset: bool,
    /// The vault whose key the request revokes, in case the server was not told that key.
    #[serde(default)]
    freeze: Option<String>,
}

/// `POST /me/approvals`.
async fn publish(
    State(state): State<ChatState>,
    caller: Caller,
    headers: HeaderMap,
    ChatJson(body): ChatJson<PublishBody>,
) -> Result<Json<Value>, Response> {
    caller.own().map_err(IntoResponse::into_response)?;
    let new = parse(&caller, &body).map_err(IntoResponse::into_response)?;
    state
        .limiter()
        .check(
            &format!("approvals:{}", caller.fid),
            30,
            Duration::from_secs(60),
        )
        .map_err(IntoResponse::into_response)?;
    // Asked before the lock is taken: it needs a connection of its own.
    let certified: Certified = (state.certs().session_keys(&caller.fid).await.into_iter())
        .map(|(session, key)| (session, key.fingerprint()))
        .collect();
    let run = async |confirmed| {
        store(&state, &caller, &new, &certified, &body, confirmed)
            .await
            .map_err(IntoResponse::into_response)
    };
    // Whether it needs the person, not only the device (core §6.6), is decided under the same
    // lock as the rest; the proof is checked outside of it.
    if let Some(done) = run(false).await? {
        return Ok(Json(done));
    }
    state.sensitive().check(&headers).await?;
    let done = run(true).await?;
    Ok(Json(done.unwrap_or_default()))
}

#[derive(Deserialize)]
struct RequestBody {
    commitment: String,
    #[serde(default)]
    link_proof: Option<String>,
}

/// Base64url of at most 64 bytes: what the pairing values are.
fn pairing_value(field: &str, v: &str) -> ChatResult<()> {
    if v.is_empty()
        || v.len() > 88
        || !v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ChatError::validation(field, "base64url, at most 64 bytes"));
    }
    Ok(())
}

/// `POST /me/approvals/request`: a device waiting for approval offers its commitment (and a
/// link proof) to the actor's other devices (`device.request`).
async fn request(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<RequestBody>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    pairing_value("commitment", &body.commitment)?;
    if let Some(p) = &body.link_proof {
        pairing_value("link_proof", p)?;
    }
    sqlx::query(
        "UPDATE chat_devices SET pairing_commitment = $3, pairing_link_proof = $4 \
         WHERE fid = $1 AND session_id = $2",
    )
    .bind(&caller.fid)
    .bind(&caller.session)
    .bind(&body.commitment)
    .bind(&body.link_proof)
    .execute(state.pool())
    .await?;
    state
        .publish(
            std::slice::from_ref(&caller.fid),
            "device.request",
            json!({
                "session_id": caller.session,
                "commitment": body.commitment,
                "link_proof": body.link_proof,
            }),
        )
        .await;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct VerifyBody {
    session_id: String,
    stage: String,
    value: String,
}

/// `POST /me/approvals/verify`: one step of the comparison code between two devices of the
/// actor (`device.verify`): the approver's nonce, or the new device's revealed nonce.
async fn verify(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<VerifyBody>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    if body.stage != "nonce" && body.stage != "reveal" {
        return Err(ChatError::validation("stage", "nonce or reveal"));
    }
    pairing_value("value", &body.value)?;
    let session = util::text("session_id", &body.session_id, 1, 128)?;
    state
        .publish(
            std::slice::from_ref(&caller.fid),
            "device.verify",
            json!({
                "from": caller.session,
                "session_id": session,
                "stage": body.stage,
                "value": body.value,
            }),
        )
        .await;
    Ok(Json(json!({})))
}

fn parse(caller: &Caller, body: &PublishBody) -> ChatResult<Statements> {
    let bad = |why: &str| ChatError::validation("statements", why);
    if body.statements.is_empty() || body.statements.len() > MAX_PER_REQUEST {
        return Err(bad("1 to 50 statements"));
    }
    let mut out = Statements::default();
    for v in &body.statements {
        // Only a revocation lists what it revokes.
        let (fid, issued_at) = if v.get("revoked").is_some() {
            let st = Revocation::deserialize(v).map_err(|e| bad(&e.to_string()))?;
            out.revocations.push(st);
            out.revocations.last().map(|s| (&s.fid, s.issued_at))
        } else {
            let st = ApprovalStatement::deserialize(v).map_err(|e| bad(&e.to_string()))?;
            out.approvals.push(st);
            out.approvals.last().map(|s| (&s.fid, s.issued_at))
        }
        .ok_or_else(ChatError::not_found)?;
        if *fid != caller.fid {
            return Err(bad("a statement is for another actor"));
        }
        if too_far_ahead(issued_at) {
            return Err(bad("a statement is dated in the future: check the clock"));
        }
    }
    Ok(out)
}

/// The sessions of the caller's actor with the keys of their certificates.
type Certified = BTreeSet<(String, [u8; 32])>;

fn no_chain() -> ChatError {
    ChatError::new(ChatCode::SignatureInvalid, "no approval chain")
}

fn fingerprint(st: &ApprovalStatement) -> Option<[u8; 32]> {
    st.subject().ok().map(|k| k.fingerprint())
}

/// What a request does to the statements of its actor.
struct Change<'a> {
    caller: &'a Caller,
    before: Option<ApprovalSet>,
    after: ApprovalSet,
    /// The statements that were stored before.
    old: Statements,
    /// Those of the request that say something new.
    new: Statements,
}

impl<'a> Change<'a> {
    /// Evaluates the request. Every statement must take effect.
    fn weigh(
        caller: &'a Caller,
        old: Statements,
        mut new: Statements,
        reset: bool,
    ) -> ChatResult<Self> {
        let fid = &caller.fid;
        let before = ApprovalSet::evaluate(fid, &old, &View::at(clock()));
        let has_root = new.approvals.iter().any(|s| s.kind == ApprovalKind::Root);
        if before.is_some() && !reset && has_root {
            return Err(ChatError::new(
                ChatCode::AlreadyExists,
                "the actor has a root; a new one needs reset",
            ));
        }
        // Who was first is known here: the stored revocations are in force, and a later one by a
        // key they revoked counts for nothing.
        let pinned = before.as_ref().map_or(&[][..], ApprovalSet::in_force);
        // The new ones first: they are not to fall victim to a limit.
        let mut all = new.clone();
        all.approvals.extend(old.approvals.iter().cloned());
        all.revocations.extend(old.revocations.iter().cloned());
        let after = ApprovalSet::evaluate(fid, &all, &View::at(clock()).pinning(pinned))
            .ok_or_else(no_chain)?;
        // First: beyond the limit nobody is approved, and that is not what is wrong.
        if !after.overfull().is_empty() || after.is_crowded() {
            return Err(ChatError::limit("device revocations"));
        }
        for st in &new.approvals {
            let subject = st.subject().map_err(|_| no_chain())?;
            let effective = match st.kind {
                ApprovalKind::Root => {
                    after.root == subject.fingerprint() && after.root_issued_at == st.issued_at
                }
                ApprovalKind::Device => st
                    .session_id
                    .as_deref()
                    .is_some_and(|s| after.is_device_approved(s, &subject)),
                ApprovalKind::Vault => after.is_approver(&subject.fingerprint()),
            };
            if !effective {
                return Err(no_chain());
            }
        }
        // One that was stored before may be superfluous by now.
        if new.revocations.iter().any(|r| !after.applies(r)) {
            return Err(no_chain());
        }
        // Said before, as when an answer was lost: nothing to store.
        new.approvals.retain(|s| {
            !old.approvals.iter().any(|o| {
                (o.kind, &o.session_id, &o.subject_key, &o.signer)
                    == (s.kind, &s.session_id, &s.subject_key, &s.signer)
                    && s.kind != ApprovalKind::Root
                    && (before.as_ref()).is_some_and(|b| {
                        let signer = <[u8; 32]>::try_from(o.signer.as_slice());
                        let counting =
                            signer.map_or_else(|_| Vec::new(), |k| b.statements_by(&[k]));
                        o.hash().is_ok_and(|h| counting.contains(&h))
                    })
            })
        });
        new.revocations.retain(|r| !old.revocations.contains(r));
        let change = Self {
            caller,
            before,
            after,
            old,
            new,
        };
        let approvals = || change.old.approvals.iter().chain(&change.new.approvals);
        let bytes = || {
            approvals()
                .filter_map(|s| serde_json::to_vec(s).ok())
                .map(|s| s.len())
                .sum::<usize>()
        };
        if !has_root
            && !change.new.approvals.is_empty()
            && (approvals().count() > MAX_STATEMENTS || bytes() > MAX_APPROVAL_BYTES)
        {
            return Err(ChatError::limit("device approvals"));
        }
        change.check_roles()?;
        change.check_revocations(&all)?;
        change.check_vault_key()?;
        Ok(change)
    }

    /// A key is that of a device or of the backup, never both: every device knows the backup key,
    /// and could take it away as that of a session of its own.
    fn check_roles(&self) -> ChatResult<()> {
        let is_vault = |s: &ApprovalStatement| s.kind == ApprovalKind::Vault;
        let both = self.new.approvals.iter().any(|new| {
            (self.old.approvals.iter().chain(&self.new.approvals))
                .any(|s| is_vault(s) != is_vault(new) && s.subject_key == new.subject_key)
        });
        if both {
            return Err(ChatError::validation(
                "statements",
                "one key for a device and for the backup",
            ));
        }
        Ok(())
    }

    fn check_revocations(&self, all: &Statements) -> ChatResult<()> {
        let new = &self.new.revocations;
        if new.is_empty() {
            return Ok(());
        }
        let fid = &self.caller.fid;
        // What there is to take away: the keys approved before, or by this request.
        let without = Statements {
            approvals: all.approvals.clone(),
            revocations: self.old.revocations.clone(),
        };
        let pinned = (self.before.as_ref()).map_or(&[][..], ApprovalSet::in_force);
        let without = ApprovalSet::evaluate(fid, &without, &View::at(clock()).pinning(pinned))
            .ok_or_else(no_chain)?;
        let mut taken = BTreeSet::new();
        for r in new {
            let before = taken.len();
            taken.extend(revoked_keys(r).filter(|k| without.is_approver(k)));
            if taken.len() == before {
                return Err(ChatError::validation(
                    "statements",
                    "a revocation that takes nothing away",
                ));
            }
        }
        let own_sign_out = self.own_keys().iter().any(|k| taken.contains(k));
        if !self.after.has_session(&self.caller.session) && !own_sign_out {
            return Err(ChatError::validation(
                "statements",
                "the caller would not be approved any more: keep its own approval",
            ));
        }
        // Somebody who sees the list for the first time has nothing pinned and must come to the
        // same result. Otherwise a revocation in force is void or doubtful for them, because the
        // new one does not keep it (its signer had an old list).
        let newcomer = ApprovalSet::evaluate(fid, all, &View::at(clock())).ok_or_else(no_chain)?;
        let same = newcomer.devices() == self.after.devices()
            && (self.after.in_force().iter()).all(|r| newcomer.applies(r))
            && (all.approvals.iter().filter_map(fingerprint))
                .all(|k| newcomer.is_approver(&k) == self.after.is_approver(&k));
        if same {
            Ok(())
        } else {
            Err(ChatError::new(
                ChatCode::StaleApprovals,
                "the revocation does not keep an earlier one: fetch the statements again",
            ))
        }
    }

    /// Two losses reported at the same moment must not leave two backup keys that count: whoever
    /// replaces the key takes away every other one.
    fn check_vault_key(&self) -> ChatResult<()> {
        let registers = |s: &ApprovalStatement| s.kind == ApprovalKind::Vault;
        if self.new.revocations.is_empty() || !self.new.approvals.iter().any(registers) {
            return Ok(());
        }
        let counting: BTreeSet<_> = (self.old.approvals.iter().chain(&self.new.approvals))
            .filter(|s| registers(s))
            .filter_map(fingerprint)
            .filter(|k| self.after.is_approver(k))
            .collect();
        if counting.len() > 1 {
            return Err(ChatError::new(
                ChatCode::StaleApprovals,
                "another key of the backup still counts: fetch the statements again",
            ));
        }
        Ok(())
    }

    /// Whether `r` keeps every statement by the key that still counts. Without one of them it
    /// takes away more than it names: other devices, or the backup key, so that anybody could
    /// register the next one as if it were the first.
    fn keeps_all_by(&self, r: &Revocation, key: &[u8; 32]) -> bool {
        self.before.as_ref().is_some_and(|b| {
            (b.statements_by(&[*key]).iter()).all(|h| r.keep.iter().any(|k| k.as_slice() == h))
        })
    }

    /// The sessions the statements name for this key, whether they still count or not.
    fn sessions_of(&self, key: &[u8; 32]) -> BTreeSet<&str> {
        (self.old.approvals.iter().chain(&self.new.approvals))
            .filter(|s| fingerprint(s).as_ref() == Some(key))
            .filter_map(|s| s.session_id.as_deref())
            .collect()
    }

    /// The keys of vaults that counted before the request.
    fn vault_keys(&self) -> BTreeSet<[u8; 32]> {
        (self.old.approvals.iter())
            .filter(|s| s.kind == ApprovalKind::Vault)
            .filter_map(fingerprint)
            .filter(|k| self.before.as_ref().is_some_and(|b| b.is_approver(k)))
            .collect()
    }

    /// The keys the caller's session is or was approved with.
    fn own_keys(&self) -> BTreeSet<[u8; 32]> {
        (self.old.approvals.iter().chain(&self.new.approvals))
            .filter(|s| s.session_id.as_deref() == Some(&self.caller.session))
            .filter_map(fingerprint)
            .collect()
    }

    /// The sessions of the keys the request revokes, without those revoked before.
    fn ended(&self) -> Vec<String> {
        let before =
            |key: &[u8; 32]| (self.before.as_ref()).is_some_and(|b| b.revoked_by(key).is_some());
        (self.new.revocations.iter().flat_map(revoked_keys))
            .filter(|key| !before(key))
            .flat_map(|key| self.sessions_of(&key))
            .filter(|s| !self.after.has_session(s))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// Whether the person must confirm this at the identity provider (spec §5.10.7). `via` has
    /// no say in it: the caller writes it.
    ///
    /// Without that a device's key must be the one in its session's certificate. The statement
    /// makes the key an approver, and a script in the client could name one of its own. A session
    /// gets its certificate when it starts, before it can use any chat route, so no client has to
    /// register a key earlier.
    async fn needs_step_up(
        &self,
        db: &mut PgConnection,
        certified: &Certified,
    ) -> ChatResult<bool> {
        let foreign = |st: &ApprovalStatement| {
            st.kind != ApprovalKind::Vault
                && !(st.session_id.clone().zip(fingerprint(st)))
                    .is_some_and(|device| certified.contains(&device))
        };
        if self.new.approvals.iter().any(foreign) {
            return Ok(true);
        }
        let Some(before) = &self.before else {
            // The first root, and what comes with it.
            return Ok(false);
        };
        // However it comes about: without a backup key that counts, any session could register one
        // of its own as the first.
        let vaults = self.vault_keys();
        if vaults.iter().any(|k| !self.after.is_approver(k)) {
            return Ok(true);
        }
        let mut new_vaults = 0;
        for st in &self.new.approvals {
            let allowed = match (st.kind, &st.session_id) {
                (ApprovalKind::Vault, _) => {
                    new_vaults += 1;
                    new_vaults == 1 && self.is_first_vault_key(db, before).await?
                }
                (ApprovalKind::Device, Some(session)) => {
                    let by_vault = vaults.iter().any(|k| st.signer.as_slice() == k);
                    (by_vault && *session == self.caller.session)
                        || let_in_by(db, self.caller, session).await?
                }
                _ => false,
            };
            if !allowed {
                return Ok(true);
            }
        }
        let named =
            (self.new.revocations.iter()).flat_map(|r| revoked_keys(r).map(move |key| (r, key)));
        for (r, key) in named {
            if !self.keeps_all_by(r, &key) {
                return Ok(true);
            }
            // Naming a revoked key again changes nothing then. A device does that so that its
            // earlier revocations become superfluous.
            if before.revoked_by(&key).is_some() {
                continue;
            }
            // A key without a session, such as the vault key, has none that ended.
            let mut sessions = self.sessions_of(&key);
            let known = !sessions.is_empty();
            sessions.remove(self.caller.session.as_str());
            if !known || !have_ended(db, self.caller, &sessions).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether no vault key is approved, or only ones from before the actor's vault was made:
    /// deleting the vault they belonged to was confirmed. That says nothing once a vault is
    /// frozen, as its successor is made without a deletion.
    async fn is_first_vault_key(
        &self,
        db: &mut PgConnection,
        before: &ApprovalSet,
    ) -> ChatResult<bool> {
        // One that takes the place of a revoked key is registered long before its vault is made.
        if self.vault_keys().is_empty() {
            return Ok(true);
        }
        let frozen: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM chat_vaults WHERE fid = $1 AND frozen_at IS NOT NULL)",
        )
        .bind(&self.caller.fid)
        .fetch_one(&mut *db)
        .await?;
        if frozen {
            return Ok(false);
        }
        let of_vault: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT approver FROM chat_vaults WHERE fid = $1 AND frozen_at IS NULL \
             AND approver IS NOT NULL",
        )
        .bind(&self.caller.fid)
        .fetch_optional(&mut *db)
        .await?;
        if of_vault
            .and_then(|k| k.try_into().ok())
            .is_some_and(|k: [u8; 32]| before.is_approver(&k))
        {
            return Ok(false);
        }
        let since: Vec<String> = sqlx::query_scalar(
            "SELECT statement FROM chat_device_approvals WHERE fid = $1 AND kind = 'vault' \
             AND created_at >= COALESCE( \
             (SELECT created_at FROM chat_vaults WHERE fid = $1 AND frozen_at IS NULL), 0)",
        )
        .bind(&self.caller.fid)
        .fetch_all(db)
        .await?;
        Ok(!(since.iter())
            .filter_map(|s| serde_json::from_str(s).ok())
            .filter_map(|s| fingerprint(&s))
            .any(|k| before.is_approver(&k)))
    }
}

fn revoked_keys(r: &Revocation) -> impl Iterator<Item = [u8; 32]> + '_ {
    r.revoked
        .iter()
        .filter_map(|k| k.as_slice().try_into().ok())
}

/// Whether `session` signed in through a device flow or new-device link that the caller's
/// session approved or made, by this server's own records.
async fn let_in_by(db: &mut PgConnection, caller: &Caller, session: &str) -> ChatResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sessions s JOIN sessions a ON a.id = s.sign_in_approver \
         WHERE s.actor_fid = $1 AND s.session_id = $2 \
         AND s.sign_in_method IN ('device_flow', 'new_device_link') \
         AND a.session_id = $3 AND a.revoked_at IS NULL)",
    )
    .bind(&caller.fid)
    .bind(session)
    .bind(&caller.session)
    .fetch_one(db)
    .await?)
}

/// Whether none of these sessions of the caller's actor can be used any more.
async fn have_ended(
    db: &mut PgConnection,
    caller: &Caller,
    sessions: &BTreeSet<&str>,
) -> ChatResult<bool> {
    let open: bool = sqlx::query_scalar(&format!(
        "SELECT EXISTS (SELECT 1 FROM sessions WHERE actor_fid = $1 AND session_id = ANY($2) \
         AND {USABLE})"
    ))
    .bind(&caller.fid)
    .bind(sessions.iter().copied().collect::<Vec<_>>())
    .fetch_one(db)
    .await?;
    Ok(!open)
}

/// Checks and stores the statements of a request, all or none, and ends the sessions of the keys
/// it revokes. `None` if the person has to confirm it first and `confirmed` does not say so.
async fn store(
    state: &ChatState,
    caller: &Caller,
    new: &Statements,
    certified: &Certified,
    body: &PublishBody,
    confirmed: bool,
) -> ChatResult<Option<Value>> {
    let fid = &caller.fid;
    let mut tx = state.pool().begin().await?;
    lock(&mut tx, fid).await?;
    let old = Statements::from_items(&load(&mut *tx, fid).await?);
    let change = Change::weigh(caller, old, new.clone(), body.reset)?;
    for st in &change.new.approvals {
        if st.kind == ApprovalKind::Vault
            && let Some(key) = fingerprint(st)
            && was_revoked(&mut tx, fid, &key).await?
        {
            return Err(ChatError::new(
                ChatCode::VaultReplaced,
                "this key of the backup was revoked",
            ));
        }
    }
    if !confirmed && change.needs_step_up(&mut tx, certified).await? {
        return Ok(None);
    }
    let Change {
        before, after, new, ..
    } = &change;
    // The root first: the statements that count are those from it on.
    let (roots, others): (Vec<_>, Vec<_>) =
        (new.approvals.iter()).partition(|s| s.kind == ApprovalKind::Root);
    for st in roots.into_iter().chain(others) {
        let kind = match st.kind {
            ApprovalKind::Root => "root",
            ApprovalKind::Device => "device",
            ApprovalKind::Vault => "vault",
        };
        let text = st.to_jcs().map_err(|_| no_chain())?;
        let session = st.session_id.as_deref();
        insert(
            &mut tx,
            fid,
            kind,
            session,
            text,
            &st.signature.0,
            st.issued_at,
        )
        .await?;
    }
    for st in &new.revocations {
        let text = st.to_jcs().map_err(|_| no_chain())?;
        insert(
            &mut tx,
            fid,
            "revoke",
            None,
            text,
            &st.signature.0,
            st.issued_at,
        )
        .await?;
    }
    let revoked: BTreeSet<_> = new.revocations.iter().flat_map(revoked_keys).collect();
    let vault_keys = change.vault_keys();
    if vault_keys.iter().any(|k| revoked.contains(k)) {
        let all = vault_keys.is_subset(&revoked);
        let keys: Vec<_> = revoked.iter().map(|k| k.to_vec()).collect();
        super::vault::freeze(&mut tx, fid, &keys, body.freeze.as_deref(), all).await?;
    }
    let ended = change.ended();
    let new_root = before.as_ref().is_some_and(|b| b.root != after.root);
    if new_root || !ended.is_empty() {
        super::dm_requests::unpublish_request_key(&mut *tx, fid).await?;
    }
    auth::end_sessions(&mut tx, fid, &ended).await?;
    let changed = flag(&mut tx, fid, Some(after)).await?;
    tx.commit().await?;

    let to_actor = std::slice::from_ref(fid);
    if new_root {
        let data = json!({ "session_id": after.root_session });
        state.publish(to_actor, "device.reset", data).await;
    }
    for session in &ended {
        let data = json!({ "session_id": session, "client_hint": null });
        state.publish(to_actor, "device.remove", data).await;
        // It is stored: what can still fail here is not to keep the others from it.
        if let Err(err) = disconnect(state, fid, session).await {
            tracing::warn!(%fid, code = err.code().as_str(), "removing a revoked device failed");
        }
    }
    announce(state, fid, &changed, true).await?;
    if after.has_session(&caller.session) {
        ensure_personal_group(state, caller).await?;
    }
    Ok(Some(json!({
        "approved": after.sessions(),
        "root": b64u(&after.root),
    })))
}

async fn insert(
    db: &mut PgConnection,
    fid: &str,
    kind: &str,
    session: Option<&str>,
    statement: Vec<u8>,
    signature: &[u8],
    issued_at: u64,
) -> ChatResult<()> {
    sqlx::query(
        "INSERT INTO chat_device_approvals \
         (fid, kind, session_id, statement, signature_hash, issued_at, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (fid, signature_hash) DO NOTHING",
    )
    .bind(fid)
    .bind(kind)
    .bind(session)
    .bind(String::from_utf8(statement).map_err(|_| no_chain())?)
    .bind(Sha256::digest(signature).to_vec())
    .bind(i64::try_from(issued_at).unwrap_or(i64::MAX))
    .bind(now_ms())
    .execute(db)
    .await?;
    Ok(())
}

/// A session of a local actor ended and its device is retired: its connections are closed and
/// its groups get a lease to remove it.
async fn disconnect(state: &ChatState, fid: &str, session: &str) -> ChatResult<()> {
    if let (Some(gateway), Ok(fid), Ok(session)) = (state.gateway(), fid.parse(), session.parse()) {
        gateway.session_ended(&SessionKey::new(fid, session)).await;
    }
    // The gateway's hooks do this too, where they are installed.
    state.device_retired(fid, session).await
}

/// Sets the `approved` flag of every device of a local actor from its statements, announces
/// newly approved devices (`device.approved`) and reconciles the actor's groups.
pub(crate) async fn recompute(state: &ChatState, fid: &str) -> ChatResult<()> {
    let mut tx = state.pool().begin().await?;
    lock(&mut tx, fid).await?;
    let statements = Statements::from_items(&load(&mut *tx, fid).await?);
    let set = ApprovalSet::evaluate(fid, &statements, &View::at(clock()));
    let changed = flag(&mut tx, fid, set.as_ref()).await?;
    tx.commit().await?;
    announce(state, fid, &changed, true).await
}

/// Sets the `approved` flags; returns the devices for which it changed.
async fn flag(
    db: &mut PgConnection,
    fid: &str,
    set: Option<&ApprovalSet>,
) -> ChatResult<Vec<(String, bool)>> {
    let sessions: BTreeSet<String> = set.map_or_else(BTreeSet::new, ApprovalSet::sessions);
    Ok(sqlx::query_as(
        "UPDATE chat_devices SET approved = (session_id = ANY($2)) \
         WHERE fid = $1 AND approved <> (session_id = ANY($2)) RETURNING session_id, approved",
    )
    .bind(fid)
    .bind(sessions.into_iter().collect::<Vec<_>>())
    .fetch_all(db)
    .await?)
}

async fn announce(
    state: &ChatState,
    fid: &str,
    changed: &[(String, bool)],
    local: bool,
) -> ChatResult<()> {
    if changed.is_empty() {
        return Ok(());
    }
    for (session, _) in changed.iter().filter(|(_, approved)| local && *approved) {
        let data = json!({ "session_id": session });
        state
            .publish(&[fid.to_owned()], "device.approved", data)
            .await;
    }
    scope::reconcile_actor(state, fid).await
}

/// A device of a foreign actor made a request; its approval was last asked for at `checked_at`.
/// An unapproved one waits for the answer. For an approved one it is asked in the background, so
/// that a slow provider holds nobody up.
pub(crate) async fn check_if_due(
    state: &ChatState,
    fid: &str,
    approved: bool,
    checked_at: i64,
) -> ChatResult<()> {
    let every = if approved {
        FOREIGN_APPROVED_RECHECK_MS
    } else {
        FOREIGN_RECHECK_MS
    };
    if now_ms() - checked_at <= every || !claim(state, fid, every).await? {
        return Ok(());
    }
    if approved {
        let (state, fid) = (state.clone(), fid.to_owned());
        tokio::spawn(async move { check_in_background(&state, &fid).await });
        return Ok(());
    }
    check_foreign(state, fid).await.map(drop)
}

/// The certificate of a device of `fid` was invalidated: if the actor is a foreign one, asks a
/// moment later what holds for its other devices.
pub(crate) fn ask_after_invalidation(state: &ChatState, fid: &str) {
    if is_local(state, fid) || !state.approvals_enforced() {
        return;
    }
    let (state, fid) = (state.clone(), fid.to_owned());
    tokio::spawn(async move {
        tokio::time::sleep(INVALIDATED_RECHECK).await;
        // Several at the same moment (all other devices signed out) are one question.
        if claim(&state, &fid, 1000).await.unwrap_or(false) {
            check_in_background(&state, &fid).await;
        }
    });
}

/// The approved devices of `fid` as they are now, asked of its provider for a foreign actor.
/// `None` without an approval root.
pub(crate) async fn current(state: &ChatState, fid: &str) -> ChatResult<Option<ApprovalSet>> {
    if is_local(state, fid) {
        let statements = Statements::from_items(&load(state.pool(), fid).await?);
        return Ok(ApprovalSet::evaluate(fid, &statements, &View::at(clock())));
    }
    check_foreign(state, fid).await?.ok_or_else(|| {
        ChatError::new(
            ChatCode::Unavailable,
            "the old account's device approvals cannot be fetched",
        )
    })
}

async fn check_in_background(state: &ChatState, fid: &str) {
    if let Err(err) = check_foreign(state, fid).await {
        tracing::warn!(%fid, code = err.code().as_str(), "checking device approvals failed");
    }
}

/// Whether the caller is the one to ask about `fid` now: nobody did for `every` ms.
async fn claim(state: &ChatState, fid: &str, every: i64) -> ChatResult<bool> {
    let now = now_ms();
    let claimed = sqlx::query(
        "UPDATE chat_devices SET approval_checked_at = $2 \
         WHERE fid = $1 AND approval_checked_at < $3",
    )
    .bind(fid)
    .bind(now)
    .bind(now - every)
    .execute(state.pool())
    .await?;
    Ok(claimed.rows_affected() > 0)
}

/// Asks the provider of a foreign actor for its statements and updates the actor's devices on
/// this host. Without an answer everything stays as it is, and `None` is returned.
async fn check_foreign(state: &ChatState, fid: &str) -> ChatResult<Option<Option<ApprovalSet>>> {
    let Ok(parsed) = fid.parse::<Fid>() else {
        return Ok(Some(None));
    };
    // A blocked server is asked nothing.
    if !super::access::server_admits(state, fid) {
        return Ok(Some(None));
    }
    let peers = state.federation().resolver.peers();
    let answer = match peers.device_approvals(&parsed).await {
        Ok(v) => v,
        Err(err) => {
            tracing::debug!(%fid, %err, "cannot fetch device approvals");
            return Ok(None);
        }
    };
    let Some(items) = answer["items"].as_array() else {
        tracing::debug!(%fid, "an answer without device approvals");
        return Ok(None);
    };
    let statements = Statements::from_items(items);

    let mut tx = state.pool().begin().await?;
    lock(&mut tx, fid).await?;
    let known: Option<(i64, Value, Value)> = sqlx::query_as(
        "SELECT root_issued_at, revocations, overfull FROM chat_foreign_revocations WHERE fid = $1",
    )
    .bind(fid)
    .fetch_optional(&mut *tx)
    .await?;
    let pinned = known.as_ref().and_then(|(_, r, _)| r.as_array());
    let pinned = pinned.map_or_else(Vec::new, |r| Statements::from_items(r).revocations);
    let overfull: Vec<B64> = (known.as_ref())
        .and_then(|(.., k)| serde_json::from_value(k.clone()).ok())
        .unwrap_or_default();
    let mut view = View::at(clock()).pinning(&pinned);
    if !overfull.is_empty() {
        // They are about the root they were stored with.
        view.root = ApprovalSet::evaluate(fid, &statements, &view)
            .filter(|s| {
                let date = i64::try_from(s.root_issued_at).unwrap_or(i64::MAX);
                known.as_ref().is_some_and(|(at, ..)| date == *at)
            })
            .map(|s| (s.root, s.root_issued_at));
        view.overfull = &overfull;
    }
    let set = ApprovalSet::evaluate(fid, &statements, &view);
    if let Some(s) = &set {
        let date = i64::try_from(s.root_issued_at).unwrap_or(i64::MAX);
        if known.as_ref().is_some_and(|(at, ..)| date < *at) {
            tracing::warn!(%fid, "device approvals from before a newer root");
            return Ok(Some(None));
        }
        if !s.overfull().is_empty() || s.is_crowded() {
            // No honest provider has so many. Which one is not kept must not be up to it.
            tracing::warn!(%fid, "too many device revocations: no device is approved");
        }
        if known.is_some() || !s.in_force().is_empty() {
            let overfull: Vec<B64> = s.overfull().iter().map(|k| B64(k.to_vec())).collect();
            sqlx::query(
                "INSERT INTO chat_foreign_revocations (fid, root_issued_at, revocations, overfull) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT (fid) DO UPDATE \
                 SET root_issued_at = EXCLUDED.root_issued_at, revocations = EXCLUDED.revocations, \
                 overfull = EXCLUDED.overfull",
            )
            .bind(fid)
            .bind(date)
            .bind(json!(s.pins()))
            .bind(json!(overfull))
            .execute(&mut *tx)
            .await?;
        }
    }
    let changed = flag(&mut tx, fid, set.as_ref()).await?;
    tx.commit().await?;
    announce(state, fid, &changed, false).await?;
    Ok(Some(set))
}

/// The `device.add` event of a local device (spec §6.3.4): what the prompt on the actor's
/// approved devices shows, and how the session signed in.
pub(crate) async fn device_add_event(
    state: &ChatState,
    fid: &str,
    session: &str,
) -> ChatResult<Value> {
    let row: Option<(Option<String>, Option<String>, Option<String>, i64)> = sqlx::query_as(
        "SELECT s.client_hint, s.sign_in_method, a.session_id, \
         (extract(epoch from s.issued_at) * 1000)::bigint \
         FROM sessions s LEFT JOIN sessions a ON a.id = s.sign_in_approver \
         WHERE s.actor_fid = $1 AND s.session_id = $2 ORDER BY s.issued_at DESC LIMIT 1",
    )
    .bind(fid)
    .bind(session)
    .fetch_optional(state.pool())
    .await?;
    let (hint, method, approver, at) = row.unwrap_or((None, None, None, now_ms()));
    let device: Option<(bool, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT approved, pairing_commitment, pairing_link_proof FROM chat_devices \
         WHERE fid = $1 AND session_id = $2",
    )
    .bind(fid)
    .bind(session)
    .fetch_optional(state.pool())
    .await?;
    let (is_approved, commitment, link_proof) = device.unwrap_or((false, None, None));
    Ok(json!({
        "session_id": session, "client_hint": hint,
        "sign_in_method": method.unwrap_or_else(|| "browser".to_owned()),
        "approver_session": approver, "signed_in_at": at, "approved": is_approved,
        "commitment": commitment, "link_proof": link_proof,
    }))
}
