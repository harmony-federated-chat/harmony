// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Signing out devices and reporting them lost (§4.2.7, §5.10.7). Ending a session is the home
//! server's word; what takes the key of a device away for everybody is a statement signed by
//! another device of the actor (or by the device itself). After it is stored, every group this
//! device is in is told (§4.6.5), so that a server cannot keep it from the others.

use crate::address::check_server_url;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use harmony_core::auth::SessionRecord;
use harmony_core::fid::Fid;
use harmony_e2ee::B64;
use harmony_e2ee::approval::{ApprovalKind, Revocation, Statements};
use harmony_e2ee::wire::DeviceRef;
use harmony_e2ee::{ApprovedDevice, DeviceTrace, OwedRevocation, Revoke, RevokedHere};
use harmony_e2ee::{E2eeEngine, E2eeError, Lookup};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use super::backup::Vaults;
use super::client::ChatClient;
use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::events::Event;
use super::http::Api;
use super::inner::{ClientStorage, Inner};
use crate::certs::HttpCertResolver;
use crate::login::{Hsat, LoginError, SessionsClient, StepUpPrompt};
use crate::rt::Instant;

/// How long signing out waits for the statement before it goes on without.
const OWN_LIMIT: Duration = Duration::from_secs(3);
/// How much of that the other servers get to hear of it.
const RETIRE_LIMIT: Duration = Duration::from_secs(1);
/// How long the server may take to say who signed out a device.
const ASK_LIMIT: Duration = Duration::from_secs(10);
/// How often a statement is signed anew because the server's list changed meanwhile.
const TRIES: u32 = 4;
/// How long a loss waits for the backup key that another device has made a moment ago, over all
/// tries.
const KEY_WAIT: Duration = Duration::from_secs(6);
/// How old a backup key is at most that may still be on its way (ms).
const NEW_KEY_MS: u64 = 10 * 60 * 1000;
/// How long to look at the certificates that say which sessions have ended.
const CERT_WAIT: Duration = Duration::from_secs(2);
/// The same when nobody waits for it.
const LATER_CERT_WAIT: Duration = Duration::from_secs(60);
/// A host ends a session a moment before the statement about it is stored.
const REMOVAL_WAIT: Duration = Duration::from_secs(3);
/// How far apart, for each member of the group, those who heard of a removal or a revocation ask
/// the person's provider: it gets about 50 questions a second from a large group.
const ASK_APART: Duration = Duration::from_millis(20);
/// The longest they wait for that.
const ASK_SPREAD: Duration = Duration::from_secs(60);
/// Rounds of telling the groups, with a growing pause, before it waits for the next connection.
const TELL_ROUNDS: u32 = 5;

/// Sessions that were signed out, whose keys are still to be taken away.
const TO_SIGN_OUT: &str = "sign-out-owed/";
/// Sessions of which it is not known yet whether they have ended.
const TO_LOOK_AT: &str = "sign-out-unsure/";
/// Set once this device has looked for keys that other devices left over.
const LOOKED: &str = "sign-out-looked";
/// The names of the actor's sessions, for the screen of a device that was signed out.
const NAMES: &str = "session-names";
/// Names kept of sessions that have ended.
const MAX_NAMES: usize = 200;

/// A wait by chance, so that the `members` of a group do not all ask at the same moment.
fn my_turn(members: usize) -> Duration {
    let all = ASK_APART.saturating_mul(u32::try_from(members).unwrap_or(u32::MAX));
    all.min(ASK_SPREAD).mul_f64(rand::random())
}

/// What became of the key of a device that was signed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRemoval {
    /// It is revoked: nobody believes it any more.
    Revoked,
    /// It had no approved key, so there was nothing to take away.
    NoKey,
    /// The session has ended, but the statement could not be stored: the key still counts. The
    /// client tries again when it connects the next time.
    Pending,
    /// The session has ended, but the server is too old to take the key away. After a loss, a
    /// fresh start is the safe way.
    Unsupported,
    /// The session has ended, but this device is not approved itself and cannot take away keys:
    /// the key still counts. The client makes up for it once this device is approved.
    NotApproved,
}

/// The backup key after a device was lost, which knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LostBackup {
    /// There is no key backup.
    None,
    /// The lost device knows the current backup key; it still counts.
    Known,
    /// It has a new key, which the lost device does not know. Nothing is left to do.
    Replaced,
    /// It has a new key, but the user had a recovery code or a passkey for the old one: they need
    /// a new one ([`ChatClient::vault_create_recovery_code`], [`ChatClient::vault_add_passkey`]).
    /// That can wait; [`super::VaultStatus::needs_new_way`] says so until it is done.
    NeedsNewWay,
    /// Whether this device holds the current backup key could not be told, or it does not, also
    /// after a few seconds in which a new one could have arrived. So no backup key was touched.
    /// Once it has the key, [`ChatClient::replace_backup_key`] makes up for it.
    Unchecked,
}

/// What came of [`ChatClient::report_lost`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LostReport {
    /// What became of the keys.
    pub key: KeyRemoval,
    /// The sessions that were signed out: the lost ones, and those approved through them that
    /// the user does not know.
    pub sessions: Vec<String>,
    /// The backup key.
    pub backup: LostBackup,
}

/// What came of [`ChatClient::sign_out_others`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OthersSignedOut {
    /// How many sessions were ended.
    pub count: usize,
    /// What became of their keys.
    pub key: KeyRemoval,
}

/// Which device signed this one out, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOutBy {
    /// The session that signed it. This device's own after a normal sign-out.
    pub session_id: Option<String>,
    /// Its name, if this device saw it in the list of sessions before.
    pub name: Option<String>,
    /// When it was signed (ms), as the statement says.
    pub at: u64,
    /// `signed_out` or `lost`.
    pub reason: String,
}

/// Whose keys to take away.
#[derive(Default)]
struct Target {
    sessions: BTreeSet<String>,
    /// Every session but this one.
    others: bool,
    /// Lost: the devices approved through them that stay.
    lost: Option<BTreeSet<String>>,
    /// Only the backup key is replaced, whoever knows it.
    backup: bool,
}

/// What a request does about the backup key.
struct BackupPlan {
    /// Revoke every backup key that counts.
    revoke: bool,
    /// Register a new one with it.
    replace: bool,
    /// The vault that is frozen.
    freeze: Option<String>,
    /// What it comes to when the request is stored.
    after: LostBackup,
}

struct Taken {
    key: KeyRemoval,
    statements: Vec<Revocation>,
    /// All sessions meant, also those that lose their key only by being approved through a lost
    /// one.
    sessions: BTreeSet<String>,
    backup: LostBackup,
}

/// The statements of `fid` at its provider, and whether the provider takes revocations.
pub(crate) async fn served(api: &Api, fid: &str) -> ChatResult<(Statements, bool)> {
    let answer = api.get(&api_path!("/approvals/{}", fid)).await?;
    Ok(read_served(&answer))
}

fn read_served(answer: &Value) -> (Statements, bool) {
    let statements = answer["items"]
        .as_array()
        .map_or_else(Statements::default, |a| Statements::from_items(a));
    (statements, answer["revocations"] == true)
}

/// Whether the user did not confirm what they were asked, or this session is over itself.
fn not_confirmed(err: &ChatError) -> bool {
    matches!(
        err,
        ChatError::StepUpRequired { .. }
            | ChatError::Protocol(_)
            | ChatError::Closed
            | ChatError::SessionExpired
            | ChatError::Api { status: 401, .. }
    )
}

fn names<S: ClientStorage>(engine: &E2eeEngine<S>) -> ChatResult<BTreeMap<String, String>> {
    let raw = engine.storage().get(NAMES)?;
    Ok(raw
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default())
}

fn signed_out_here<S: ClientStorage>(
    engine: &E2eeEngine<S>,
    statements: &Statements,
) -> ChatResult<Option<SignedOutBy>> {
    let Some(found) = engine.revoked_here(statements)? else {
        return Ok(None);
    };
    Ok(Some(with_name(found, &names(engine)?)))
}

fn with_name(found: RevokedHere, names: &BTreeMap<String, String>) -> SignedOutBy {
    SignedOutBy {
        name: (found.by_session.as_ref()).and_then(|s| names.get(s).cloned()),
        session_id: found.by_session,
        at: found.at,
        reason: found.reason,
    }
}

/// What a device that was signed out may keep, to ask later who did it: no key and no message is
/// in it ([`ChatClient::signed_out_trace`]).
#[derive(Debug, Serialize, Deserialize)]
pub struct SignedOutTrace {
    server: String,
    device: DeviceTrace,
    names: BTreeMap<String, String>,
}

impl SignedOutTrace {
    /// As [`signed_out_by`].
    ///
    /// # Errors
    ///
    /// If the server cannot be reached.
    pub async fn signed_out_by(&self) -> ChatResult<Option<SignedOutBy>> {
        let served = ask_signed_out(&self.server, self.device.fid()).await?;
        let found = self.device.revoked(&served, super::now_ms())?;
        Ok(found.map(|found| with_name(found, &self.names)))
    }
}

/// Who signed out the device whose key storage this is, asked without its session, which the
/// server does not know any more. `None` if no statement says so: the session just ended.
///
/// # Errors
///
/// If the storage holds no device, or the server at `server_url` cannot be reached.
pub async fn signed_out_by<S: ClientStorage>(
    server_url: &str,
    storage: S,
) -> ChatResult<Option<SignedOutBy>> {
    let engine = E2eeEngine::load(storage, Box::new(super::now_ms))?;
    let served = ask_signed_out(server_url, &engine.device().fid).await?;
    signed_out_here(&engine, &served)
}

/// What may be kept of the device whose key storage this is once that is deleted, to ask who
/// signed it out ([`SignedOutTrace`]), for an application without a running client.
///
/// # Errors
///
/// If the storage holds no device.
pub fn signed_out_trace<S: ClientStorage>(
    server_url: &str,
    storage: S,
) -> ChatResult<SignedOutTrace> {
    let engine = E2eeEngine::load(storage, Box::new(super::now_ms))?;
    Ok(SignedOutTrace {
        server: server_url.to_owned(),
        device: engine.trace()?,
        names: names(&engine)?,
    })
}

/// The statements of `fid`, asked without a session.
async fn ask_signed_out(server_url: &str, fid: &str) -> ChatResult<Statements> {
    let asked = fetch_signed_out(server_url, fid);
    (crate::rt::timeout(ASK_LIMIT, asked).await)
        .unwrap_or_else(|_| Err(ChatError::Timeout("who signed out this device".into())))
}

async fn fetch_signed_out(server_url: &str, fid: &str) -> ChatResult<Statements> {
    let url = format!(
        "{}{}{}",
        server_url.trim_end_matches('/'),
        super::http::BASE_PATH,
        api_path!("/approvals/{}", fid)
    );
    check_server_url(server_url)?;
    let http = super::http_client().map_err(ChatError::Transport)?;
    let response = http.get(url).send().await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    if !status.is_success() {
        return Err(ChatError::from_response(status.as_u16(), None, &bytes));
    }
    let answer: Value =
        serde_json::from_slice(&bytes).map_err(|e| ChatError::protocol(e.to_string()))?;
    Ok(read_served(&answer).0)
}

impl<S: ClientStorage> Inner<S> {
    async fn sessions(&self) -> ChatResult<SessionsClient> {
        let hsat = Hsat::new(self.api.token().await?);
        Ok(SessionsClient::new(
            self.api.http().clone(),
            self.api.server(),
            hsat,
        )?)
    }

    /// Where the backup key stands if nothing is done about it.
    async fn backup_key(&self) -> LostBackup {
        let Ok(held) = self.engine.lock().await.vault_id() else {
            return LostBackup::Unchecked;
        };
        match self.vaults().await {
            // The key of a backup that was deleted may count all the same.
            Ok(None) => match served(&self.api, &self.me.fid).await {
                Ok((now, _)) => {
                    let counts = self.engine.lock().await.backup_key_registered(&now);
                    if counts.unwrap_or(false) {
                        LostBackup::Known
                    } else {
                        LostBackup::None
                    }
                }
                Err(_) => LostBackup::Unchecked,
            },
            Ok(Some(v))
                if v.in_use().is_none() || held == v.in_use().map(|v| v.vault_id.clone()) =>
            {
                LostBackup::Known
            }
            _ => LostBackup::Unchecked,
        }
    }

    /// Whether the backup in use has another key than this device, which was registered only just
    /// now: then it arrives here by itself in a moment.
    async fn waits_for_new_key(
        &self,
        current: &Statements,
        vaults: Option<&Vaults>,
    ) -> ChatResult<bool> {
        let Some(in_use) = vaults.and_then(Vaults::in_use) else {
            return Ok(false);
        };
        let registered = (current.approvals.iter())
            .filter(|s| s.kind == ApprovalKind::Vault)
            .map(|s| s.issued_at)
            .max();
        Ok(
            registered.is_some_and(|at| at.saturating_add(NEW_KEY_MS) > super::now_ms())
                && self.engine.lock().await.vault_id()?.as_ref() != Some(&in_use.vault_id),
        )
    }

    /// What to do about the backup key, which the devices `lost` may know. Also puts the keys held
    /// here in their places by `current`, so that a new one can be prepared. That can become a
    /// newer list. `waited`: how long a key was waited for so far.
    async fn plan_backup(
        &self,
        current: &mut Statements,
        lost: &BTreeSet<String>,
        whoever: bool,
        waited: &mut Duration,
    ) -> ChatResult<BackupPlan> {
        let nothing = |after| BackupPlan {
            revoke: false,
            replace: false,
            freeze: None,
            after,
        };
        // The lost device must go, also if the backup cannot be looked at.
        let mut tries = 0;
        let (since, before) = (Instant::now(), *waited);
        let vaults = loop {
            tries += 1;
            match self.look_at_backup(current).await {
                Ok(vaults) => {
                    let waits = before + since.elapsed() < KEY_WAIT
                        && self.waits_for_new_key(current, vaults.as_ref()).await?
                        && (whoever
                            || (self.engine.lock().await).may_know_backup(current, lost)?);
                    if !waits {
                        break vaults;
                    }
                    tries = 0;
                    // Another device has just replaced the key for a loss of its own, and the
                    // device lost here may have got the new one.
                    crate::rt::sleep(Duration::from_millis(300)).await;
                    if let Ok((now, _)) = served(&self.api, &self.me.fid).await {
                        *current = now;
                    }
                    *waited = before + since.elapsed();
                }
                Err(err) if tries < TRIES => {
                    tracing::debug!(%err, "looking at the key backup again");
                    crate::rt::sleep(Duration::from_millis(300)).await;
                }
                Err(err) if whoever => return Err(err),
                Err(err) => {
                    tracing::warn!(%err, "cannot look at the key backup");
                    return Ok(nothing(LostBackup::Unchecked));
                }
            }
        };
        let Some(vaults) = vaults else {
            // Keys of vaults that were deleted: nothing needs them, and the lost device has them.
            return Ok(BackupPlan {
                revoke: true,
                ..nothing(LostBackup::None)
            });
        };
        let after = |needs: bool| {
            if needs {
                LostBackup::NeedsNewWay
            } else {
                LostBackup::Replaced
            }
        };
        if !whoever && !(self.engine.lock().await).may_know_backup(current, lost)? {
            // Another device was quicker. Its key arrives here by itself.
            return Ok(nothing(after(vaults.needs_new_way())));
        }
        let in_use = vaults.in_use().map(|v| v.vault_id.clone());
        if in_use.is_some() {
            let engine = self.engine.lock().await;
            if engine.vault_id()? != in_use {
                return if whoever {
                    Err(ChatError::BackupKeyMissing)
                } else {
                    Ok(nothing(LostBackup::Unchecked))
                };
            }
            // Only a key that counts can be revoked.
            if engine.vault_key_unregistered(current)? {
                super::approval::register_vault(&self.api, &engine, current).await;
                *current = served(&self.api, &self.me.fid).await?.0;
                if engine.vault_key_unregistered(current)? {
                    return Ok(nothing(LostBackup::Known));
                }
            }
        }
        Ok(BackupPlan {
            revoke: true,
            replace: true,
            freeze: in_use,
            after: after(vaults.has_ways()),
        })
    }

    /// The approved sessions that ended for good: the server gave up their certificates and
    /// lists them no more. One that is offline or has expired is not: it can come back.
    /// Those of which this could not be told in `time` are the second set.
    async fn ended(
        &self,
        approved: &BTreeSet<String>,
        all: &Statements,
        time: Duration,
    ) -> (BTreeSet<String>, BTreeSet<String>) {
        let ended = Mutex::new(BTreeSet::new());
        let mut unsure = approved.clone();
        unsure.remove(&self.me.session_id);
        let unsure = Mutex::new(unsure);
        let look = async {
            let (Ok(listed), Ok(fid)) = (self.sessions_listed().await, self.me.fid.parse::<Fid>())
            else {
                return;
            };
            unsure.lock().await.retain(|s| !listed.contains(s));
            let resolver = HttpCertResolver::new(self.api.http().clone())
                .with_server(fid.domain(), self.api.server());
            // It had a certificate when it was approved.
            let since = |session: &String| {
                (all.approvals.iter())
                    .filter(|s| s.session_id.as_ref() == Some(session))
                    .map(|s| s.issued_at / 1000)
                    .max()
            };
            let (resolver, fid, ended, unsure) = (&resolver, &fid, &ended, &unsure);
            // Side by side: one with a long history does not take the time of the others.
            let questions = (approved.iter())
                .filter(|s| **s != self.me.session_id && !listed.contains(*s))
                .filter_map(|s| Some((s, since(s)?, s.parse().ok()?)))
                .map(|(session, since, id)| async move {
                    let answer = match resolver.session_was_ended(fid, &id, since).await {
                        Ok(answer) => answer,
                        Err(why) => {
                            tracing::warn!(%session, %why, "cannot tell whether it ended");
                            return;
                        }
                    };
                    unsure.lock().await.remove(session);
                    if answer {
                        ended.lock().await.insert(session.clone());
                    }
                });
            futures_util::future::join_all(questions).await;
        };
        if crate::rt::timeout(time, look).await.is_err() {
            tracing::warn!("no time to look at all sessions that may have ended");
        }
        (ended.into_inner(), unsure.into_inner())
    }

    /// Remembers which of the `approved` sessions are still to be looked at
    /// ([`Self::look_at_unsure_soon`]).
    async fn note_unsure(&self, unsure: &BTreeSet<String>) -> ChatResult<()> {
        let engine = self.engine.lock().await;
        let before = Self::noted(&engine, TO_LOOK_AT)?;
        if before.iter().eq(unsure) {
            return Ok(());
        }
        for session in before.iter().filter(|s| !unsure.contains(*s)) {
            engine.storage().delete(&format!("{TO_LOOK_AT}{session}"))?;
        }
        for session in unsure {
            engine
                .storage()
                .put(&format!("{TO_LOOK_AT}{session}"), b"1")?;
        }
        Self::save(&engine);
        Ok(())
    }

    /// Looks again at the sessions of which it could not be told in time whether they have ended,
    /// with a growing pause; the next connection goes on with it.
    fn look_at_unsure_soon(self: &Arc<Self>) {
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            for round in 0..TELL_ROUNDS {
                match this.look_at_unsure().await {
                    Ok(true) => return,
                    Ok(false) => {}
                    Err(err) => tracing::debug!(%err, "looking for ended sessions failed"),
                }
                crate::rt::sleep(Duration::from_secs(2 << round)).await;
            }
        });
    }

    /// Whether nothing is left to look at. The keys of those that have ended are taken away.
    async fn look_at_unsure(self: &Arc<Self>) -> ChatResult<bool> {
        let noted = Self::noted(&*self.engine.lock().await, TO_LOOK_AT)?;
        if noted.is_empty() {
            return Ok(true);
        }
        if self.is_waiting() {
            return Ok(false);
        }
        let (statements, _) = served(&self.api, &self.me.fid).await?;
        let approved = (self.engine.lock().await).approved_sessions(&statements)?;
        let left = (noted.into_iter())
            .filter(|s| approved.contains(s))
            .collect();
        let (ended, unsure) = self.ended(&left, &statements, LATER_CERT_WAIT).await;
        if !ended.is_empty() {
            // From here on they are owed like any other sign-out.
            self.owe_sign_out(&ended, true).await?;
        }
        self.note_unsure(&unsure).await?;
        if !ended.is_empty() {
            let target = Target {
                sessions: ended,
                ..Target::default()
            };
            self.after_sign_out(&target).await?;
        }
        Ok(unsure.is_empty())
    }

    /// The approved sessions by these statements, and those that `target` means: for a loss also
    /// whom the lost devices let in and the user does not want. `None` if this actor has no root.
    async fn meant(
        &self,
        target: &Target,
        statements: &Statements,
    ) -> ChatResult<Option<(BTreeSet<String>, BTreeSet<String>)>> {
        let engine = self.engine.lock().await;
        let approved = match engine.approved_sessions(statements) {
            Ok(approved) => approved,
            Err(E2eeError::NotApproved(_)) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let mut sessions = target.sessions.clone();
        if let Some(stay) = &target.lost {
            let through = (engine
                .approved_through(statements, &target.sessions)?
                .into_iter())
            .filter(|d| !d.current && !stay.contains(&d.session_id));
            sessions.extend(through.map(|d| d.session_id));
        }
        Ok(Some((approved, sessions)))
    }

    async fn sessions_listed(&self) -> ChatResult<BTreeSet<String>> {
        let list = self.sessions().await?.list().await?;
        Ok(list.into_iter().filter_map(|s| s.session_id).collect())
    }

    /// Signs and stores what takes away the keys of `target`.
    #[allow(clippy::too_many_lines)]
    async fn take_away(&self, target: &Target, prompt: &StepUpPrompt) -> ChatResult<Taken> {
        let own_only = !target.others
            && (target.sessions.iter()).all(|session| *session == self.me.session_id);
        let mut taken = Taken {
            key: KeyRemoval::NoKey,
            statements: Vec::new(),
            sessions: target.sessions.clone(),
            backup: LostBackup::None,
        };
        let about_backup = target.lost.is_some() || target.backup;
        let mut with_ended = !own_only;
        let mut looked_again = false;
        let mut attempt = 0;
        let mut waited = Duration::ZERO;
        loop {
            attempt += 1;
            let (mut statements, supported) = served(&self.api, &self.me.fid).await?;
            if !supported {
                taken.key = KeyRemoval::Unsupported;
                // Whom a lost device let in is thrown out all the same.
                if let Ok(Some((_, sessions))) = self.meant(target, &statements).await {
                    taken.sessions = sessions;
                }
                if about_backup {
                    taken.backup = self.backup_key().await;
                }
                return Ok(taken);
            }
            let read = (!about_backup && !looked_again).then(|| statements.clone());
            let mut meant = self.meant(target, &statements).await?;
            // One that waits for approval can sign nothing, so there is nothing to plan either.
            if let Some((_, sessions)) =
                meant.take_if(|(approved, _)| !approved.contains(&self.me.session_id))
            {
                taken.sessions = sessions;
            }
            let mut plan = None;
            if about_backup && let Some((_, sessions)) = &meant {
                let made = self
                    .plan_backup(&mut statements, sessions, target.backup, &mut waited)
                    .await?;
                taken.backup = made.after;
                plan = Some(made);
                // It may have read a newer list, with a device that was let in meanwhile.
                meant = self.meant(target, &statements).await?;
            }
            let Some((approved, sessions)) = meant else {
                taken.key = KeyRemoval::NotApproved;
                if about_backup {
                    taken.backup = self.backup_key().await;
                }
                return Ok(taken);
            };
            taken.sessions = sessions;
            let revoke = plan.as_ref().is_some_and(|p| p.revoke);
            let replace = plan.as_ref().is_some_and(|p| p.replace);
            let mut what = Revoke {
                sessions: target.sessions.clone(),
                // Without a loss, everybody else stays.
                lost: if target.backup {
                    Some(approved.clone())
                } else {
                    target.lost.clone()
                },
                leave_backup: !revoke,
                replace_backup: revoke,
                ..Revoke::default()
            };
            if target.others {
                let others = approved.iter().filter(|s| **s != self.me.session_id);
                what.sessions.extend(others.cloned());
            }
            if with_ended {
                let (ended, unsure) = self.ended(&approved, &statements, CERT_WAIT).await;
                what.ended = ended;
                self.note_unsure(&unsure).await?;
            }
            if !about_backup {
                taken.sessions.clone_from(&what.sessions);
            }
            // Noted before it goes out: whatever fails from here on, the groups are told once the
            // list has it, and a new backup key comes into use. A device that signs itself out
            // cannot tell them any more. All under one lock, or the new key could be dropped in
            // between as one that was never sent.
            let (signed, new_key, noted) = {
                let engine = self.engine.lock().await;
                let new_key = replace.then(|| engine.prepare_vault()).transpose()?;
                let signed = engine.revoke(&statements, &what);
                if replace && !matches!(&signed, Ok(s) if !s.is_empty()) && !engine.has_signed()? {
                    engine.drop_prepared_vault()?;
                }
                let signed = match signed {
                    Ok(signed) => signed,
                    Err(E2eeError::NotApproved(_)) => {
                        drop(engine);
                        taken.key = KeyRemoval::NotApproved;
                        if about_backup {
                            taken.backup = self.backup_key().await;
                        }
                        return Ok(taken);
                    }
                    Err(err) => return Err(err.into()),
                };
                if signed.is_empty() {
                    // Also if another device was quicker.
                    taken.key = KeyRemoval::NoKey;
                    return Ok(taken);
                }
                if !own_only {
                    engine.note_signed(&signed)?;
                }
                let noted = (!own_only).then(|| Self::save_for_good(&engine));
                (signed, new_key, noted)
            };
            if let Some(noted) = noted {
                noted.await?;
            }
            let mut statements: Vec<Value> = Vec::new();
            for r in &signed {
                statements.push(serde_json::to_value(r).map_err(ChatError::crypto)?);
            }
            if let Some(st) = &new_key {
                statements.push(serde_json::to_value(st).map_err(ChatError::crypto)?);
            }
            let mut body = json!({ "statements": statements });
            if let Some(id) = plan.and_then(|p| p.freeze) {
                body["freeze"] = json!(id);
            }
            let stored = self
                .api
                .sensitive_with(Method::POST, "/me/approvals", Some(&body), prompt)
                .await;
            if let Err(err) = &stored
                && (matches!(err, ChatError::StepUpRequired { .. })
                    || matches!(err, ChatError::Api { status, .. } if *status < 500))
            {
                let engine = self.engine.lock().await;
                engine.forget_signed(&signed)?;
                // An earlier request with the same key may have arrived.
                if replace && !engine.has_signed()? {
                    engine.drop_prepared_vault()?;
                }
                Self::save(&engine);
            }
            // A named key may have signed something since the list was read. What the statement does
            // not keep needs a confirmation (§5.10.7), but the user is not to lose it, nor asked.
            if matches!(&stored, Err(ChatError::StepUpRequired { .. }))
                && let Some(read) = read
            {
                looked_again = true;
                if matches!(served(&self.api, &self.me.fid).await, Ok((now, _)) if now != read) {
                    tracing::debug!("signing the revocation again with the statements of now");
                    continue;
                }
            }
            match stored {
                Ok(_) => {
                    let gone = |s: &String| approved.contains(s);
                    // Of a lost device without a key, only the backup key was taken away.
                    if !about_backup || taken.sessions.iter().any(gone) {
                        taken.key = KeyRemoval::Revoked;
                    }
                    taken.statements = signed;
                    return Ok(taken);
                }
                // The server does not see one of the others as ended. They are extra.
                Err(ChatError::StepUpRequired { .. })
                    if target.lost.is_none() && !what.ended.is_empty() =>
                {
                    with_ended = false;
                }
                // Another device of the actor signed something since the list was read.
                Err(err)
                    if attempt < TRIES
                        && matches!(
                            err.code(),
                            Some(
                                ChatErrorCode::StaleApprovals
                                    | ChatErrorCode::VaultReplaced
                                    | ChatErrorCode::ValidationFailed
                                    | ChatErrorCode::SignatureInvalid
                            )
                        ) =>
                {
                    tracing::debug!(%err, "signing the revocation again");
                    crate::rt::sleep(Duration::from_millis(100)).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Reads what the provider stored: this device keeps to it whatever is served later, and
    /// every group is told of the revocations that this device signed.
    async fn settle_signed(&self) -> ChatResult<()> {
        if !self.engine.lock().await.has_signed()? {
            return Ok(());
        }
        let (statements, _) = served(&self.api, &self.me.fid).await?;
        self.settle_own(&statements).await
    }

    /// [`Self::settle_signed`] again, with a growing pause, before it waits for the next
    /// connection.
    fn settle_signed_soon(self: &Arc<Self>) {
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            for round in 0..TELL_ROUNDS {
                crate::rt::sleep(Duration::from_secs(2 << round)).await;
                match this.settle_signed().await {
                    Ok(()) => return,
                    Err(err) => tracing::debug!(%err, "a revocation is not confirmed yet"),
                }
            }
        });
    }

    /// Tells the other servers this client uses that `sessions` are gone, so that they take them
    /// out of their groups now and not when they next ask the provider (§5.10.6).
    async fn retire_elsewhere(&self, sessions: &BTreeSet<String>) {
        let hosts = self.registry.upgrade().map_or_else(Vec::new, |r| r.all());
        let calls = (hosts.iter().filter(|h| !h.home))
            .flat_map(|host| sessions.iter().map(move |session| (host, session)))
            .map(|(host, session)| async move {
                let path = api_path!("/me/devices/{}/retire", session);
                match host.api.post(&path, &Value::Null).await {
                    Err(err) if err.code() != Some(&ChatErrorCode::NotFound) => {
                        tracing::warn!(%err, host = %host.host, "retiring a device failed");
                    }
                    _ => {}
                }
            });
        futures_util::future::join_all(calls).await;
    }

    fn retire_elsewhere_soon(self: &Arc<Self>, sessions: BTreeSet<String>) {
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            this.retire_elsewhere(&sessions).await;
        });
    }

    async fn settle_taken(self: &Arc<Self>, taken: &Taken) {
        if !taken.statements.is_empty()
            && let Err(err) = self.settle_signed().await
        {
            tracing::warn!(%err, "cannot tell the groups of a revocation yet");
            self.settle_signed_soon();
        }
        // The rest of a new backup key: without a way to open the old one, all of it.
        if taken.backup != LostBackup::None
            && let Err(err) = self.settle_backup().await
        {
            tracing::warn!(%err, "the new key backup is not complete yet");
            self.settle_backup_soon();
        }
    }

    /// [`Self::take_away`] for a loss, and what follows from it.
    async fn take_away_lost(
        self: &Arc<Self>,
        target: &Target,
        prompt: &StepUpPrompt,
    ) -> ChatResult<Taken> {
        match self.take_away(target, prompt).await {
            Ok(taken) => {
                self.settle_taken(&taken).await;
                Ok(taken)
            }
            Err(err) => {
                // The server may have stored it all the same.
                self.settle_signed_soon();
                Err(err)
            }
        }
    }

    /// Takes away the keys of sessions that have ended already; what fails is owed.
    async fn after_sign_out(self: &Arc<Self>, target: &Target) -> ChatResult<KeyRemoval> {
        self.retire_elsewhere_soon(target.sessions.clone());
        match self
            .take_away(target, &StepUpPrompt::with_proof(None))
            .await
        {
            Ok(mut taken) => {
                self.settle_taken(&taken).await;
                // After a fresh start nothing is left of it at an old server either.
                if taken.key == KeyRemoval::Unsupported
                    && self.none_counts(&target.sessions).await.unwrap_or(false)
                {
                    taken.key = KeyRemoval::NoKey;
                }
                match taken.key {
                    KeyRemoval::Unsupported => {}
                    // Once this device is approved it makes up for it.
                    KeyRemoval::NotApproved => self.tell_pending(&*self.engine.lock().await)?,
                    _ => self.owe_sign_out(&target.sessions, false).await?,
                }
                Ok(taken.key)
            }
            Err(err) => {
                tracing::warn!(%err, "taking away the key of a signed-out device failed");
                self.tell_pending(&*self.engine.lock().await)?;
                Ok(KeyRemoval::Pending)
            }
        }
    }

    /// Whether the provider's statements approve none of `sessions`.
    async fn none_counts(&self, sessions: &BTreeSet<String>) -> ChatResult<bool> {
        let (statements, _) = served(&self.api, &self.me.fid).await?;
        let approved = (self.engine.lock().await).approved_sessions(&statements)?;
        Ok(approved.is_disjoint(sessions))
    }

    fn owed_sign_outs(engine: &E2eeEngine<S>) -> ChatResult<Vec<String>> {
        Self::noted(engine, TO_SIGN_OUT)
    }

    fn noted(engine: &E2eeEngine<S>, at: &str) -> ChatResult<Vec<String>> {
        Ok((engine.storage().scan(at)?.into_iter())
            .map(|(key, _)| key[at.len()..].to_owned())
            .collect())
    }

    fn tell_pending(&self, engine: &E2eeEngine<S>) -> ChatResult<()> {
        let sessions = Self::owed_sign_outs(engine)?;
        self.emit(Event::SignOutsPending { sessions });
        Ok(())
    }

    async fn owe_sign_out(&self, sessions: &BTreeSet<String>, owed: bool) -> ChatResult<()> {
        let engine = self.engine.lock().await;
        for session in sessions {
            let key = format!("{TO_SIGN_OUT}{session}");
            if owed {
                engine.storage().put(&key, b"1")?;
            } else {
                engine.storage().delete(&key)?;
            }
        }
        Self::save(&engine);
        Ok(())
    }

    /// What is left of earlier sign-outs, once the home server is connected: the statements that
    /// could not be stored, and the names of the sessions for later.
    pub(crate) fn finish_sign_outs_soon(self: &Arc<Self>) {
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            if let Err(err) = this.settle_signed().await {
                tracing::warn!(%err, "an earlier revocation is not confirmed yet");
                this.settle_signed_soon();
            }
            if let Err(err) = this.finish_sign_outs().await {
                tracing::warn!(%err, "finishing earlier sign-outs failed");
            }
            if let Err(err) = this.note_left_over().await {
                tracing::debug!(%err, "looking for what other devices left over failed");
            }
            this.look_at_unsure_soon();
        });
    }

    async fn finish_sign_outs(self: &Arc<Self>) -> ChatResult<()> {
        // Before the list: one that is signed out while the list is on its way is still in it.
        let before = Self::owed_sign_outs(&*self.engine.lock().await)?;
        let list = self.sessions().await?.list().await?;
        Self::keep_names(&*self.engine.lock().await, &list)?;
        let mut owed: BTreeSet<String> = before.iter().cloned().collect();
        // One that goes on was not signed out: ending it failed.
        let going_on: BTreeSet<String> = (list.into_iter().filter_map(|s| s.session_id))
            .filter(|s| owed.remove(s))
            .collect();
        self.owe_sign_out(&going_on, false).await?;
        if !owed.is_empty() && !self.is_waiting() {
            let target = Target {
                sessions: owed,
                ..Target::default()
            };
            self.after_sign_out(&target).await?;
        }
        let engine = self.engine.lock().await;
        if Self::owed_sign_outs(&engine)? != before {
            self.tell_pending(&engine)?;
        }
        Ok(())
    }

    /// Once in the life of an approved device: every other approved session is to be looked at,
    /// whether it ended while its key still counts ([`Self::look_at_unsure_soon`]). Whoever owed
    /// the removal of a key may have been signed out itself.
    async fn note_left_over(&self) -> ChatResult<()> {
        if self.is_waiting() || self.engine.lock().await.storage().get(LOOKED)?.is_some() {
            return Ok(());
        }
        let (statements, supported) = served(&self.api, &self.me.fid).await?;
        let mut approved = (self.engine.lock().await).approved_sessions(&statements)?;
        if !supported || !approved.remove(&self.me.session_id) {
            return Ok(());
        }
        approved.extend(Self::noted(&*self.engine.lock().await, TO_LOOK_AT)?);
        self.note_unsure(&approved).await?;
        let engine = self.engine.lock().await;
        engine.storage().put(LOOKED, b"1")?;
        Self::save(&engine);
        Ok(())
    }

    fn keep_names(engine: &E2eeEngine<S>, list: &[SessionRecord]) -> ChatResult<()> {
        let mut names = names(engine)?;
        let before = names.clone();
        for s in list {
            if let (Some(session), Some(name)) = (&s.session_id, &s.client_hint) {
                names.insert(session.clone(), name.clone());
            }
        }
        let listed = |id: &String| list.iter().any(|s| s.session_id.as_ref() == Some(id));
        while names.len() > MAX_NAMES.max(list.len()) {
            let Some(old) = names.keys().find(|id| !listed(id)).cloned() else {
                break;
            };
            names.remove(&old);
        }
        if names != before {
            let raw = serde_json::to_vec(&names).map_err(ChatError::crypto)?;
            engine.storage().put(NAMES, &raw)?;
            Self::save(engine);
        }
        Ok(())
    }

    // ---- when this device is the one -------------------------------------------

    async fn signed_out_by(&self) -> ChatResult<Option<SignedOutBy>> {
        // Without the session, which has ended.
        let answer: Value = (self.registry.upgrade().ok_or(ChatError::Closed)?)
            .anonymous_get(&self.host, &api_path!("/approvals/{}", self.me.fid))
            .await?;
        signed_out_here(&*self.engine.lock().await, &read_served(&answer).0)
    }

    /// Tells the application who ended this session, if a statement says so. The one who did it
    /// ends the session first and signs the statement then.
    pub(crate) fn look_who_signed_out(self: &Arc<Self>) {
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            for round in 0..TELL_ROUNDS {
                crate::rt::sleep(Duration::from_secs(1 << round)).await;
                match this.signed_out_by().await {
                    Ok(Some(by)) => {
                        // A sign-out by the user of this device is no news to them.
                        if by.session_id.as_ref() != Some(&this.me.session_id) {
                            this.emit(Event::SignedOut(by));
                        }
                        return;
                    }
                    Ok(None) => {}
                    Err(err) => tracing::debug!(%err, "cannot ask who signed out this device"),
                }
            }
        });
    }

    // ---- telling the groups (§4.6.5) ----------------------------------------

    /// Tells the groups at this host of the revocations they are owed.
    pub(crate) fn tell_revocations_soon(self: &Arc<Self>) {
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            // One at a time, or a group is told twice.
            let _one = this.telling.lock().await;
            for round in 0..TELL_ROUNDS {
                match this.tell_revocations().await {
                    Ok(()) => return,
                    Err(err) => tracing::debug!(%err, "a group is not told of a revocation yet"),
                }
                crate::rt::sleep(Duration::from_secs(2 << round)).await;
            }
        });
    }

    async fn tell_revocations(self: &Arc<Self>) -> ChatResult<()> {
        let owed = self.engine.lock().await.owed_revocations(&self.host)?;
        let mut result = Ok(());
        for which in owed {
            if let Err(err) = self.tell_group(&which).await {
                result = Err(err);
            }
        }
        result
    }

    async fn tell_group(self: &Arc<Self>, which: &OwedRevocation) -> ChatResult<()> {
        let mut stale = 0;
        loop {
            let message = {
                let mut engine = self.engine.lock().await;
                let message = engine.revocation_message(which)?;
                Self::save(&engine);
                message
            };
            let Some(message) = message else {
                return Ok(());
            };
            match self.post_app(&message).await {
                Ok(()) => {
                    let mut engine = self.engine.lock().await;
                    engine.revocation_sent(which, &message.recipients)?;
                    Self::save(&engine);
                }
                // The host has removed the device meanwhile.
                Err(err) if err.code() == Some(&ChatErrorCode::StaleEpoch) && stale < 5 => {
                    stale += 1;
                    self.catch_up(&message.group_id).await?;
                    crate::rt::sleep(Duration::from_millis(150)).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    // ---- whose devices were removed -----------------------------------------

    /// How long this device waits before it asks about somebody in the group.
    pub(crate) fn turn_in(&self, engine: &E2eeEngine<S>, gid: &B64) -> Duration {
        let fixed = *(self.fixed_turn.lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
        fixed.unwrap_or_else(|| my_turn(engine.group_members(gid).map_or(0, |m| m.len())))
    }

    /// Does not wait any longer for this device's turn to ask about `who`, or about anybody:
    /// what waits for the answer tries again.
    pub(crate) async fn ask_now(&self, who: Option<&str>) {
        if self.engine.lock().await.ask_now(who)
            && let Some(registry) = self.registry.upgrade()
        {
            for host in registry.all() {
                host.wake_groups();
            }
        }
    }

    /// A member says that a device of `who` was revoked, which holds the groups until the
    /// person's provider has answered: settles it, but not everybody at once
    /// ([`E2eeEngine::ask_after`]). A call does not wait, as it would be silent.
    pub(crate) async fn settle_in_turn(self: &Arc<Self>, gid: B64, who: String) {
        let wait = self.engine.lock().await.waits_for_turn(&who);
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            this.voice_push_keys().await;
            if !this.call_is_held() {
                crate::rt::sleep(Duration::from_millis(wait)).await;
            }
            this.ask_now(Some(&who)).await;
            this.settle_soon(gid, None);
        });
    }

    /// Asks the providers of those of whom a commit in the group `gid` removed `devices` for
    /// their statements: the device may have been revoked, and what is known stays known. If the
    /// device is still in a group of another host, that is urgent; otherwise not all members of
    /// the group ask at the same moment.
    pub(crate) async fn ask_about_removed(&self, gid: &B64, devices: Vec<DeviceRef>) {
        if devices.is_empty() {
            return;
        }
        let wait = self.turn_in(&*self.engine.lock().await, gid);
        let (registry, here) = (self.registry.clone(), self.host.clone());
        let this = move || {
            let hosts = registry.upgrade()?.all();
            hosts.into_iter().find(|h| h.host == here)
        };
        super::life::spawn(&self.life, async move {
            crate::rt::sleep(REMOVAL_WAIT).await;
            let (mut now, mut later) = (BTreeSet::new(), BTreeSet::new());
            {
                let Some(this) = this() else { return };
                let engine = this.engine.lock().await;
                for device in devices {
                    let urgent = engine.is_at_another_host(&device, &this.host);
                    if urgent.unwrap_or(true) {
                        now.insert(device.fid);
                    } else {
                        later.insert(device.fid);
                    }
                }
            }
            later.retain(|person| !now.contains(person));
            if let Some(this) = this() {
                this.ask_statements_of(now).await;
            }
            if !later.is_empty() {
                crate::rt::sleep(wait).await;
                if let Some(this) = this() {
                    this.ask_statements_of(later).await;
                }
            }
        });
    }

    /// Asks the providers of `people` for their statements anew and keeps what they say. Nobody
    /// is asked about who has left altogether: that is done when they come back.
    async fn ask_statements_of(&self, people: BTreeSet<String>) {
        let (engine, resolver) = (&self.engine, &self.resolver);
        let mut revoked = false;
        for person in people {
            let (Ok(fid), Ok(session)) = (person.parse(), self.me.session_id.parse()) else {
                continue;
            };
            // Looked up before the copy is dropped: whoever needs it and has the engine would
            // otherwise find none, and nobody asking for it.
            let gone = person != self.me.fid
                && matches!(engine.lock().await.shares_a_group(&person), Ok(false));
            resolver.forget_approvals(&fid);
            if gone {
                continue;
            }
            let since = Instant::now();
            while since.elapsed() < Duration::from_secs(10) {
                match resolver.approvals(&fid, &session) {
                    Lookup::Found(statements) => {
                        revoked |= !statements.revocations.is_empty();
                        let engine = engine.lock().await;
                        if let Err(err) = engine.note_statements(&person, &statements) {
                            tracing::warn!(%err, "cannot keep the statements of a person");
                        }
                        Self::save(&engine);
                        break;
                    }
                    Lookup::Pending => crate::rt::sleep(Duration::from_millis(200)).await,
                    Lookup::NotFound => break,
                }
            }
        }
        if revoked && let Some(registry) = self.registry.upgrade() {
            let hosts = registry.all();
            let used: BTreeSet<_> = hosts.iter().flat_map(|h| h.groups_in_use()).collect();
            if let Some(host) = hosts.first() {
                host.look_at_held(used.into_iter().collect());
            }
        }
    }
}

impl<S: ClientStorage> ChatClient<S> {
    /// Signs out this device: takes away its key with a statement of its own, which keeps every
    /// device it approved, and ends its session. The statement gets 3 seconds; after that the
    /// session is ended without it, which gets 3 seconds too. The application deletes this
    /// device's keys whatever comes of it, and may do that first: the client needs nothing of the
    /// storage for this. It may call this after [`ChatClient::close`].
    ///
    /// # Errors
    ///
    /// If the session cannot be ended either, or the server does not answer.
    pub async fn sign_out(&self) -> ChatResult<KeyRemoval> {
        // A call is left before the session ends, so that the others hear it was left.
        if let Some(call) = self.voice_call() {
            let leave = self.voice_leave(&call.channel_id);
            if let Ok(Err(err)) = crate::rt::timeout(super::voice::LEAVE_WAIT, leave).await {
                tracing::warn!(%err, "leaving the call before signing out failed");
            }
        }
        let inner = &self.inner;
        let target = Target {
            sessions: BTreeSet::from([inner.me.session_id.clone()]),
            ..Target::default()
        };
        let prompt = StepUpPrompt::with_proof(None);
        let work = async {
            // The other servers first: after the statement this session proves nothing to them.
            let retired = inner.retire_elsewhere(&target.sessions);
            let _ = crate::rt::timeout(RETIRE_LIMIT, retired).await;
            inner.take_away(&target, &prompt).await
        };
        let key = match crate::rt::timeout(OWN_LIMIT, work).await {
            // The server ended the session with it.
            Ok(Ok(taken)) if taken.key == KeyRemoval::Revoked => return Ok(taken.key),
            Ok(Ok(taken)) => taken.key,
            Ok(Err(err)) => {
                tracing::warn!(%err, "signing out without a statement");
                KeyRemoval::Pending
            }
            Err(_) => KeyRemoval::Pending,
        };
        let end = async { ChatResult::Ok(inner.sessions().await?.logout().await) };
        match crate::rt::timeout(OWN_LIMIT, end).await {
            // The statement arrived after all.
            Ok(Ok(Err(LoginError::Server { status: 401, .. }))) if key == KeyRemoval::Pending => {
                Ok(KeyRemoval::Revoked)
            }
            Ok(ended) => Ok(ended?.map(|()| key)?),
            Err(_) => Err(ChatError::Timeout("ending the session".into())),
        }
    }

    /// Signs out another device that the user still has: ends its session, then takes its key
    /// away. What it approved stays approved. No confirmation is needed.
    ///
    /// # Errors
    ///
    /// If the session cannot be ended. If only the statement fails, that is
    /// [`KeyRemoval::Pending`].
    pub async fn sign_out_device(&self, session_id: &str) -> ChatResult<KeyRemoval> {
        let inner = &self.inner;
        if session_id == inner.me.session_id {
            return self.sign_out().await;
        }
        let target = Target {
            sessions: BTreeSet::from([session_id.to_owned()]),
            ..Target::default()
        };
        // Before the session ends: this app may be closed in between.
        inner.owe_sign_out(&target.sessions, true).await?;
        if let Err(err) = self.end_sessions(&target.sessions).await {
            inner.owe_sign_out(&target.sessions, false).await?;
            return Err(err);
        }
        // Again, if a look at the list took it for one that goes on while it was ending.
        inner.owe_sign_out(&target.sessions, true).await?;
        let key = inner.after_sign_out(&target).await;
        inner.look_at_unsure_soon();
        inner.sign_profile_again_soon(target.sessions);
        key
    }

    /// Ends those of `sessions` that the server still lists.
    async fn end_sessions(&self, sessions: &BTreeSet<String>) -> ChatResult<()> {
        let client = self.inner.sessions().await?;
        for record in client.list().await? {
            if !record.current && record.session_id.is_some_and(|s| sessions.contains(&s)) {
                match client.revoke(&record.id).await {
                    // Another device was quicker.
                    Ok(()) | Err(LoginError::Server { status: 404, .. }) => {}
                    Err(err) => return Err(err.into()),
                }
            }
        }
        Ok(())
    }

    /// Signs out every other device and takes their keys away. The server may treat it as a
    /// sensitive action (core §6.6), which the user confirms once; Harmony's own does not.
    ///
    /// # Errors
    ///
    /// If the user does not confirm or the sessions cannot be ended.
    pub async fn sign_out_others(&self, prompt: &StepUpPrompt) -> ChatResult<OthersSignedOut> {
        let inner = &self.inner;
        let mut sessions = inner.sessions_listed().await?;
        sessions.remove(&inner.me.session_id);
        let count = inner.sessions().await?.revoke_others(prompt).await?;
        inner.owe_sign_out(&sessions, true).await?;
        let target = Target {
            sessions,
            others: true,
            ..Target::default()
        };
        let key = inner.after_sign_out(&target).await;
        inner.look_at_unsure_soon();
        inner.sign_profile_again_soon(target.sessions);
        let key = key?;
        Ok(OthersSignedOut { count, key })
    }

    /// The devices that were approved through the devices `sessions`, to ask the user "Are these
    /// yours?" before [`Self::report_lost`].
    ///
    /// # Errors
    ///
    /// If the provider cannot be reached or shows no valid root.
    pub async fn approved_through(&self, sessions: &[String]) -> ChatResult<Vec<ApprovedDevice>> {
        let (statements, _) = served(self.api(), &self.inner.me.fid).await?;
        let sessions = sessions.iter().cloned().collect();
        let engine = self.engine().lock().await;
        Ok(engine.approved_through(&statements, &sessions)?)
    }

    /// Takes away the keys of devices that are lost, stolen or not the user's, and of every
    /// device approved through them that is not in `keep` ([`Self::approved_through`]); this
    /// device always stays. Their sessions end with it. A sensitive action (core §6.6): the user
    /// confirms once. The backup key, which a lost device knows, is replaced with it
    /// ([`LostReport::backup`]); the backup so far stays readable. If the statement cannot be
    /// stored, the sessions end all the same: then the key is [`KeyRemoval::Pending`], still counts
    /// and is taken away later ([`Self::pending_sign_outs`]).
    ///
    /// # Errors
    ///
    /// If the user does not confirm, or the server cannot be reached; nothing has changed then,
    /// unless only the answer was lost.
    pub async fn report_lost(
        &self,
        sessions: &[String],
        keep: &[String],
        prompt: &StepUpPrompt,
    ) -> ChatResult<LostReport> {
        if sessions.contains(&self.inner.me.session_id) {
            return Err(ChatError::protocol("this device is not lost"));
        }
        let target = Target {
            sessions: sessions.iter().cloned().collect(),
            others: false,
            lost: Some(keep.iter().cloned().collect()),
            backup: false,
        };
        let taken = match self.inner.take_away_lost(&target, prompt).await {
            Ok(taken) => taken,
            Err(err) if not_confirmed(&err) => return Err(err),
            Err(err) => return self.end_lost(&target, err).await,
        };
        self.inner.look_at_unsure_soon();
        self.inner.retire_elsewhere_soon(taken.sessions.clone());
        // Those without an approved key, and all of them at an old server.
        if let Err(err) = self.end_sessions(&taken.sessions).await {
            if taken.key != KeyRemoval::Revoked {
                return Err(err);
            }
            // The statement ended those that had a key; the user is not to do it again.
            tracing::warn!(%err, "ending the sessions of lost devices failed");
        }
        if taken.key == KeyRemoval::NotApproved {
            self.inner.owe_sign_out(&taken.sessions, true).await?;
            self.inner.tell_pending(&*self.engine().lock().await)?;
        }
        self.inner.sign_profile_again_soon(taken.sessions.clone());
        Ok(LostReport {
            key: taken.key,
            sessions: taken.sessions.into_iter().collect(),
            backup: taken.backup,
        })
    }

    /// The statement about a loss could not be stored: whoever has the devices is thrown out all
    /// the same. Their keys are owed like those of a sign-out.
    async fn end_lost(&self, target: &Target, why: ChatError) -> ChatResult<LostReport> {
        tracing::warn!(err = %why, "a loss without its statement");
        let mut sessions = target.sessions.clone();
        let lost: Vec<String> = sessions.iter().cloned().collect();
        let keep = target.lost.as_ref();
        if let Ok(through) = self.approved_through(&lost).await {
            sessions.extend(
                (through.into_iter())
                    .filter(|d| !d.current && !keep.is_some_and(|k| k.contains(&d.session_id)))
                    .map(|d| d.session_id),
            );
        }
        self.inner.owe_sign_out(&sessions, true).await?;
        if let Err(err) = self.end_sessions(&sessions).await {
            tracing::warn!(%err, "ending the sessions of lost devices failed");
            self.inner.owe_sign_out(&sessions, false).await?;
            return Err(why);
        }
        self.inner.retire_elsewhere_soon(sessions.clone());
        self.inner.sign_profile_again_soon(sessions.clone());
        let mut key = KeyRemoval::Pending;
        let mut backup = None;
        // Perhaps only the answer was lost.
        if self.inner.none_counts(&sessions).await.unwrap_or(false) {
            key = KeyRemoval::Revoked;
            self.inner.owe_sign_out(&sessions, false).await?;
            // Nothing is left to confirm, unless the backup key is still to be replaced.
            let unasked = StepUpPrompt::with_proof(None);
            let again = self.inner.take_away_lost(target, &unasked).await;
            backup = again.ok().map(|taken| taken.backup);
        }
        self.inner.tell_pending(&*self.engine().lock().await)?;
        Ok(LostReport {
            key,
            sessions: sessions.into_iter().collect(),
            backup: match backup {
                Some(backup) => backup,
                None => self.inner.backup_key().await,
            },
        })
    }

    /// Replaces the backup key, which this device holds or is waiting for in vain
    /// ([`super::VaultStatus::waits_for_key`]). The backup so far stays readable. A sensitive
    /// action (core §6.6).
    ///
    /// # Errors
    ///
    /// If the user does not confirm, or the server cannot be reached.
    pub async fn replace_backup_key(&self, prompt: &StepUpPrompt) -> ChatResult<LostBackup> {
        let target = Target {
            backup: true,
            ..Target::default()
        };
        Ok(self.inner.take_away_lost(&target, prompt).await?.backup)
    }

    /// Whether the server takes revocations. If not, [`Self::replace_backup_key`] cannot help and
    /// is not to be offered, nor is [`Self::remake_backup`]; a fresh start is the safe way after a
    /// loss.
    ///
    /// # Errors
    ///
    /// If the provider cannot be reached.
    pub async fn takes_revocations(&self) -> ChatResult<bool> {
        Ok(served(self.api(), &self.inner.me.fid).await?.1)
    }

    /// The devices that this one signed out and whose keys still count, because the statement
    /// could not be stored ([`KeyRemoval::Pending`]), this device is not approved
    /// ([`KeyRemoval::NotApproved`]) or the server is too old for it
    /// ([`KeyRemoval::Unsupported`]). The client tries again at every connection and says so with
    /// [`super::Event::SignOutsPending`].
    ///
    /// # Errors
    ///
    /// If the key storage fails.
    pub async fn pending_sign_outs(&self) -> ChatResult<Vec<String>> {
        Inner::owed_sign_outs(&*self.engine().lock().await)
    }

    /// What this device may keep once its keys are deleted, to ask at the next start who signed it
    /// out: the statement may come only after the app was closed.
    ///
    /// # Errors
    ///
    /// If the key storage fails.
    pub async fn signed_out_trace(&self) -> ChatResult<SignedOutTrace> {
        let engine = self.engine().lock().await;
        Ok(SignedOutTrace {
            server: self.api().server().to_owned(),
            device: engine.trace()?,
            names: names(&engine)?,
        })
    }

    /// Who signed out this device, if a statement says so ([`signed_out_by`] for an application
    /// that starts after it happened).
    ///
    /// # Errors
    ///
    /// If the provider cannot be reached.
    pub async fn signed_out_by(&self) -> ChatResult<Option<SignedOutBy>> {
        self.inner.signed_out_by().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_large_group_does_not_ask_at_the_same_moment() {
        let waits = |members: usize| (0..2000).map(move |_| my_turn(members));
        assert!(waits(0).all(|w| w.is_zero()));
        assert!(waits(5).all(|w| w <= Duration::from_millis(100)));
        assert!(waits(1_000_000).all(|w| w <= ASK_SPREAD));
        // 1,000 members take 20 seconds, and no second has far more than its part.
        let mut seconds = [0; 20];
        for wait in waits(1000) {
            seconds[usize::try_from(wait.as_secs()).unwrap().min(19)] += 1;
        }
        assert!(seconds.iter().all(|n| (40..200).contains(n)), "{seconds:?}");
    }
}
