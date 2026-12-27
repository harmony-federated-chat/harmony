// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Signed profiles (spec §2.11.7) and pictures with a hash (§2.11.8): the check that every reader
//! makes, and the signing of the actor's own profile.
//!
//! This device signs only what the user set here, what the actor signed before, and what was on
//! the user's screen ([`ChatClient::own_profile_shown`]): never a value only because the server
//! sent it. Until all of a profile is known like that, it stays unsigned and changes go to the
//! server in the plain form.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use harmony_core::certs::IdCert;
use harmony_core::fid::Fid;
use harmony_core::persona::PersonaProfile;
use harmony_core::profile::{
    ProfileStatement, SignedProfile, VERSION_AHEAD_SECS, highest_version, next_version,
    picture as reference,
};
use harmony_e2ee::{SenderState, Signer};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;

use super::client::ChatClient;
use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::events::Event;
use super::http::Api;
use super::inner::{ClientStorage, Inner};
use super::model::Profile;
use super::profiles::{LOOKUP_WAIT, SignerCert};
use crate::personas::{Persona, PersonasClient};
use crate::rt::Instant;

/// The newest verified statement of each actor, in the key storage.
const NEWEST: &str = "profile-newest/";
/// The actor's own signed profile, as the server sent it, that counts for nobody because its device
/// was revoked by then, or whose signer could not be checked: its values are not signed without
/// asking, also if the server has only the plain form of them left.
const DOUBTFUL: &str = "profile-doubtful";
/// People whose newest statement is kept.
const MAX_NEWEST: usize = 2000;
/// Own pictures whose hash is remembered.
const MAX_PICTURES: usize = 64;
/// After a try to put the profile right by itself the device waits this long for the next one, in
/// case the server never takes it.
const MEND_PAUSE: Duration = Duration::from_secs(600);
/// How often a profile is signed again because another device was quicker.
const TRIES: usize = 4;

/// Whether a profile is the actor's own word.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileState {
    /// Not checked (yet). The fields are the server's word.
    #[default]
    Unchecked,
    /// The actor signed it.
    Verified,
    /// It has no signature. The fields are the server's word.
    Unsigned,
    /// It has a signature that is not right. The fields are empty: only the FID is to be shown.
    /// The exception is the actor's own profile with [`Profile::to_confirm`].
    Invalid,
}

/// What there is to say about a profile that is not verified, or about what the server sent instead
/// of a verified one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ProfileProblem {
    /// Unsigned: this device has seen a signed one of the actor. An older client of theirs may
    /// have changed it, or the server took the signature away.
    SignedBefore,
    /// The actor's certificates or device approvals did not come. Ask again later. Unchecked, or
    /// verified: then this is the profile that was verified last, and what the server sends now
    /// could not be checked. Applications show this also if the state is verified: the server can
    /// keep a reader on an old profile like that for as long as it wants.
    NoAnswer,
    /// The same, because it is dated in the future; a clock is wrong.
    InFuture,
    /// Invalid: it does not have the form of a signed profile.
    Malformed,
    /// Invalid: it is the profile of another actor.
    OtherActor,
    /// Invalid: the signature does not fit, so something was changed.
    BadSignature,
    /// Invalid: the certificate is not valid or its session was revoked before.
    Untrusted,
    /// Invalid: the actor did not approve the device that signed it.
    Unapproved,
}

/// A field of a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileField {
    /// The display name.
    DisplayName,
    /// The bio.
    Bio,
    /// The avatar.
    Avatar,
    /// The banner.
    Banner,
}

const FIELDS: [ProfileField; 4] = [
    ProfileField::DisplayName,
    ProfileField::Bio,
    ProfileField::Avatar,
    ProfileField::Banner,
];

impl ProfileField {
    const fn is_picture(self) -> bool {
        matches!(self, Self::Avatar | Self::Banner)
    }
}

/// A change of the actor's own profile: `None` leaves a field alone, `Some(None)` clears it. The
/// pictures are image IDs, best of [`ChatClient::upload_picture`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::option_option, missing_docs)]
pub struct ProfileEdit {
    pub display_name: Option<Option<String>>,
    pub bio: Option<Option<String>>,
    pub avatar: Option<Option<String>>,
    pub banner: Option<Option<String>>,
}

/// Values of the actor's own profile, as [`Profile`] has them: those on the user's screen
/// ([`ChatClient::own_profile_shown`]), or those to confirm ([`Profile::to_confirm`]). `None`: not
/// on the screen, or nothing to confirm. An empty text: on the screen, and visibly without a value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[allow(missing_docs)]
pub struct ShownProfile {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bio: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
}

/// The actor's own profile, and what keeps it from being signed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OwnProfile {
    /// The profile.
    pub profile: Profile,
    /// The fields that the user has not seen: once they were shown, it is signed.
    pub not_shown: Vec<ProfileField>,
}

/// An uploaded picture as the server serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadedPicture {
    /// The image ID.
    pub id: String,
    /// The bytes that everybody gets. Show these to the user, not the file that was uploaded:
    /// they are what is signed.
    pub data: Vec<u8>,
}

fn get(profile: &PersonaProfile, field: ProfileField) -> Option<&str> {
    match field {
        ProfileField::DisplayName => profile.display_name(),
        ProfileField::Bio => profile.bio(),
        ProfileField::Avatar => profile.avatar(),
        ProfileField::Banner => profile.banner(),
    }
}

/// The plain fields. The name of the account is not the profile's.
fn plain(profile: &Profile, field: ProfileField) -> Option<&str> {
    match field {
        ProfileField::DisplayName if profile.name_from_account => None,
        ProfileField::DisplayName => profile.display_name.as_deref(),
        ProfileField::Bio => profile.bio.as_deref(),
        ProfileField::Avatar => profile.avatar.as_deref(),
        ProfileField::Banner => profile.banner.as_deref(),
    }
}

impl ShownProfile {
    const fn slot(&mut self, field: ProfileField) -> &mut Option<String> {
        match field {
            ProfileField::DisplayName => &mut self.display_name,
            ProfileField::Bio => &mut self.bio,
            ProfileField::Avatar => &mut self.avatar,
            ProfileField::Banner => &mut self.banner,
        }
    }

    const fn get(&self, field: ProfileField) -> Option<&String> {
        match field {
            ProfileField::DisplayName => self.display_name.as_ref(),
            ProfileField::Bio => self.bio.as_ref(),
            ProfileField::Avatar => self.avatar.as_ref(),
            ProfileField::Banner => self.banner.as_ref(),
        }
    }
}

/// Whether two values of `field` are the same: pictures by their ID.
fn same(field: ProfileField, a: &str, b: &str) -> bool {
    if field.is_picture() {
        reference::id(a) == reference::id(b)
    } else {
        a == b
    }
}

impl ProfileEdit {
    #[allow(clippy::option_option)]
    const fn get(&self, field: ProfileField) -> Option<&Option<String>> {
        match field {
            ProfileField::DisplayName => self.display_name.as_ref(),
            ProfileField::Bio => self.bio.as_ref(),
            ProfileField::Avatar => self.avatar.as_ref(),
            ProfileField::Banner => self.banner.as_ref(),
        }
    }

    /// The same as the server and the signature have it: trimmed, and nothing for an empty text.
    fn tidy(self) -> Self {
        let text = |v: Option<Option<String>>| {
            v.map(|v| v.map(|t| t.trim().to_owned()).filter(|t| !t.is_empty()))
        };
        let id = |v: Option<Option<String>>| v.map(|v| v.map(|r| reference::id(&r).to_owned()));
        Self {
            display_name: text(self.display_name),
            bio: text(self.bio),
            avatar: id(self.avatar),
            banner: id(self.banner),
        }
    }
}

/// The bytes of the image that `reference` names, which must fit its hash if it has one.
pub(super) async fn picture(api: &Api, reference: &str) -> ChatResult<Vec<u8>> {
    let id = reference::id(reference);
    let bytes = api.get_bytes(&api_path!("/images/{}", id)).await?;
    match reference::check(reference, &bytes) {
        reference::Check::Differs => Err(ChatError::WrongPicture),
        reference::Check::Matches | reference::Check::NoHash => Ok(bytes),
    }
}

/// What this device knows of the actor's own profile.
#[derive(Default)]
pub(crate) struct Own {
    known: StdMutex<Known>,
    /// One change or signature at a time.
    signing: Mutex<()>,
    /// One look at what the server sent at a time.
    checking: Mutex<()>,
    /// Whose newest statements are stored, those looked at last at the end. Of those stored before
    /// the start the order is not known.
    order: StdMutex<Option<Vec<String>>>,
}

#[derive(Default)]
struct Known {
    /// What was last shown to the user or set by them, by field: pictures by their ID.
    shown: ShownProfile,
    /// What the user set here or confirmed, by field, whoever signed it: pictures by their ID if
    /// they were set, with their hash if they were confirmed.
    confirmed: ShownProfile,
    /// Image IDs with the reference to the bytes that the application got to show, newest last.
    pictures: VecDeque<(String, String)>,
    /// The profile that the server sent last, until it is checked.
    sent: Option<Profile>,
    current: Option<Profile>,
    not_shown: Vec<ProfileField>,
    /// Sessions that this device signed out: the resolver may not know yet.
    revoked: BTreeSet<String>,
    /// A device was revoked and the profile was not signed again since.
    due: bool,
    /// Something changed since the last try to sign.
    news: bool,
    mended: Option<Instant>,
    /// Something waits for the end of [`MEND_PAUSE`].
    mend_waits: bool,
}

impl Known {
    const fn shown(&mut self, field: ProfileField) -> &mut Option<String> {
        self.shown.slot(field)
    }

    /// Whether the user set `signed` here or confirmed it. A picture that was set must have been
    /// seen with that hash.
    fn is_confirmed(&mut self, field: ProfileField, signed: &str) -> bool {
        match self.confirmed.get(field) {
            Some(value) if value == signed => true,
            Some(id) if field.is_picture() => {
                id == reference::id(signed) && self.seen(field, signed).is_some()
            }
            _ => false,
        }
    }

    fn show(&mut self, field: ProfileField, value: &str) {
        let value = if field.is_picture() {
            reference::id(value)
        } else {
            value
        };
        let shown = self.shown(field);
        if shown.as_deref() != Some(value) {
            *shown = Some(value.to_owned());
            self.news = true;
        }
    }

    fn pinned(&self, id: &str) -> Option<&str> {
        (self.pictures.iter())
            .find(|(known, _)| known == id)
            .map(|(_, pinned)| pinned.as_str())
    }

    /// `value` as it may be signed if the user saw it: pictures with the hash of what was shown,
    /// which must be the hash that `value` has, if any.
    fn seen(&mut self, field: ProfileField, value: &str) -> Option<String> {
        if !field.is_picture() {
            return (self.shown(field).as_deref() == Some(value)).then(|| value.to_owned());
        }
        let id = reference::id(value);
        if self.shown(field).as_deref() != Some(id) {
            return None;
        }
        self.pinned(id)
            .filter(|pinned| !reference::is_pinned(value) || *pinned == value)
            .map(str::to_owned)
    }
}

impl Own {
    fn known(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The application got the bytes of one of the actor's own pictures to show.
    pub(super) fn picture_shown(&self, reference: &str, bytes: &[u8]) {
        let id = reference::id(reference);
        let pinned = reference::pin(id, bytes);
        let mut known = self.known();
        if known.pinned(id) == Some(pinned.as_str()) {
            return;
        }
        known.pictures.retain(|(other, _)| other != id);
        if known.pictures.len() >= MAX_PICTURES {
            known.pictures.pop_front();
        }
        known.pictures.push_back((id.to_owned(), pinned));
        known.news = true;
    }
}

/// What is known now of the device that signed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    Good,
    /// Revoked, or not approved.
    Revoked,
    /// Its certificates or approvals did not come.
    Unknown,
}

/// A statement of the actor, and how the device that signed it stands now.
struct Basis {
    statement: ProfileStatement,
    signer: Standing,
}

impl Basis {
    const fn new(statement: ProfileStatement, revoked: bool) -> Self {
        let signer = if revoked {
            Standing::Revoked
        } else {
            Standing::Good
        };
        Self { statement, signer }
    }
}

/// What came of a try to sign.
enum Attempt {
    Signed(Profile),
    /// It is signed and right, or there is nothing to sign.
    Clean(Profile),
    /// The user has not seen these fields.
    NotShown(Profile, Vec<ProfileField>),
    /// A revoked device signed values that the user did not confirm.
    ToConfirm(Profile),
    /// Not now, or not at this server.
    No(Profile),
}

/// Which of `list` (actors, oldest first) is given up when there are too many: the oldest of the
/// server with the most, so that one server cannot drive out what is known of the others' people.
fn surplus(list: &[String], me: &str) -> Option<usize> {
    fn host(fid: &str) -> &str {
        fid.rsplit_once('@').map_or("", |(_, host)| host)
    }
    if list.len() <= MAX_NEWEST {
        return None;
    }
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for fid in list {
        *counts.entry(host(fid)).or_default() += 1;
    }
    let most = counts.values().max().copied();
    (list.iter()).position(|fid| fid != me && counts.get(host(fid)).copied() == most)
}

type Finding = (ProfileState, ProfileProblem);

/// The version that a refusal names, if a statement of now can follow it: whoever names a higher one
/// wants this device to sign for a time that has not come.
fn stale_version(err: &ChatError) -> Option<u64> {
    let ChatError::Api { details, .. } = err else {
        return None;
    };
    let version = details.get("version")?.as_u64()?;
    let (_, issued_at) = next_version(Some(version), super::now_ms());
    (issued_at <= seconds().saturating_add(VERSION_AHEAD_SECS)).then_some(version)
}

fn seconds() -> u64 {
    super::now_ms() / 1000
}

/// The device that signed, for its approval.
fn signer_of(st: &ProfileStatement, cert: &IdCert) -> Signer {
    // The end of that second: the device may have been approved within it.
    let signed_ms = st.issued_at().saturating_mul(1000).saturating_add(999);
    Signer::new(st.fid().clone(), st.session_id().clone(), cert, signed_ms)
}

/// Fills in the fields of the statement.
fn apply(mut profile: Profile, statement: &ProfileStatement, outdated: bool) -> Profile {
    let fields = statement.profile();
    let owned = |field| get(fields, field).map(str::to_owned);
    profile.name_signed = fields.display_name().is_some();
    if profile.name_signed || !profile.name_from_account {
        profile.display_name = owned(ProfileField::DisplayName);
        profile.name_from_account = false;
    }
    profile.bio = owned(ProfileField::Bio);
    profile.avatar = owned(ProfileField::Avatar);
    profile.banner = owned(ProfileField::Banner);
    profile.state = ProfileState::Verified;
    profile.problem = None;
    profile.outdated = outdated;
    profile.signed = None;
    profile.to_confirm = None;
    profile
}

/// Whether the profile could not be checked now.
const fn is_unchecked(profile: &Profile) -> bool {
    matches!(
        profile.problem,
        Some(ProfileProblem::NoAnswer | ProfileProblem::InFuture)
    )
}

/// The profile without a verified statement. Of an invalid one no field is left.
fn unverified(
    mut profile: Profile,
    state: ProfileState,
    problem: Option<ProfileProblem>,
) -> Profile {
    if state == ProfileState::Invalid {
        profile.display_name = None;
        profile.name_from_account = false;
        profile.bio = None;
        profile.avatar = None;
        profile.banner = None;
    }
    profile.state = state;
    profile.problem = problem;
    profile.outdated = false;
    profile.name_signed = false;
    profile.signed = None;
    profile
}

impl<S: ClientStorage> Inner<S> {
    // ---- reading -----------------------------------------------------------------

    /// Checks what the server of `fid` sent as its profile (§2.11.7).
    pub(super) async fn check_profile(&self, fid: &str, profile: Profile) -> Profile {
        if fid == self.me.fid {
            return self.look_at_own_profile(profile).await.0;
        }
        self.look_at_profile(fid, profile).await.0
    }

    async fn look_at_profile(&self, fid: &str, mut profile: Profile) -> (Profile, Option<Basis>) {
        let Some(signed) = profile.signed.take() else {
            let before = self.newest_profile(fid).await.is_some();
            let problem = before.then_some(ProfileProblem::SignedBefore);
            return (unverified(profile, ProfileState::Unsigned, problem), None);
        };
        match self.judge_profile(fid, &signed).await {
            // What was verified before does not go away because this cannot be checked.
            Err((ProfileState::Unchecked, problem))
                if let Some(basis) = self.known_basis(fid).await =>
            {
                let mut profile = apply(profile, &basis.statement, false);
                profile.problem = Some(problem);
                (profile, Some(basis))
            }
            Err((state, problem)) => (unverified(profile, state, Some(problem)), None),
            Ok(basis) => {
                let (basis, outdated) = self.newer_of(fid, basis).await;
                let profile = apply(profile, &basis.statement, outdated);
                (profile, Some(basis))
            }
        }
    }

    /// Everything about a signed profile but whether there was a newer one.
    async fn judge_profile(&self, fid: &str, signed: &Value) -> Result<Basis, Finding> {
        use ProfileState::{Invalid, Unchecked};
        let signed =
            SignedProfile::from_wire(signed).map_err(|_| (Invalid, ProfileProblem::Malformed))?;
        let statement = signed.statement();
        // The actor that was asked for, not the one that the answer names.
        if fid.parse::<Fid>().ok().as_ref() != Some(statement.fid()) {
            return Err((Invalid, ProfileProblem::OtherActor));
        }
        statement
            .check_time(seconds())
            .map_err(|_| (Unchecked, ProfileProblem::InFuture))?;
        let signer = self.look_up_signer(statement).await?;
        if !signer.good {
            return Err((Invalid, ProfileProblem::Untrusted));
        }
        signed
            .verify_key(signer.cert.public_key())
            .map_err(|_| (Invalid, ProfileProblem::BadSignature))?;
        let approved = self.judge_approval(statement, &signer.cert).await?;
        let revoked = signer.revoked || !approved || self.signed_out(statement);
        Ok(Basis::new(statement.clone(), revoked))
    }

    /// The certificate of the device that signed.
    async fn look_up_signer(&self, st: &ProfileStatement) -> Result<SignerCert, Finding> {
        self.signer_cert(st.fid(), st.session_id(), st.cert_serial(), st.issued_at())
            .await
            .map_err(|_| (ProfileState::Unchecked, ProfileProblem::NoAnswer))
    }

    /// Whether this device signed out the one that signed: the resolver may not know yet.
    fn signed_out(&self, st: &ProfileStatement) -> bool {
        let (fid, session) = (st.fid().to_string(), st.session_id().as_str());
        fid == self.me.fid && self.own_profile.known().revoked.contains(session)
    }

    /// The device must have been approved by the actor when it signed. Whether it is now.
    async fn judge_approval(&self, st: &ProfileStatement, cert: &IdCert) -> Result<bool, Finding> {
        let (fid, session, signer) = (st.fid(), st.session_id(), signer_of(st, cert));
        let key = format!("{fid} {session} approved");
        let deadline = Instant::now() + LOOKUP_WAIT;
        loop {
            let (state, now) = {
                let engine = self.engine.lock().await;
                let state = engine.sender_state(&signer, &*self.resolver);
                (state, engine.is_approved_now(&signer))
            };
            match state {
                SenderState::Approved => {
                    self.slow_lookups.note(key, false);
                    return Ok(now);
                }
                SenderState::Unapproved => {
                    return Err((ProfileState::Invalid, ProfileProblem::Unapproved));
                }
                SenderState::Pending => {
                    if self.slow_lookups.is_slow(&key) || Instant::now() >= deadline {
                        self.slow_lookups.note(key, true);
                        return Err((ProfileState::Unchecked, ProfileProblem::NoAnswer));
                    }
                    crate::rt::sleep_send(Duration::from_millis(100)).await;
                }
            }
        }
    }

    /// The stored statement of `fid`, unless a revocation that the actor signed took the key of its
    /// device by the time it signed. That the server gave up its certificate or serves no approval
    /// of the device is no reason: the server alone says so, and could make room for an older
    /// profile with it.
    async fn known_basis(&self, fid: &str) -> Option<Basis> {
        let statement = self.newest_profile(fid).await?;
        let mut standing = match self.look_up_signer(&statement).await {
            Err(_) => Standing::Unknown,
            Ok(signer) => match self.judge_approval(&statement, &signer.cert).await {
                Err((ProfileState::Invalid, _)) => {
                    let who = signer_of(&statement, &signer.cert);
                    if self.engine.lock().await.was_revoked(&who) {
                        return None;
                    }
                    Standing::Revoked
                }
                Err(_) => Standing::Unknown,
                Ok(approved) if signer.revoked || !signer.good || !approved => Standing::Revoked,
                Ok(_) => Standing::Good,
            },
        };
        if self.signed_out(&statement) {
            standing = Standing::Revoked;
        }
        Some(Basis {
            statement,
            signer: standing,
        })
    }

    /// The name in the newest statement of `fid` that this device verified, if it still counts.
    pub(super) async fn remembered_name(&self, fid: &str) -> Option<String> {
        let basis = self.known_basis(fid).await?;
        get(basis.statement.profile(), ProfileField::DisplayName).map(str::to_owned)
    }

    /// The newest statement of `fid` that this device verified.
    async fn newest_profile(&self, fid: &str) -> Option<ProfileStatement> {
        Self::stored_profile(self.engine.lock().await.storage(), fid)
    }

    fn stored_profile(storage: &S, fid: &str) -> Option<ProfileStatement> {
        let fid: Fid = fid.parse().ok()?;
        let raw = storage.get(&format!("{NEWEST}{fid}")).ok()??;
        ProfileStatement::from_value(serde_json::from_slice(&raw).ok()?).ok()
    }

    /// Keeps `statement` as the newest one, unless there is a newer one than `instead_of`.
    async fn keep_profile(
        &self,
        statement: &ProfileStatement,
        instead_of: Option<&ProfileStatement>,
    ) {
        let fid = statement.fid().to_string();
        // Held from the look to the change: another copy may come at the same time.
        let engine = self.engine.lock().await;
        let newest = Self::stored_profile(engine.storage(), &fid);
        let gone = self.looked_at(engine.storage(), &fid);
        if newest.is_some_and(|n| n.version() >= statement.version() && Some(&n) != instead_of) {
            return;
        }
        let stored = (engine.storage()).put(
            &format!("{NEWEST}{fid}"),
            statement.as_value().to_string().as_bytes(),
        );
        let dropped = gone.map_or(Ok(()), |old| {
            engine.storage().delete(&format!("{NEWEST}{old}"))
        });
        if let Err(err) = stored.and(dropped) {
            tracing::warn!(%err, "cannot remember the version of a profile");
        }
        Self::save(&engine);
    }

    /// `fid` was looked at last. Returns whose statement has to go for it, if there are too many.
    fn looked_at(&self, storage: &S, fid: &str) -> Option<String> {
        let mut order = (self.own_profile.order.lock()).unwrap_or_else(PoisonError::into_inner);
        let list = order.get_or_insert_with(|| {
            let stored = storage.scan(NEWEST).unwrap_or_default();
            (stored.into_iter())
                .filter_map(|(key, _)| key.strip_prefix(NEWEST).map(str::to_owned))
                .collect()
        });
        list.retain(|other| other != fid);
        list.push(fid.to_owned());
        surplus(list, &self.me.fid).map(|at| list.remove(at))
    }

    /// The newer of the served statement and the one verified before, and whether the server is
    /// behind. The older one still wins if the actor had revoked the newer one's signer by then.
    async fn newer_of(&self, fid: &str, served: Basis) -> (Basis, bool) {
        let stored = self.newest_profile(fid).await;
        let Some(stored) = stored.filter(|s| {
            s.version() >= served.statement.version() && s.digest() != served.statement.digest()
        }) else {
            self.keep_profile(&served.statement, None).await;
            return (served, false);
        };
        if let Some(basis) = self.known_basis(fid).await
            && basis.statement.version() >= served.statement.version()
        {
            return (basis, true);
        }
        self.keep_profile(&served.statement, Some(&stored)).await;
        (served, false)
    }

    // ---- the actor's own ------------------------------------------------------------

    /// [`Self::check_profile`] of the own one, with the statement to go on from: the one that was
    /// verified, now (`true`) or before, or one of a device that is not in good standing. The user
    /// sees the values of that one too, to confirm them or not.
    async fn look_at_own_profile(&self, sent: Profile) -> (Profile, bool, Option<Basis>) {
        let fid = &self.me.fid;
        let (mut now, basis) = self.look_at_profile(fid, sent.clone()).await;
        let verified = basis.is_some();
        if is_unchecked(&now) {
            // An edit may drop the signature before it can be checked.
            if let Some(signed) = &sent.signed {
                self.remember_doubtful(signed).await;
            }
            return (now, verified, basis);
        }
        let basis = match (basis, now.state) {
            (Some(basis), _) => Some(basis),
            (None, ProfileState::Invalid) => match self.known_basis(fid).await {
                Some(basis) => Some(basis),
                None => self.doubtful_basis(sent.signed.as_ref()).await,
            },
            // The plain values may be from the later one.
            (None, _) => {
                let bases = [self.known_basis(fid).await, self.doubtful_basis(None).await];
                (bases.into_iter().flatten()).max_by_key(|b| b.statement.version())
            }
        };
        // Who cannot be looked up may be revoked too.
        if let Some(basis) = basis.as_ref().filter(|b| b.signer != Standing::Good) {
            if now.state == ProfileState::Invalid {
                let (state, problem) = (now.state, now.problem);
                now = apply(now, &basis.statement, false);
                (now.state, now.problem, now.name_signed) = (state, problem, false);
            }
            let plain = (now.state == ProfileState::Unsigned).then_some(&sent);
            now.to_confirm = self.to_confirm(&basis.statement, plain);
        }
        (now, verified, basis)
    }

    async fn remember_doubtful(&self, signed: &Value) {
        if SignedProfile::from_wire(signed).is_err() {
            return;
        }
        let raw = signed.to_string();
        let engine = self.engine.lock().await;
        if matches!(engine.storage().get(DOUBTFUL), Ok(Some(old)) if old == raw.as_bytes()) {
            return;
        }
        match engine.storage().put(DOUBTFUL, raw.as_bytes()) {
            Ok(()) => Self::save(&engine),
            Err(err) => tracing::warn!(%err, "cannot remember a doubtful profile"),
        }
    }

    /// What is to be made of an own statement that was not verified: the one that the server sent
    /// (`served`), else the one it sent before. It is judged anew, as its signer may be known now.
    async fn doubtful_basis(&self, served: Option<&Value>) -> Option<Basis> {
        if let Some(signed) = served
            && let Some(basis) = self.doubt(signed).await
        {
            self.remember_doubtful(signed).await;
            return Some(basis);
        }
        let raw = self.engine.lock().await.storage().get(DOUBTFUL).ok()??;
        self.doubt(&serde_json::from_slice(&raw).ok()?).await
    }

    /// The own statement `signed`, if it is what a device of the actor signed, or may be.
    async fn doubt(&self, signed: &Value) -> Option<Basis> {
        let finding = match self.judge_profile(&self.me.fid, signed).await {
            Ok(basis) => return Some(basis),
            Err((_, problem)) => problem,
        };
        let signed = SignedProfile::from_wire(signed).ok()?;
        let st = signed.statement();
        let signer = match finding {
            ProfileProblem::NoAnswer | ProfileProblem::InFuture => Standing::Unknown,
            // The signature was right.
            ProfileProblem::Unapproved => Standing::Revoked,
            ProfileProblem::Untrusted => {
                let signer = self.look_up_signer(st).await.ok()?;
                signed.verify_key(signer.cert.public_key()).ok()?;
                let approval = self.judge_approval(st, &signer.cert).await;
                let unapproved = matches!(approval, Err((ProfileState::Invalid, _)));
                if !(signer.revoked || self.signed_out(st) || unapproved) {
                    return None;
                }
                Standing::Revoked
            }
            _ => return None,
        };
        Some(Basis {
            statement: st.clone(),
            signer,
        })
    }

    /// The values of `statement`, of a device that is not in good standing, that the user did not
    /// set or confirm here. Of an unsigned profile (`sent`) those that it still has. A field
    /// without a value is among them: that device may have cleared it.
    fn to_confirm(
        &self,
        statement: &ProfileStatement,
        sent: Option<&Profile>,
    ) -> Option<ShownProfile> {
        let value = |field| get(statement.profile(), field).unwrap_or_default();
        if FIELDS.into_iter().all(|field| value(field).is_empty()) {
            return None; // nothing to decide on
        }
        let mut list = ShownProfile::default();
        let mut known = self.own_profile.known();
        for field in FIELDS {
            let there = sent.is_none_or(|sent| {
                same(field, plain(sent, field).unwrap_or_default(), value(field))
            });
            if there && !known.is_confirmed(field, value(field)) {
                *list.slot(field) = Some(value(field).to_owned());
            }
        }
        drop(known);
        (list != ShownProfile::default()).then_some(list)
    }

    async fn fetch_own_profile(&self) -> ChatResult<Profile> {
        let path = api_path!("/actors/{}/profile", self.me.fid);
        self.api.typed(Method::GET, &path, &[], None).await
    }

    /// The server sent the own profile: checks it, tells the application, and puts it right if
    /// this device can.
    pub(super) fn own_profile_soon(self: &Arc<Self>, profile: Profile) {
        self.own_profile.known().sent = Some(profile);
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            {
                let _one = this.own_profile.checking.lock().await;
                // Only the last one counts, if more came meanwhile.
                let Some(profile) = this.own_profile.known().sent.take() else {
                    return;
                };
                let mut profile = this.check_profile(&this.me.fid, profile).await;
                if profile.outdated
                    && let Ok(now) = this.fetch_own_profile().await
                {
                    // News of a change that was followed by another one is no older copy.
                    profile = this.check_profile(&this.me.fid, now).await;
                }
                {
                    let mut known = this.own_profile.known();
                    known.current = Some(profile.clone());
                    known.news = true;
                }
                this.emit(Event::ProfileUpdated(profile));
            }
            this.mend_profile();
        });
    }

    /// Devices were signed out: what their keys sign from now on must not outrank the profile.
    pub(super) fn sign_profile_again_soon(self: &Arc<Self>, sessions: BTreeSet<String>) {
        {
            let mut known = self.own_profile.known();
            known.revoked.extend(sessions);
            known.due = true;
            known.news = true;
        }
        self.mend_profile();
    }

    /// The device does not wait for its approval any more: what was shown meanwhile can be signed.
    pub(super) fn sign_profile_when_approved(self: &Arc<Self>) {
        {
            let mut known = self.own_profile.known();
            known.news = true;
            known.mended = None;
        }
        self.mend_profile();
    }

    /// Signs the own profile without being asked to, where that is needed and possible: now, or
    /// when the pause after the last try is over.
    fn mend_profile(self: &Arc<Self>) {
        let pause = {
            let mut known = self.own_profile.known();
            let since = known.mended.filter(|_| !known.due).map(|t| t.elapsed());
            let pause = since.and_then(|t| MEND_PAUSE.checked_sub(t));
            if pause.is_some() && std::mem::replace(&mut known.mend_waits, true) {
                return;
            }
            pause
        };
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            if let Some(pause) = pause {
                crate::rt::sleep_send(pause).await;
                this.own_profile.known().mend_waits = false;
            }
            let asked =
                (this.own_profile.known().current.as_ref()).and_then(|p| p.to_confirm.clone());
            let attempt = this.try_to_sign(&ProfileEdit::default(), false).await;
            match attempt {
                // To find that there is nothing to do, or nothing that may be done, was no try.
                Ok(Attempt::Clean(_) | Attempt::NotShown(..)) => {}
                Ok(Attempt::ToConfirm(profile)) => {
                    if profile.to_confirm != asked {
                        this.emit(Event::ProfileUpdated(profile));
                    }
                }
                Ok(Attempt::Signed(_) | Attempt::No(_)) => {
                    this.own_profile.known().mended = Some(Instant::now());
                }
                Err(err) => {
                    tracing::debug!(%err, "the profile is not signed yet");
                    this.own_profile.known().mended = Some(Instant::now());
                }
            }
        });
    }

    /// Signs the own profile with `edit`, or as it is if that is needed. `confirmed`: the user has
    /// just said that it is right.
    async fn try_to_sign(&self, edit: &ProfileEdit, confirmed: bool) -> ChatResult<Attempt> {
        let _one = self.own_profile.signing.lock().await;
        self.own_profile.known().news = false;
        let attempt = self.sign_profile(edit, confirmed).await;
        let mut known = self.own_profile.known();
        match &attempt {
            Ok(Attempt::Signed(p) | Attempt::Clean(p) | Attempt::No(p) | Attempt::ToConfirm(p)) => {
                known.current = Some(p.clone());
                known.not_shown.clear();
            }
            Ok(Attempt::NotShown(p, fields)) => {
                known.current = Some(p.clone());
                known.not_shown.clone_from(fields);
            }
            // It may work the next time.
            Err(_) => known.news = true,
        }
        drop(known);
        attempt
    }

    async fn sign_profile(&self, edit: &ProfileEdit, confirmed: bool) -> ChatResult<Attempt> {
        let by_itself = *edit == ProfileEdit::default();
        let mut last = None;
        // The version that the server has seen, if it says so.
        let mut taken = None;
        for _ in 0..TRIES {
            let sent = self.fetch_own_profile().await?;
            let (now, verified, basis) = self.look_at_own_profile(sent.clone()).await;
            // A device that is not approved signs nothing that anybody believes.
            if is_unchecked(&now) || self.is_waiting() {
                self.own_profile.known().news |= !self.is_waiting();
                return Ok(Attempt::No(now));
            }
            let doubted = basis.as_ref().is_some_and(|b| b.signer != Standing::Good);
            let due = self.own_profile.known().due;
            if by_itself && verified && !now.outdated && !doubted && !due {
                return Ok(Attempt::Clean(now));
            }
            // What a revoked device said, or perhaps one, is not signed because it was on the screen.
            let open = |field| {
                let asked = now.to_confirm.as_ref().and_then(|c| c.get(field));
                asked.is_some() && edit.get(field).is_none()
            };
            if FIELDS.into_iter().any(open) {
                return Ok(Attempt::ToConfirm(now));
            }
            // An unsigned profile was changed by an older client, perhaps: its fields count. A
            // broken one says nothing.
            let from_server = !verified && (now.state == ProfileState::Unsigned || basis.is_none());
            let plain = from_server.then_some(&sent);
            let (fields, not_shown) = self.may_sign(edit, plain, basis.as_ref());
            // What a device that is not in good standing said in fields that this client cannot
            // show goes: nobody can be asked about it.
            let unknown = (basis.as_ref().filter(|_| !doubted))
                .map_or_else(Map::new, |b| b.statement.unknown_fields());
            if by_itself
                && basis.is_none()
                && fields.iter().all(Option::is_none)
                && not_shown.is_empty()
            {
                return Ok(Attempt::Clean(now)); // nothing to sign
            }
            if !not_shown.is_empty() {
                return Ok(Attempt::NotShown(now, not_shown));
            }
            // That there is nothing is not confirmed unasked either.
            let nothing = !from_server && fields.iter().all(Option::is_none);
            if by_itself && !confirmed && doubted && nothing {
                return Ok(Attempt::Clean(now));
            }
            let known = (basis.as_ref().map(|b| b.statement.version())).max(taken);
            let Ok(signed) = self.signed_now(fields, unknown, known, doubted || due) else {
                return Ok(Attempt::No(now));
            };
            let body =
                serde_json::to_value(&signed).map_err(|e| ChatError::protocol(e.to_string()))?;
            let answer: ChatResult<Profile> = self
                .api
                .typed(Method::PUT, "/me/profile", &[], Some(&body))
                .await;
            match answer {
                Ok(profile) => {
                    self.keep_profile(signed.statement(), None).await;
                    let _ = self.engine.lock().await.storage().delete(DOUBTFUL);
                    self.own_profile.known().due = false;
                    let profile = apply(profile, signed.statement(), false);
                    return Ok(Attempt::Signed(profile));
                }
                // Another device was quicker: what it signed is the basis of the next try.
                Err(err) if err.code() == Some(&ChatErrorCode::StaleProfile) => {
                    taken = stale_version(&err);
                }
                // An older server, or one that does not take this: the plain form is left.
                Err(ChatError::Api { status, .. }) if (400..500).contains(&status) => {
                    tracing::debug!(status, "the server does not take the signed profile");
                    return Ok(Attempt::No(now));
                }
                Err(err) => return Err(err),
            }
            last = Some(now);
        }
        last.map(Attempt::No)
            .ok_or_else(|| ChatError::protocol("the profile was not signed"))
    }

    /// The fields to sign, and those that may not be: `edit`, and else the fields that the server
    /// has (`sent`) or those of the statement that the actor signed last (`basis`).
    fn may_sign(
        &self,
        edit: &ProfileEdit,
        sent: Option<&Profile>,
        basis: Option<&Basis>,
    ) -> ([Option<String>; 4], Vec<ProfileField>) {
        let mut fields: [Option<String>; 4] = Default::default();
        let mut not_shown = Vec::new();
        let mut known = self.own_profile.known();
        for (slot, field) in fields.iter_mut().zip(FIELDS) {
            let signed = basis.and_then(|b| get(b.statement.profile(), field));
            let value = match (edit.get(field), sent) {
                (Some(new), _) => new.as_deref(),
                (None, Some(sent)) => plain(sent, field),
                (None, None) => signed,
            };
            let Some(value) = value else {
                // The server says that it was cleared.
                let taken_out = edit.get(field).is_none() && signed.is_some();
                if taken_out && known.shown(field).as_deref() != Some("") {
                    not_shown.push(field);
                }
                continue;
            };
            let signer = basis.map(|b| b.signer);
            *slot = match signed.filter(|s| same(field, s, value)) {
                Some(signed) if signer == Some(Standing::Good) => Some(signed.to_owned()),
                Some(signed) if known.is_confirmed(field, signed) => Some(signed.to_owned()),
                // Not asked about, or it would not have come to this.
                Some(_) if edit.get(field).is_none() => None,
                _ => known.seen(field, value),
            };
            if slot.is_none() {
                not_shown.push(field);
            }
        }
        drop(known);
        (fields, not_shown)
    }

    fn signed_now(
        &self,
        [display_name, bio, avatar, banner]: [Option<String>; 4],
        unknown: Map<String, Value>,
        known: Option<u64>,
        highest: bool,
    ) -> ChatResult<SignedProfile> {
        let profile =
            PersonaProfile::new(display_name, bio, avatar, banner).map_err(ChatError::crypto)?;
        let (key, cert) = (self.registry.upgrade())
            .ok_or(ChatError::Closed)?
            .identity()?;
        let now = super::now_ms();
        let (version, issued_at) = if highest {
            highest_version(known, now)
        } else {
            next_version(known, now)
        };
        let statement = ProfileStatement::new(
            &self.me.fid.parse().map_err(ChatError::crypto)?,
            &self.me.session_id.parse().map_err(ChatError::crypto)?,
            cert.serial(),
            version,
            // The server's clock may be ahead, and the certificate is only valid from its time.
            issued_at.max(cert.validity().not_before),
            &profile,
        )
        .map_err(ChatError::crypto)?
        .with_unknown_fields(unknown);
        SignedProfile::sign(&key, statement).map_err(ChatError::crypto)
    }
}

impl<S: ClientStorage> ChatClient<S> {
    /// Changes the actor's own profile, and signs it if all of it is known to be the user's
    /// ([`Self::own_profile_shown`]). Else it goes to the server unsigned, and is signed once it
    /// was shown. Of values that a revoked device signed ([`Profile::to_confirm`]) it confirms
    /// those of the fields it names, with the same value too: if others are left, the edit goes
    /// out unsigned and the answer has them in `to_confirm`. Better ask for all of them in one step
    /// and pass them all.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn edit_profile(&self, edit: ProfileEdit) -> ChatResult<Profile> {
        let edit = edit.tidy();
        {
            let mut known = self.inner.own_profile.known();
            for field in FIELDS {
                if let Some(value) = edit.get(field) {
                    let value = value.as_deref().unwrap_or_default();
                    known.show(field, value);
                    *known.confirmed.slot(field) = Some(value.to_owned());
                }
            }
        }
        if edit != ProfileEdit::default()
            && let Attempt::Signed(profile) = self.inner.try_to_sign(&edit, false).await?
        {
            return Ok(profile);
        }
        let mut body = json!({});
        for (field, name) in FIELDS
            .into_iter()
            .zip(["display_name", "bio", "avatar", "banner"])
        {
            if let Some(value) = edit.get(field) {
                body[name] = json!(value);
            }
        }
        let profile = self
            .api()
            .typed(Method::PATCH, "/me/profile", &[], Some(&body))
            .await?;
        let profile = self.inner.check_profile(&self.inner.me.fid, profile).await;
        let mut known = self.inner.own_profile.known();
        known.current = Some(profile.clone());
        known.news = true;
        Ok(profile)
    }

    /// Tells the client which values of the actor's own profile the user has on the screen, as
    /// their own. An existing profile is signed by itself once all its values were shown, not
    /// necessarily at once: call this when the own values on the screen change, not for each frame
    /// (without news it costs nothing, but a profile that could not be checked is asked for each
    /// time). A picture counts only if its bytes came from
    /// [`Self::download_actor_image`] or [`Self::upload_picture`] of this client.
    ///
    /// Values that a device signed that is revoked now are not signed for having been shown: the
    /// answer has them in [`Profile::to_confirm`], and [`Self::confirm_profile`] signs them.
    ///
    /// # Errors
    ///
    /// If the server cannot be reached. Try again later.
    pub async fn own_profile_shown(&self, shown: &ShownProfile) -> ChatResult<OwnProfile> {
        {
            let mut known = self.inner.own_profile.known();
            let values = [
                &shown.display_name,
                &shown.bio,
                &shown.avatar,
                &shown.banner,
            ];
            for (field, value) in FIELDS.into_iter().zip(values) {
                if let Some(value) = value {
                    known.show(field, value);
                }
            }
            if !known.news
                && let Some(profile) = known.current.clone()
            {
                return Ok(OwnProfile {
                    profile,
                    not_shown: known.not_shown.clone(),
                });
            }
        }
        let (profile, not_shown) = match self
            .inner
            .try_to_sign(&ProfileEdit::default(), false)
            .await?
        {
            Attempt::Signed(p) | Attempt::Clean(p) | Attempt::No(p) | Attempt::ToConfirm(p) => {
                (p, Vec::new())
            }
            Attempt::NotShown(p, fields) => (p, fields),
        };
        Ok(OwnProfile { profile, not_shown })
    }

    /// The user says that `values` are right, those of [`Profile::to_confirm`] as they were shown,
    /// though a device signed them that is revoked now. Signs the profile. If the answer still has
    /// `to_confirm`, the profile changed meanwhile or not all values were given: ask again. If it
    /// has none but the state is not verified, the profile could not be signed now; the client does
    /// it later, until the application is closed.
    ///
    /// # Errors
    ///
    /// If the server cannot be reached. The client remembers the answer until the application is
    /// closed.
    pub async fn confirm_profile(&self, values: &ShownProfile) -> ChatResult<Profile> {
        {
            let mut known = self.inner.own_profile.known();
            for field in FIELDS {
                if let Some(value) = values.get(field) {
                    known.show(field, value);
                    *known.confirmed.slot(field) = Some(value.clone());
                }
            }
        }
        match self
            .inner
            .try_to_sign(&ProfileEdit::default(), true)
            .await?
        {
            Attempt::Signed(p)
            | Attempt::Clean(p)
            | Attempt::No(p)
            | Attempt::ToConfirm(p)
            | Attempt::NotShown(p, _) => Ok(p),
        }
    }

    /// Uploads a picture of the actor or a persona (PNG, JPEG or WebP, at most 2 MiB) and reads it
    /// back as the server serves it. Show the user [`UploadedPicture::data`] before it is used:
    /// the server encodes pictures anew, and the signature covers what it made of this one.
    ///
    /// # Errors
    ///
    /// If the server refuses the image (too large, not what `content_type` says).
    pub async fn upload_picture(
        &self,
        bytes: &[u8],
        content_type: &str,
    ) -> ChatResult<UploadedPicture> {
        let id = self.upload_image(bytes, content_type).await?;
        let data = self.download_image(&id).await?;
        Ok(UploadedPicture { id, data })
    }

    /// The picture `id` as a persona's profile should name it: with its hash if this client got
    /// its bytes to show ([`Self::upload_picture`], [`Self::download_actor_image`]), else as it is.
    #[must_use]
    pub fn picture_reference(&self, id: &str) -> String {
        let known = self.inner.own_profile.known();
        known
            .pinned(reference::id(id))
            .filter(|_| !reference::is_pinned(id))
            .unwrap_or(id)
            .to_owned()
    }

    /// Gives the pictures of `list`, the actor's personas, their hash where the user has seen
    /// them in this client. Returns the IDs of the personas that changed: present those again
    /// where they are presented.
    pub async fn pin_persona_pictures(
        &self,
        personas: &PersonasClient,
        list: &[Persona],
    ) -> Vec<String> {
        let mut changed = Vec::new();
        for persona in list {
            let mut fields = Map::new();
            for (name, picture) in [("avatar", &persona.avatar), ("banner", &persona.banner)] {
                if let Some(id) = picture {
                    let pinned = self.picture_reference(id);
                    if pinned != *id {
                        fields.insert(name.to_owned(), json!(pinned));
                    }
                }
            }
            // An older server does not know such references: then they stay as they are.
            if !fields.is_empty()
                && personas
                    .update(&persona.pid, &Value::Object(fields))
                    .await
                    .is_ok()
            {
                changed.push(persona.pid.clone());
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_crowd_from_one_server_drives_out_nobody_elses_people() {
        let mut list = vec!["me@big.test".to_owned(), "friend@small.test".to_owned()];
        list.extend((0..MAX_NEWEST - 2).map(|n| format!("u{n}@big.test")));
        assert_eq!(surplus(&list, "me@big.test"), None);
        list.push("last@big.test".into());
        assert_eq!(surplus(&list, "me@big.test"), Some(2));
    }
}
