// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! In-process simulation: home servers, a certificate resolver, a fake host
//! that orders commits and routes messages, and devices running the engine.

#![allow(dead_code, clippy::missing_panics_doc)]

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use harmony_core::certs::{IdCert, IdCsr, Serial, ValidityPeriod};
use harmony_core::fid::Fid;
use harmony_core::keys::SigningKey;
use harmony_core::session_id::SessionId;
use harmony_e2ee::approval::{
    ApprovalKind, ApprovalSet, ApprovalStatement, Revocation, Statements, View,
};
use harmony_e2ee::content::Envelope;
use harmony_e2ee::host::HostValidator;
use harmony_e2ee::wire::{
    AppMessage, AppMessageRequest, ClaimedKeyPackage, CommitEvent, CommitKind, CommitRequest,
    DeviceRef, Group, GroupInfoResponse, GroupKind, GroupNeeded, HistoryRequestEvent, KeyEpoch,
    ReconcileLease, RemoveEntry, WelcomeItem,
};
use harmony_e2ee::{
    AppMessageOutcome, B64, CertResolver, Clock, CommitOutcome, Decrypted, DeviceIdentity,
    E2eeEngine, EnvelopeDraft, Lookup, MemoryStore, SessionCerts,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

pub const HOST: &str = "chat.example.org";

/// Shared, adjustable clock.
#[derive(Clone)]
pub struct TestClock(pub Arc<AtomicU64>);

impl TestClock {
    pub fn now() -> Self {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        Self(Arc::new(AtomicU64::new(u64::try_from(ms).unwrap())))
    }
    pub fn ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    pub fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }

    pub fn back(&self, ms: u64) {
        self.0.fetch_sub(ms, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.ms()
    }
}

/// Approval statements by actor, as their providers serve them (§4.2.7).
pub type Approvals = Arc<RwLock<HashMap<String, Statements>>>;

/// Certificate directory shared by everyone, and the approval statements of every actor.
#[derive(Default, Clone)]
pub struct TestResolver(
    pub Arc<RwLock<HashMap<(String, String), SessionCerts>>>,
    pub Approvals,
);

impl CertResolver for TestResolver {
    fn approvals(&self, fid: &Fid, _session_id: &SessionId) -> Lookup<Statements> {
        match self.1.read().unwrap().get(&fid.to_string()) {
            Some(s) => Lookup::Found(s.clone()),
            None => Lookup::NotFound,
        }
    }

    fn known_approvals(&self, fid: &Fid) -> Option<Arc<Statements>> {
        let all = self.1.read().unwrap();
        all.get(&fid.to_string()).cloned().map(Arc::new)
    }

    fn forget_approvals(&self, _: &Fid) {}

    fn session_certs(&self, fid: &Fid, session_id: &SessionId) -> Lookup<SessionCerts> {
        match self
            .0
            .read()
            .unwrap()
            .get(&(fid.to_string(), session_id.to_string()))
        {
            Some(c) => Lookup::Found(c.clone()),
            None => Lookup::NotFound,
        }
    }
}

impl TestResolver {
    /// Publishes a statement on the actor's provider.
    pub fn publish(&self, st: ApprovalStatement) {
        self.1
            .write()
            .unwrap()
            .entry(st.fid.clone())
            .or_default()
            .approvals
            .push(st);
    }

    /// Publishes a revocation on the actor's provider.
    pub fn publish_revocation(&self, st: Revocation) {
        self.1
            .write()
            .unwrap()
            .entry(st.fid.clone())
            .or_default()
            .revocations
            .push(st);
    }

    pub fn statements(&self, fid: &str) -> Statements {
        self.1.read().unwrap().get(fid).cloned().unwrap_or_default()
    }
    pub fn revoke(&self, d: &DeviceRef, at_ms: u64) {
        self.0
            .write()
            .unwrap()
            .get_mut(&(d.fid.clone(), d.session_id.clone()))
            .unwrap()
            .revoked_at = Some(at_ms);
    }
}

/// A home server issuing certificates valid around the test clock.
pub struct HomeServer {
    pub key: SigningKey,
    pub cert: IdCert,
    next_serial: u64,
}

impl HomeServer {
    pub fn new(rng: &mut ChaCha20Rng, domain: &str, now_s: u64) -> Self {
        let key = SigningKey::generate(rng);
        let csr = IdCsr::home_server(domain, &key).unwrap();
        let validity = ValidityPeriod {
            not_before: now_s - 7200,
            not_after: now_s + 365 * 24 * 3600,
        };
        let cert = IdCert::self_sign(&csr, &key, Serial::try_from(1).unwrap(), validity).unwrap();
        Self {
            key,
            cert,
            next_serial: 1000,
        }
    }

    pub fn issue(
        &mut self,
        rng: &mut ChaCha20Rng,
        fid: &str,
        session: &str,
        now_s: u64,
    ) -> (SigningKey, IdCert) {
        let key = SigningKey::generate(rng);
        let fid: Fid = fid.parse().unwrap();
        let sid: SessionId = session.parse().unwrap();
        let csr = IdCsr::actor(&fid, sid, &key).unwrap();
        let validity = ValidityPeriod {
            not_before: now_s - 3600,
            not_after: now_s + 30 * 24 * 3600,
        };
        let cert = IdCert::issue(
            &csr,
            &self.cert,
            &self.key,
            Serial::try_from(self.next_serial).unwrap(),
            validity,
            now_s,
        )
        .unwrap();
        self.next_serial += 1;
        (key, cert)
    }
}

/// Events the host delivers to a device.
#[derive(Debug, Clone)]
pub enum Ev {
    Commit(CommitEvent),
    Welcome(WelcomeItem),
    App(AppMessage),
    HistoryRequest(HistoryRequestEvent),
}

pub struct HostGroup {
    pub group: Group,
    pub commits: Vec<CommitEvent>,
    pub group_info: B64,
    pub roster: Vec<DeviceRef>,
    /// Old leaves of resynced devices, removed by the next lease (§4.4.7).
    pub stale: Vec<DeviceRef>,
}

/// The fake host: orders commits (first valid commit per epoch wins),
/// stores envelopes, routes application messages and history requests.
#[derive(Default)]
pub struct Host {
    pub groups: HashMap<B64, HostGroup>,
    pub key_packages: HashMap<DeviceRef, VecDeque<B64>>,
    pub last_resort: HashMap<DeviceRef, B64>,
    pub channels: HashMap<String, Vec<Envelope>>,
    pub channel_group: HashMap<String, B64>,
    pub keepers: Vec<DeviceRef>,
    next_id: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HostError {
    CommitConflict(u64),
    StaleEpoch,
    /// The host's own validation (`harmony_e2ee::host`) refused the commit.
    Invalid(String),
}

/// The host a group is on: personal groups are on their owner's home server.
pub fn host_of(kind: GroupKind, fid: Option<&str>) -> String {
    match (kind, fid) {
        (GroupKind::Personal, Some(fid)) => fid.parse::<Fid>().unwrap().host(),
        _ => HOST.to_owned(),
    }
}

/// The group extension the host expects for `g`.
pub fn expected_ext(g: &Group) -> harmony_e2ee::group_ext::GroupExt {
    harmony_e2ee::group_ext::GroupExt::new(
        &host_of(g.kind, g.fid.as_deref()),
        g.kind,
        g.community_id.clone(),
        g.scope_id.clone(),
        g.channel_id.clone(),
        g.fid.clone(),
    )
}

impl Host {
    pub fn next_id(&mut self) -> String {
        self.next_id += 1;
        // Monotonic, ULID-shaped ids.
        format!("01JE{:022}", self.next_id)
    }

    pub fn group(&self, gid: &B64) -> &HostGroup {
        &self.groups[gid]
    }

    pub fn claim(&mut self, d: &DeviceRef) -> Option<B64> {
        self.key_packages
            .get_mut(d)
            .and_then(VecDeque::pop_front)
            .or_else(|| self.last_resort.get(d).cloned())
    }

    pub fn post_commit(
        &mut self,
        req: &CommitRequest,
        sender: &DeviceRef,
    ) -> Result<u64, HostError> {
        let g = self.groups.get_mut(&req.group_id).unwrap();
        if req.epoch != g.group.epoch {
            return Err(HostError::CommitConflict(g.group.epoch));
        }
        // Like the real host: the commit must be valid for the group's public state.
        HostValidator::new()
            .unwrap()
            .check_commit(
                g.group_info.as_slice(),
                req.commit.as_slice(),
                req.group_info.as_slice(),
                req.welcome.as_ref().map(B64::as_slice),
                &expected_ext(&g.group),
                req.group_id.as_slice(),
            )
            .map_err(|e| HostError::Invalid(e.to_string()))?;
        g.group.epoch += 1;
        g.group_info = req.group_info.clone();
        g.commits.push(CommitEvent {
            group_id: req.group_id.clone(),
            epoch: g.group.epoch,
            commit: req.commit.clone(),
            sender: Some(sender.clone()),
            kind: Some(req.kind),
        });
        Ok(g.group.epoch)
    }

    pub fn accept_envelope(&mut self, mut env: Envelope, now: u64) -> Result<Envelope, HostError> {
        let gid = &self.channel_group[&env.channel_id];
        if *gid != env.group_id || self.groups[gid].group.epoch != env.epoch {
            return Err(HostError::StaleEpoch);
        }
        env.id = Some(self.next_id());
        env.created_at = Some(now);
        self.channels
            .entry(env.channel_id.clone())
            .or_default()
            .push(env.clone());
        Ok(env)
    }

    pub fn key_epochs(&self, channel: &str) -> Vec<KeyEpoch> {
        let mut seen: Vec<KeyEpoch> = Vec::new();
        for e in self.channels.get(channel).into_iter().flatten().rev() {
            if !seen
                .iter()
                .any(|k| k.group_id == e.group_id && k.epoch == e.epoch)
            {
                seen.push(KeyEpoch {
                    group_id: e.group_id.clone(),
                    epoch: e.epoch,
                    first_message_id: None,
                    last_message_id: None,
                    count: 1,
                });
            }
        }
        seen
    }
}

pub struct Dev {
    pub engine: E2eeEngine<MemoryStore>,
    pub inbox: VecDeque<Ev>,
    pub log: Vec<String>,
}

pub struct World {
    pub rng: ChaCha20Rng,
    pub clock: TestClock,
    pub resolver: TestResolver,
    pub servers: HashMap<String, HomeServer>,
    pub host: Host,
    pub devs: BTreeMap<DeviceRef, Dev>,
    pub identities: HashMap<DeviceRef, (SigningKey, IdCert)>,
    /// Devices [`World::add_device`] approved, in order.
    pub approved_devices: Vec<DeviceRef>,
    /// Who the host says is in a DM, and whether that is a one-to-one DM. Without an entry:
    /// whoever is in its group.
    pub participants: HashMap<String, (Vec<String>, bool)>,
    /// People the host does not name as members of its communities. Everybody else is one.
    pub hidden: BTreeSet<String>,
}

pub fn dref(fid: &str, session: &str) -> DeviceRef {
    DeviceRef::new(fid, session)
}

impl World {
    pub fn new() -> Self {
        Self {
            rng: ChaCha20Rng::seed_from_u64(7),
            clock: TestClock::now(),
            resolver: TestResolver::default(),
            servers: HashMap::new(),
            host: Host::default(),
            devs: BTreeMap::new(),
            identities: HashMap::new(),
            approved_devices: Vec::new(),
            participants: HashMap::new(),
            hidden: BTreeSet::new(),
        }
    }

    pub fn now_s(&self) -> u64 {
        self.clock.ms() / 1000
    }

    /// Issues a session certificate and registers it with the resolver.
    pub fn issue(&mut self, fid: &str, session: &str) -> (SigningKey, IdCert) {
        let domain = fid.split('@').nth(1).unwrap().to_owned();
        let now_s = self.now_s();
        let server = self
            .servers
            .entry(domain.clone())
            .or_insert_with(|| HomeServer::new(&mut self.rng, &domain, now_s));
        let (key, cert) = server.issue(&mut self.rng, fid, session, now_s);
        let home = server.cert.clone();
        let mut dir = self.resolver.0.write().unwrap();
        let entry = dir
            .entry((fid.to_owned(), session.to_owned()))
            .or_insert_with(|| SessionCerts {
                home_server: home,
                certs: Vec::new(),
                revoked_at: None,
            });
        entry.certs.push(cert.clone());
        (key, cert)
    }

    /// A new device with certificate, engine and uploaded key packages, approved (§4.2.7):
    /// the actor's first device is the root, later ones are approved by the first.
    pub fn add_device(&mut self, fid: &str, session: &str) -> DeviceRef {
        let d = self.add_unapproved_device(fid, session);
        let first = self
            .approved_devices
            .iter()
            .find(|r| r.fid == fid && self.devs.contains_key(*r))
            .cloned();
        let st = match first {
            None => self
                .engine(&d)
                .approval_root("first_device", &Statements::default())
                .unwrap(),
            Some(approver) => {
                let subject = self.engine(&d).identity_key();
                self.engine(&approver)
                    .approve_device(&d.session_id, &subject, "prompt")
                    .unwrap()
            }
        };
        self.resolver.publish(st);
        self.approved_devices.push(d.clone());
        d
    }

    /// A revocation of the devices `of` signed by `by`; it keeps all they signed so far.
    pub fn revocation(&mut self, by: &DeviceRef, of: &[&DeviceRef]) -> Revocation {
        self.revocation_under(by, of, u64::MAX)
    }

    /// [`Self::revocation`] by a device that knows no root dated after `until`.
    pub fn revocation_under(
        &mut self,
        by: &DeviceRef,
        of: &[&DeviceRef],
        until: u64,
    ) -> Revocation {
        let key = |w: &Self, d: &DeviceRef| w.identities[d].0.verifying_key().fingerprint();
        let view = View::at(self.clock.ms());
        let mut known = self.resolver.statements(&by.fid);
        (known.approvals).retain(|s| s.kind != ApprovalKind::Root || s.issued_at <= until);
        let set = ApprovalSet::evaluate(&by.fid, &known, &view).unwrap();
        let revoked: Vec<_> = of.iter().map(|d| key(self, d)).collect();
        Revocation::sign(
            &self.identities[by].0,
            &by.fid,
            &set.root,
            &revoked,
            &set.statements_by(&revoked),
            "signed_out",
            self.clock.ms(),
        )
        .unwrap()
    }

    /// Restarts the device with the store a version from before approvals left.
    pub fn before_approvals(&mut self, d: &DeviceRef) {
        use harmony_e2ee::Storage as _;
        let clock = self.clock.clone();
        let store = MemoryStore::import(&self.engine(d).storage().export().unwrap()).unwrap();
        for (key, _) in store.scan("approval-").unwrap() {
            store.delete(&key).unwrap();
        }
        for (key, raw) in store.scan("group/").unwrap() {
            let mut record: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            for new in ["refused", "refused_leaves", "unapproved", "rules"] {
                record.as_object_mut().unwrap().remove(new);
            }
            let raw = serde_json::to_vec(&record).unwrap();
            store.put(&key, &raw).unwrap();
        }
        self.dev(d).engine = E2eeEngine::load(store, Box::new(clock)).unwrap();
    }

    /// The device's approval status, from its actor's published statements.
    pub fn status(&mut self, d: &DeviceRef) -> harmony_e2ee::ApprovalStatus {
        let statements = self.resolver.statements(&d.fid);
        self.engine(d).own_approval(&statements).unwrap()
    }

    /// A new device that no other device of the actor approved yet.
    pub fn add_unapproved_device(&mut self, fid: &str, session: &str) -> DeviceRef {
        let d = dref(fid, session);
        let (key, cert) = self.issue(fid, session);
        self.identities
            .insert(d.clone(), (key.clone(), cert.clone()));
        let engine = E2eeEngine::create(
            MemoryStore::new(),
            DeviceIdentity {
                identity_key: key,
                cert,
            },
            Box::new(self.clock.clone()),
        )
        .unwrap();
        self.devs.insert(
            d.clone(),
            Dev {
                engine,
                inbox: VecDeque::new(),
                log: Vec::new(),
            },
        );
        self.upload_key_packages(&d, 3);
        d
    }

    pub fn upload_key_packages(&mut self, d: &DeviceRef, n: usize) {
        let up = self.dev(d).engine.key_package_batch(n, true).unwrap();
        self.host
            .key_packages
            .entry(d.clone())
            .or_default()
            .extend(up.key_packages);
        if let Some(lr) = up.last_resort {
            self.host.last_resort.insert(d.clone(), lr);
        }
    }

    pub fn dev(&mut self, d: &DeviceRef) -> &mut Dev {
        self.devs.get_mut(d).unwrap()
    }

    /// The device's engine, which knows who the host says is in its communities.
    pub fn engine(&mut self, d: &DeviceRef) -> &mut E2eeEngine<MemoryStore> {
        let people = self.devs.keys().map(|d| d.fid.clone());
        let people: BTreeSet<_> = people.filter(|f| !self.hidden.contains(f)).collect();
        let engine = &mut self.devs.get_mut(d).unwrap().engine;
        let groups = self.host.groups.values();
        let communities: BTreeSet<_> = groups
            .filter_map(|g| g.group.community_id.as_ref())
            .collect();
        for community in communities {
            engine
                .note_members(HOST, community, people.clone(), None)
                .unwrap();
        }
        engine
    }

    /// `mls.group_needed` to `creator`, then `POST /mls/groups`.
    pub fn create_group(
        &mut self,
        creator: &DeviceRef,
        kind: GroupKind,
        community: Option<&str>,
        channel: Option<&str>,
    ) -> B64 {
        let lease = GroupNeeded {
            lease_id: self.host.next_id(),
            kind,
            community_id: community.map(str::to_owned),
            scope_id: community.map(|_| B64(vec![0xAB; 32])),
            channel_id: channel.map(str::to_owned),
            expires_at: self.clock.ms() + 30_000,
        };
        let host = host_of(kind, Some(&creator.fid));
        let req = self.engine(creator).create_group(&host, &lease).unwrap();
        let group = Group {
            group_id: req.group_id.clone(),
            kind,
            community_id: lease.community_id.clone(),
            scope_id: lease.scope_id.clone(),
            channel_id: lease.channel_id.clone(),
            fid: (kind == GroupKind::Personal).then(|| creator.fid.clone()),
            epoch: 0,
            archived: false,
            created_at: self.clock.ms(),
        };
        self.host.groups.insert(
            req.group_id.clone(),
            HostGroup {
                group,
                commits: Vec::new(),
                group_info: req.group_info,
                roster: vec![creator.clone()],
                stale: Vec::new(),
            },
        );
        req.group_id
    }

    /// What a client that knows the channel expects of its group (an honest host's one).
    pub fn expected(&self, channel: &str, gid: &B64) -> harmony_e2ee::ChannelGroup {
        let g = &self.host.group(gid).group;
        let host = expected_ext(g).host;
        if let (Some(c), Some(s)) = (&g.community_id, &g.scope_id) {
            return harmony_e2ee::ChannelGroup::scope(&host, channel, c, s.clone());
        }
        let people = self.participants.get(channel).cloned();
        let (fids, fixed) = people.unwrap_or_else(|| {
            let roster = &self.host.group(gid).roster;
            (roster.iter().map(|d| d.fid.clone()).collect(), false)
        });
        harmony_e2ee::ChannelGroup::dm(&host, channel, fids, fixed)
    }

    pub fn bind_channel(&mut self, channel: &str, gid: &B64) {
        self.host
            .channel_group
            .insert(channel.to_owned(), gid.clone());
    }

    /// A lease to `committer` adding and removing devices, committed and
    /// delivered. Returns the new epoch, or `None` if nothing was committed.
    pub fn reconcile(
        &mut self,
        gid: &B64,
        committer: &DeviceRef,
        add: &[DeviceRef],
        remove: &[DeviceRef],
        rotate: bool,
    ) -> Option<u64> {
        let hg = self.host.group(gid);
        let epoch = hg.group.epoch;
        let mut remove_devs: Vec<DeviceRef> = remove.to_vec();
        remove_devs.extend(hg.stale.iter().cloned());
        let members = self.engine(committer).group_members(gid).unwrap();
        // A stale entry names the leaf the device had before resyncing: the
        // one whose key is not the device's current MLS key.
        let mut removes = Vec::new();
        for d in &remove_devs {
            let current = self.engine(d).credential().mls_key.clone();
            let is_stale = self.host.group(gid).stale.contains(d);
            for m in members.iter().filter(|m| m.device.as_ref() == Some(d)) {
                if is_stale && m.signature_key == current {
                    continue;
                }
                removes.push(RemoveEntry {
                    leaf_index: m.leaf_index,
                    fid: d.fid.clone(),
                    session_id: d.session_id.clone(),
                });
            }
        }
        let lease = ReconcileLease {
            lease_id: self.host.next_id(),
            group_id: gid.clone(),
            epoch,
            expires_at: self.clock.ms() + 30_000,
            add: add.to_vec(),
            remove: removes,
            rotate,
        };
        let kps: Vec<ClaimedKeyPackage> = add
            .iter()
            .filter_map(|d| {
                self.host.claim(d).map(|kp| ClaimedKeyPackage {
                    fid: d.fid.clone(),
                    session_id: d.session_id.clone(),
                    key_package: kp,
                })
            })
            .collect();
        let resolver = self.resolver.clone();
        let out = self
            .engine(committer)
            .reconcile(&lease, &kps, &resolver)
            .unwrap();
        let req = out.commit?;
        self.post_and_deliver(&req, committer, add, remove, &out.skipped)
    }

    /// Posts a member commit; on success merges it and delivers events.
    pub fn post_and_deliver(
        &mut self,
        req: &CommitRequest,
        committer: &DeviceRef,
        add: &[DeviceRef],
        remove: &[DeviceRef],
        skipped: &[DeviceRef],
    ) -> Option<u64> {
        let gid = req.group_id.clone();
        match self.host.post_commit(req, committer) {
            Ok(epoch) => {
                let resolver = self.resolver.clone();
                let outcome = self
                    .engine(committer)
                    .commit_accepted(&gid, &resolver)
                    .unwrap();
                let ev = self.host.group(&gid).commits.last().unwrap().clone();
                let old: Vec<DeviceRef> = self.host.group(&gid).roster.clone();
                for d in &old {
                    self.devs
                        .get_mut(d)
                        .unwrap()
                        .inbox
                        .push_back(Ev::Commit(ev.clone()));
                }
                let hg = self.host.groups.get_mut(&gid).unwrap();
                hg.roster.retain(|d| !remove.contains(d));
                hg.stale.clear();
                let added: Vec<DeviceRef> = add
                    .iter()
                    .filter(|d| !skipped.contains(d))
                    .cloned()
                    .collect();
                for d in &added {
                    if !hg.roster.contains(d) {
                        hg.roster.push(d.clone());
                    }
                }
                if let Some(w) = &req.welcome {
                    let item = WelcomeItem {
                        id: self.host.next_id(),
                        group_id: gid.clone(),
                        epoch,
                        welcome: w.clone(),
                    };
                    for d in &added {
                        self.devs
                            .get_mut(d)
                            .unwrap()
                            .inbox
                            .push_back(Ev::Welcome(item.clone()));
                    }
                }
                // Messages of the new epoch go out after the roster update.
                self.handle_commit_outcome(committer, outcome);
                Some(epoch)
            }
            Err(HostError::CommitConflict(_)) => {
                self.engine(committer).commit_rejected(&gid).unwrap();
                None
            }
            Err(e) => panic!("{e:?}"),
        }
    }

    /// External join (or resync) of `d` into `gid`, delivered to the roster.
    pub fn external_join(&mut self, d: &DeviceRef, gid: &B64, kind: CommitKind) -> u64 {
        let hg = self.host.group(gid);
        let info = GroupInfoResponse {
            epoch: hg.group.epoch,
            group_info: hg.group_info.clone(),
        };
        let group = hg.group.clone();
        let resolver = self.resolver.clone();
        let req = self
            .engine(d)
            .external_join(
                &host_of(group.kind, group.fid.as_deref()),
                &group,
                &info,
                kind,
                &resolver,
            )
            .unwrap();
        let epoch = self
            .host
            .post_commit(&req, d)
            .expect("external join accepted");
        self.engine(d)
            .external_join_accepted(gid, &req.commit)
            .unwrap();
        let ev = self.host.group(gid).commits.last().unwrap().clone();
        let roster = self.host.group(gid).roster.clone();
        for r in &roster {
            self.devs
                .get_mut(r)
                .unwrap()
                .inbox
                .push_back(Ev::Commit(ev.clone()));
        }
        let hg = self.host.groups.get_mut(gid).unwrap();
        if hg.roster.contains(d) {
            hg.stale.push(d.clone());
        } else {
            hg.roster.push(d.clone());
        }
        epoch
    }

    /// Routes an application message to its recipients.
    pub fn route_app(&mut self, sender: &DeviceRef, m: &AppMessageRequest) {
        let roster = &self.host.group(&m.group_id).roster;
        for r in &m.recipients {
            assert!(roster.contains(r), "recipient must be in R(g)");
        }
        let id = self.host.next_id();
        let msg = AppMessage {
            id,
            group_id: m.group_id.clone(),
            epoch: m.epoch,
            sender: sender.clone(),
            message: m.message.clone(),
        };
        for r in &m.recipients {
            self.devs
                .get_mut(r)
                .unwrap()
                .inbox
                .push_back(Ev::App(msg.clone()));
        }
    }

    /// Catches a device up on commits it missed (`GET .../commits`).
    pub fn catch_up(&mut self, d: &DeviceRef, gid: &B64) {
        let resolver = self.resolver.clone();
        let Some(have) = self.engine(d).group_epoch(gid) else {
            return;
        };
        let missing: Vec<CommitEvent> = self
            .host
            .group(gid)
            .commits
            .iter()
            .filter(|c| c.epoch > have)
            .cloned()
            .collect();
        for c in missing {
            let out = self.engine(d).process_commit(&c, &resolver).unwrap();
            self.handle_commit_outcome(d, out);
        }
    }

    fn handle_commit_outcome(&mut self, d: &DeviceRef, out: CommitOutcome) {
        if let CommitOutcome::Applied { outgoing, .. } = out {
            for m in &outgoing {
                self.route_app(d, m);
            }
            if let Some(m) = outgoing.first() {
                self.engine(d).owed_sent(&m.group_id).unwrap();
            }
        }
    }

    /// Delivers queued events until every inbox is empty.
    pub fn pump(&mut self) {
        let resolver = self.resolver.clone();
        loop {
            let next = self
                .devs
                .iter_mut()
                .find_map(|(d, dev)| dev.inbox.pop_front().map(|e| (d.clone(), e)));
            let Some((d, ev)) = next else { break };
            match ev {
                Ev::Commit(c) => {
                    let out = self.engine(&d).process_commit(&c, &resolver).unwrap();
                    self.dev(&d)
                        .log
                        .push(format!("commit {} -> {out:?}", c.epoch));
                    match out {
                        CommitOutcome::PendingEpoch { .. } => self.catch_up(&d, &c.group_id),
                        other => self.handle_commit_outcome(&d, other),
                    }
                }
                Ev::Welcome(w) => {
                    let group = self.host.group(&w.group_id).group.clone();
                    let j = self
                        .engine(&d)
                        .process_welcome(
                            &host_of(group.kind, group.fid.as_deref()),
                            &w,
                            &group,
                            &resolver,
                        )
                        .unwrap();
                    self.dev(&d).log.push(format!("welcome {j:?}"));
                    // Commits after the welcome may have been queued already.
                    self.catch_up(&d, &w.group_id);
                }
                Ev::App(m) => {
                    let out = self.engine(&d).process_app_message(&m, &resolver).unwrap();
                    self.dev(&d).log.push(format!("app -> {out:?}"));
                    if out == AppMessageOutcome::PendingEpoch {
                        self.catch_up(&d, &m.group_id);
                        self.dev(&d).inbox.push_back(Ev::App(m));
                    }
                }
                Ev::HistoryRequest(r) => {
                    let expected = self.expected(&r.channel_id, &r.group_id);
                    let msgs = self
                        .engine(&d)
                        .answer_history_request(&r, &expected)
                        .unwrap();
                    for m in msgs {
                        self.route_app(&d, &m);
                    }
                }
            }
        }
    }

    /// Encrypts and posts a text message; retries on `STALE_EPOCH`.
    pub fn send(&mut self, d: &DeviceRef, channel: &str, text: &str) -> Envelope {
        let gid = self.host.channel_group[channel].clone();
        let mut draft = EnvelopeDraft::message(
            channel,
            &gid,
            serde_json::json!({ "text": text, "format": "markdown", "reply_to": null,
                "attachments": [], "embeds": [], "silent": false,
                "mentions": { "users": [], "roles": [], "everyone": false } }),
        );
        let expected = self.expected(channel, &gid);
        for _ in 0..3 {
            let env = self.engine(d).encrypt(draft.clone(), &expected).unwrap();
            match self.host.accept_envelope(env.clone(), self.clock.ms()) {
                Ok(stored) => return stored,
                Err(HostError::StaleEpoch) => {
                    draft.client_ref = Some(env.client_ref);
                    self.catch_up(d, &gid);
                }
                Err(e) => panic!("{e:?}"),
            }
        }
        panic!("send failed");
    }

    /// Decrypts every envelope of a channel on `d`.
    pub fn read(&mut self, d: &DeviceRef, channel: &str) -> Vec<Decrypted> {
        let envs = self.host.channels.get(channel).cloned().unwrap_or_default();
        let resolver = self.resolver.clone();
        envs.iter()
            .map(|e| self.engine(d).decrypt(e, &resolver))
            .collect()
    }

    /// The texts `d` can read in a channel, in order (`None` = not ready).
    pub fn texts(&mut self, d: &DeviceRef, channel: &str) -> Vec<Option<String>> {
        self.read(d, channel)
            .into_iter()
            .map(|x| match x {
                Decrypted::Ready(r) => r.payload.body["text"].as_str().map(str::to_owned),
                _ => None,
            })
            .collect()
    }

    /// `POST /history/requests` then `history.request` to up to 3 online
    /// candidates of the channel's current group (keepers first).
    pub fn request_history(&mut self, d: &DeviceRef, channel: &str) {
        let epochs = self.host.key_epochs(channel);
        let Some(body) = self.engine(d).missing_history(channel, &epochs) else {
            return;
        };
        let gid = self.host.channel_group[channel].clone();
        let mut candidates: Vec<DeviceRef> = self
            .host
            .group(&gid)
            .roster
            .iter()
            .filter(|r| *r != d)
            .cloned()
            .collect();
        candidates.sort_by_key(|c| !self.host.keepers.contains(c));
        let ev = HistoryRequestEvent {
            request_id: self.host.next_id(),
            requester: d.clone(),
            channel_id: channel.to_owned(),
            group_id: gid,
            entries: body.entries,
        };
        for c in candidates.into_iter().take(3) {
            self.dev(&c).inbox.push_back(Ev::HistoryRequest(ev.clone()));
        }
        self.pump();
    }
}
