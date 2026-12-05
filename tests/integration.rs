//! Local integration fixtures: real approved Grid, synthetic authority keys,
//! clock and enqueue/stop evidence. No network, real worker or live data proof.
use ed25519_dalek::{Signer, SigningKey};
use loxi_architect_sdk::{core::*, *};
use loxi_architect_sdk::{Error, Result};
use loxi_orchestrator as grid;
use sha2::{Digest as _, Sha256};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    rc::Rc,
};

const NOW: u64 = 10_000;
const GRID: ServiceId = ServiceId([90; 16]);
const DATA: ServiceId = ServiceId([91; 16]);
fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}
fn domain(n: u8) -> Name {
    name(if n == 1 { "domain-one" } else { "domain-two" })
}
fn q(n: u8, s: &str) -> QualifiedId {
    QualifiedId {
        domain: domain(n),
        name: name(s),
        version: 1,
    }
}
fn d(n: u8) -> Digest {
    Digest([n; 32])
}
fn sha(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}
fn window() -> Validity {
    Validity {
        issued_ms: 9_000,
        expires_ms: 40_000,
    }
}
fn owner(n: u8) -> Owner {
    Owner {
        authority: AuthorityId([n; 16]),
        kind: OwnerKind::Client,
        subject: OwnerId([n + 10; 16]),
    }
}
fn authority_key(n: u8) -> KeyId {
    KeyId([n + 20; 16])
}
fn data_key(n: u8) -> KeyId {
    KeyId([n + 30; 16])
}
fn sign<T: Canonical>(body: &T, n: u8) -> Signature {
    Signature(List(
        key(n).sign(&encode(body).unwrap()).to_bytes().to_vec(),
    ))
}
fn ctx(n: u8, purpose: Purpose) -> CredentialContext {
    let data = purpose == Purpose::DataAccess;
    CredentialContext {
        domain: domain(n),
        issuer: owner(n).authority,
        key: if data { data_key(n) } else { authority_key(n) },
        algorithm: SignatureAlgorithm::Ed25519,
        audience: if data {
            Audience::DataPlane
        } else {
            Audience::Grid
        },
        audience_id: if data { DATA } else { GRID },
        purpose,
        policy_generation: 1,
        validity: window(),
    }
}
fn profile(n: u8) -> ProfileIdentity {
    ProfileIdentity {
        schema: q(n, "profile"),
        artifact: d(n + 40),
        descriptor: d(n + 50),
        capabilities: List(vec![q(n, "run")]),
    }
}
fn amount() -> ResourceAmount {
    ResourceAmount {
        kind: ResourceKind::Cpu,
        unit: Unit::Millicores,
        amount: 1000,
    }
}
fn bounds() -> ResourceBounds {
    ResourceBounds {
        minimum: List(vec![amount()]),
    }
}
fn execution() -> ExecutionPolicy {
    ExecutionPolicy {
        retry: RetryPolicy::Never,
        payment: PaymentPolicy::FreeOnly,
        max_runtime_ms: 500,
    }
}
fn policy(n: u8) -> DomainPolicy {
    let scopes = [
        Purpose::OwnerGrant,
        Purpose::Admission,
        Purpose::Recovery,
        Purpose::DataAccess,
    ]
    .into_iter()
    .map(|purpose| {
        let c = ctx(n, purpose);
        KeyScope {
            issuer: c.issuer,
            key: c.key,
            algorithm: c.algorithm,
            audience: c.audience,
            audience_id: c.audience_id,
            purpose,
        }
    })
    .collect();
    DomainPolicy {
        domain: domain(n),
        authority: owner(n).authority,
        generation: 1,
        operations: List(vec![q(n, "run")]),
        profile_schemas: List(vec![q(n, "profile")]),
        capabilities: List(vec![q(n, "run")]),
        payload_schemas: List(vec![q(n, "input"), q(n, "output")]),
        keys: List(scopes),
        execution: execution(),
        freshness: FreshnessPolicy {
            report_ttl_ms: 5000,
            heartbeat_ttl_ms: 1000,
            issuance_skew_ms: 0,
        },
    }
}
fn payload(n: u8, output: bool, bytes: &[u8]) -> PayloadRef {
    PayloadRef {
        id: d(if output { 72 } else { 71 }),
        content: sha(bytes),
        schema: q(n, if output { "output" } else { "input" }),
        bytes: bytes.len() as u64,
    }
}
fn requirement(n: u8) -> Requirement {
    Requirement {
        operation: q(n, "run"),
        profile: profile(n).reference().unwrap(),
        required: List(vec![q(n, "run")]),
        affinities: List(vec![d(70)]),
        resources: bounds(),
        inputs: List(vec![payload(n, false, b"input")]),
        parameters: None,
        window: window(),
        policy: execution(),
    }
}
fn wid(n: u8) -> WorkerId {
    WorkerId([n + 10; 16])
}
fn worker(n: u8) -> grid::WorkerPolicy {
    // Both domains compete for the same physical atom despite distinct IDs.
    let claim = ResourceClaim {
        slices: List(vec![ResourceSlice {
            host: HostId([70; 16]),
            resource: ResourceId([n + 50; 16]),
            quantity: amount(),
            atoms: List(vec![ResourceId([99; 16])]),
        }]),
    };
    grid::WorkerPolicy {
        inventory: ResourceInventory {
            issuer: AuthorityId([77; 16]),
            worker: wid(n),
            host: HostId([70; 16]),
            generation: 1,
            validity: window(),
            slices: List(claim.slices.0.clone()),
        },
        claims: vec![claim],
        domains: BTreeSet::from([domain(n)]),
        profiles: BTreeSet::from([profile(n).reference().unwrap().identity]),
        worker_key: key(n + 10).verifying_key(),
    }
}
fn registry() -> grid::Registry {
    let mut r = grid::Registry {
        grid: GRID,
        revision: 1,
        confirmed_through_ms: NOW,
        revocation: RevocationFreshness {
            max_staleness_ms: 10_000,
        },
        policies: BTreeMap::new(),
        keys: BTreeMap::new(),
        owners: vec![],
        profiles: BTreeMap::new(),
        workers: BTreeMap::new(),
        supervisors: BTreeMap::new(),
    };
    for n in [1, 2] {
        let p = profile(n);
        let reference = p.reference().unwrap();
        r.policies.insert(domain(n), policy(n));
        r.keys.insert(
            (owner(n).authority, authority_key(n)),
            grid::PublicKey::Ed25519(key(n).verifying_key()),
        );
        r.keys.insert(
            (owner(n).authority, data_key(n)),
            grid::PublicKey::Ed25519(key(n + 30).verifying_key()),
        );
        r.owners.push(grid::OwnerSession {
            owner: owner(n),
            session: d(n + 60),
            expires_ms: 50_000,
        });
        r.profiles.insert(
            reference.identity,
            grid::ProfileOffer {
                offer: Offer {
                    profile: reference,
                    capabilities: p.capabilities.clone(),
                    resources: bounds(),
                    validity: window(),
                    policy_generation: 1,
                },
                profile: p,
            },
        );
        r.workers.insert(wid(n), worker(n));
        r.supervisors.insert(wid(n), key(n + 40).verifying_key());
    }
    r
}
#[derive(Clone)]
struct ManualClock(Rc<Cell<u64>>);
impl ManualClock {
    fn new() -> Self {
        Self(Rc::new(Cell::new(NOW)))
    }
    fn set(&self, t: u64) {
        self.0.set(t)
    }
    fn get(&self) -> u64 {
        self.0.get()
    }
}
impl grid::Clock for ManualClock {
    fn now_ms(&self) -> grid::Result<u64> {
        Ok(self.get())
    }
    fn monotonic_ms(&self) -> grid::Result<u64> {
        Ok(self.get().saturating_sub(NOW))
    }
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-state");
        std::fs::create_dir_all(&root).unwrap();
        let mut r = [0; 16];
        getrandom::getrandom(&mut r).unwrap();
        let path = root.join(r.iter().map(|b| format!("{b:02x}")).collect::<String>());
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> PathBuf {
        self.0.join("journal")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn register(g: &mut grid::Grid<ManualClock>, n: u8) -> grid::SessionHandle {
    let w = worker(n);
    let c = g.challenge(wid(n)).unwrap();
    let a = WorkerAnnouncement {
        worker: wid(n),
        epoch: EpochId([n + 15; 16]),
        report: ReportId([n + 17; 16]),
        declared_capabilities: profile(n).capabilities,
        declared_profiles: List(w.profiles.iter().copied().collect()),
        declared_affinities: List(vec![]),
        declared_resources: w.inventory.slices,
    };
    let sig = key(n + 10)
        .sign(&grid::registration_message(&c, &a).unwrap())
        .to_bytes();
    g.register(&c, a, &sig).unwrap()
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    BadGrantSignature,
    BadAdmissionSignature,
    WrongSession,
    ChangedAdmission,
    WrongAdmissionContext,
    WrongOffer,
    WrongProposal,
    AdmitLost,
    ExpireAfterAdmit,
    DispatchLost,
    OwnerAfterSign,
    OwnerAfterAdmit,
}
struct Authority {
    n: u8,
    clock: ManualClock,
    nonce: u8,
    fault: Rc<Cell<Fault>>,
    watermark: Rc<Cell<u64>>,
    signatures: Rc<Cell<usize>>,
    auth_calls: usize,
}
impl Authority {
    fn new(n: u8, clock: ManualClock, fault: Rc<Cell<Fault>>) -> Self {
        Self {
            n,
            clock,
            nonce: 1,
            fault,
            watermark: Rc::new(Cell::new(NOW)),
            signatures: Rc::new(Cell::new(0)),
            auth_calls: 0,
        }
    }
    fn view(&self) -> DomainRegistry {
        DomainRegistry {
            grid: GRID,
            policy: policy(self.n),
            profiles: vec![profile(self.n)],
            now_ms: self.clock.get(),
            confirmed_through_ms: self.watermark.get(),
            revocation: RevocationFreshness {
                max_staleness_ms: 10_000,
            },
        }
    }
    fn check(&self, c: &u8, task: &TaskRequest) -> Result<()> {
        if *c != self.n || task.key.owner != owner(self.n) || task.key.domain != domain(self.n) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
impl DomainAuthority for Authority {
    type Credential = u8;
    fn registry(&mut self) -> Result<DomainRegistry> {
        Ok(self.view())
    }
    fn authenticate(&mut self, c: &u8) -> Result<OwnerIdentity> {
        if *c != self.n {
            return Err(Error::Unauthorized);
        }
        self.auth_calls += 1;
        let mut identity = owner(self.n);
        // Preserve authority, kind, session digest and expiry. Only the
        // authenticated subject changes at the selected revalidation.
        if (self.fault.get() == Fault::OwnerAfterSign && self.auth_calls >= 4)
            || (self.fault.get() == Fault::OwnerAfterAdmit && self.auth_calls >= 5)
        {
            identity.subject = OwnerId([99; 16]);
        }
        Ok(OwnerIdentity {
            owner: identity,
            session: d(self.n + 60),
            expires_ms: 50_000,
        })
    }
    fn issue_owner_grant(
        &mut self,
        c: &u8,
        i: &OwnerIdentity,
        t: &TaskRequest,
    ) -> Result<SignedOwnerGrant> {
        self.check(c, t)?;
        if i.owner != owner(self.n) || i.session != d(self.n + 60) {
            return Err(Error::Unauthorized);
        }
        let mut body = OwnerGrant {
            context: ctx(self.n, Purpose::OwnerGrant),
            grant: GrantId([self.nonce; 16]),
            key: t.key.clone(),
            requirement_digest: t.semantic_digest()?,
            session: i.session,
        };
        self.nonce = self.nonce.checked_add(1).ok_or(Error::Limit)?;
        if self.fault.get() == Fault::WrongSession {
            body.session = d(99)
        }
        let signature = sign(
            &body,
            if self.fault.get() == Fault::BadGrantSignature {
                98
            } else {
                self.n
            },
        );
        Ok(SignedOwnerGrant { body, signature })
    }
    fn admission_context(
        &mut self,
        c: &u8,
        t: &TaskRequest,
        _: &SignedOwnerGrant,
    ) -> Result<CredentialContext> {
        self.check(c, t)?;
        let mut context = ctx(self.n, Purpose::Admission);
        if self.fault.get() == Fault::WrongAdmissionContext {
            context.purpose = Purpose::OwnerGrant
        }
        Ok(context)
    }
    fn sign_admission(
        &mut self,
        c: &u8,
        t: &TaskRequest,
        _: &SignedOwnerGrant,
        a: &Admission,
    ) -> Result<SignedAdmission> {
        self.check(c, t)?;
        self.signatures.set(self.signatures.get() + 1);
        let mut body = a.clone();
        if self.fault.get() == Fault::ChangedAdmission {
            body.worker = WorkerId([99; 16]);
        }
        Ok(SignedAdmission {
            signature: sign(
                &body,
                if self.fault.get() == Fault::BadAdmissionSignature {
                    98
                } else {
                    self.n
                },
            ),
            body,
        })
    }
}
impl RecoveryAuthority for Authority {
    fn recovery_registry(&mut self) -> Result<DomainRegistry> {
        Ok(self.view())
    }
    fn authorize_recovery(&mut self, h: &Hold) -> Result<SignedRecoveryBinding> {
        if h.key.domain != domain(self.n) || h.grid != GRID {
            return Err(Error::Unauthorized);
        }
        let c = LeaseCorrelation::from_hold(h)?;
        let mut context = ctx(self.n, Purpose::Recovery);
        context.validity = Validity {
            issued_ms: self.clock.get(),
            expires_ms: self.clock.get() + 5_000,
        };
        let body = RecoveryBinding {
            context,
            key: c.key,
            lease: c.lease,
            worker: c.worker,
            epoch: c.epoch,
            report: c.report,
            connection: c.connection,
            admission_digest: c.admission_digest,
            resources_digest: c.resources_digest,
            fence: c.fence,
            proof_digest: h.recovery_commitment,
        };
        Ok(SignedRecoveryBinding {
            signature: sign(&body, self.n),
            body,
        })
    }
}
#[derive(Clone)]
struct Captured {
    task: TaskRequest,
    grant: SignedOwnerGrant,
    admission: SignedAdmission,
    hold: Hold,
    secret: [u8; 32],
}
#[derive(Default)]
struct SimEnqueue {
    calls: usize,
    fail: bool,
    last: Option<Captured>,
}
impl grid::Transport for SimEnqueue {
    fn enqueue(&mut self, a: grid::Assignment<'_>) -> std::result::Result<(), ()> {
        self.calls += 1;
        self.last = Some(Captured {
            task: a.task.clone(),
            grant: a.grant.clone(),
            admission: a.admission.clone(),
            hold: a.hold.clone(),
            secret: *a.recovery_secret,
        });
        if self.fail {
            Err(())
        } else {
            Ok(())
        }
    }
}
fn map(e: grid::Error) -> Error {
    match e {
        grid::Error::Unauthorized => Error::Unauthorized,
        grid::Error::Stale => Error::Stale,
        grid::Error::Conflict => Error::Conflict,
        grid::Error::Replay => Error::Replay,
        grid::Error::Limit => Error::Limit,
        grid::Error::Core(e) => Error::Core(e),
        grid::Error::Invalid => Error::Invalid,
        grid::Error::TransportUnknown
        | grid::Error::Io(_)
        | grid::Error::Poisoned
        | grid::Error::Corrupt => Error::Uncertain,
        _ => Error::Unavailable,
    }
}
#[derive(Clone)]
struct LocalGrid {
    g: Rc<RefCell<grid::Grid<ManualClock>>>,
    tr: Rc<RefCell<SimEnqueue>>,
    fault: Rc<Cell<Fault>>,
    clock: ManualClock,
    // Synthetic authenticated read fixture, never a production Grid API.
    receipt_fixture: Rc<RefCell<Option<(ReleaseProof, SettlementReceipt)>>>,
}
impl GridTransport for LocalGrid {
    fn service(&self) -> ServiceId {
        GRID
    }
    fn catalogue(&mut self, t: &TaskRequest, g: &SignedOwnerGrant) -> Result<Vec<Offer>> {
        let mut offers = self.g.borrow_mut().catalogue(t, g).map_err(map)?;
        if self.fault.get() == Fault::WrongOffer {
            if let Some(o) = offers.first_mut() {
                o.profile.identity = d(99)
            }
        }
        Ok(offers)
    }
    fn propose(
        &mut self,
        t: &TaskRequest,
        g: &SignedOwnerGrant,
        c: CredentialContext,
    ) -> Result<Admission> {
        let mut p = self.g.borrow_mut().propose(t, g, c).map_err(map)?;
        if self.fault.get() == Fault::WrongProposal {
            p.requirement_digest = d(99)
        }
        Ok(p)
    }
    fn entry(&mut self, t: &TaskRequest, g: &SignedOwnerGrant) -> Result<Option<JournalEntry>> {
        self.g.borrow_mut().entry(t, g).map_err(map)
    }
    fn consume_existing(
        &mut self,
        t: &TaskRequest,
        g: &SignedOwnerGrant,
    ) -> Result<AdmissionOutcome> {
        self.g
            .borrow_mut()
            .consume_existing(t, g)
            .map_err(|_| Error::Uncertain)
    }
    fn admit(
        &mut self,
        t: &TaskRequest,
        g: &SignedOwnerGrant,
        a: &SignedAdmission,
    ) -> Result<AdmissionOutcome> {
        // On a mutating error, Grid's public Error doesn't reveal whether a
        // durable hold was created. Treat ALL such errors as uncertain.
        let o = self
            .g
            .borrow_mut()
            .admit(t, g, a)
            .map_err(|_| Error::Uncertain)?;
        if self.fault.get() == Fault::AdmitLost {
            Err(Error::Uncertain)
        } else {
            if self.fault.get() == Fault::ExpireAfterAdmit {
                self.clock.set(a.body.dispatch_deadline_ms);
            }
            Ok(o)
        }
    }
    fn dispatch_once(&mut self, t: &TaskRequest, g: &SignedOwnerGrant) -> Result<()> {
        self.g
            .borrow_mut()
            .dispatch_once(t, g, &mut *self.tr.borrow_mut())
            .map_err(|_| Error::Uncertain)?;
        if self.fault.get() == Fault::DispatchLost {
            Err(Error::Uncertain)
        } else {
            Ok(())
        }
    }
    fn cancel(&mut self, t: &TaskRequest, g: &SignedOwnerGrant) -> Result<()> {
        self.g
            .borrow_mut()
            .cancel(t, g)
            .map_err(|_| Error::Uncertain)
    }
}
impl SettlementTransport for LocalGrid {
    fn settlement(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        _: &LeaseCorrelation,
    ) -> Result<Option<SettlementEvidence>> {
        // The approved Grid has no owner-scoped receipt/ACK query. This
        // explicit fixture tests the SDK's response checks only. Reverify
        // the owner against the real Grid before returning captured evidence.
        self.g.borrow_mut().entry(task, grant).map_err(map)?;
        match self.receipt_fixture.borrow().as_ref() {
            Some((proof, receipt)) => Ok(Some(SettlementEvidence {
                proof: proof.clone(),
                receipt: receipt.clone(),
            })),
            None => Err(Error::Unsupported),
        }
    }
}
impl RecoveryTransport for LocalGrid {
    fn service(&self) -> ServiceId {
        GRID
    }
    fn recovery_proof(&mut self, b: &SignedRecoveryBinding, h: &Hold) -> Result<Reconciliation> {
        // SYNTHETIC stop evidence from a fixture supervisor; no real process.
        let tr = self.tr.borrow();
        let last = tr.last.as_ref().ok_or(Error::Unavailable)?;
        if last.hold != *h {
            return Err(Error::Correlation);
        }
        Ok(Reconciliation {
            correlation: LeaseCorrelation::from_hold(h)?,
            recovery_binding_digest: digest(&b.body)?,
            recovery_commitment: h.recovery_commitment,
            evidence: EvidenceKind::RecoveredStopped,
            evidence_digest: d(83),
        })
    }
    fn reconcile(
        &mut self,
        b: &SignedRecoveryBinding,
        p: &Reconciliation,
    ) -> Result<SettlementReceipt> {
        let tr = self.tr.borrow();
        let last = tr.last.as_ref().ok_or(Error::Unavailable)?;
        let n = if last.hold.worker == wid(1) { 1 } else { 2 };
        let sig = key(n + 40)
            .sign(&grid::control_message(grid::ControlRole::SupervisorRecovery, GRID, p).unwrap())
            .to_bytes();
        self.g
            .borrow_mut()
            .reconcile(b, p, &last.secret, &sig)
            .map_err(|_| Error::Uncertain)
    }
}
struct Harness {
    temp: Temp,
    clock: ManualClock,
    local: LocalGrid,
    handles: [grid::SessionHandle; 2],
}
impl Harness {
    fn new() -> Self {
        let temp = Temp::new();
        let clock = ManualClock::new();
        let mut g = grid::Grid::create(&temp.path(), registry(), clock.clone()).unwrap();
        let handles = [register(&mut g, 1), register(&mut g, 2)];
        let local = LocalGrid {
            g: Rc::new(RefCell::new(g)),
            tr: Rc::new(RefCell::new(SimEnqueue::default())),
            fault: Rc::new(Cell::new(Fault::None)),
            clock: clock.clone(),
            receipt_fixture: Rc::new(RefCell::new(None)),
        };
        Self {
            temp,
            clock,
            local,
            handles,
        }
    }
    fn host(&self, n: u8) -> Authority {
        Authority::new(n, self.clock.clone(), self.local.fault.clone())
    }
    fn architect(&self, n: u8) -> Architect<Authority, LocalGrid> {
        Architect::new(self.host(n), self.local.clone()).unwrap()
    }
    fn calls(&self) -> usize {
        self.local.tr.borrow().calls
    }
    fn captured(&self) -> Captured {
        self.local.tr.borrow().last.clone().unwrap()
    }
    fn state_bytes(&self) -> Vec<u8> {
        std::fs::read(self.temp.path().join("state.v1")).unwrap()
    }
    fn ack(&self, c: &Captured) -> (TerminalAck, SettlementReceipt) {
        let n = if c.hold.worker == wid(1) { 1 } else { 2 };
        let ack = TerminalAck {
            correlation: LeaseCorrelation::from_hold(&c.hold).unwrap(),
            terminal: TerminalState::Completed,
            evidence: EvidenceKind::OriginalProcessStopped,
            evidence_digest: d(82),
            result: Some(d(84)),
        };
        let worker = key(n + 10)
            .sign(&grid::control_message(grid::ControlRole::WorkerAck, GRID, &ack).unwrap())
            .to_bytes();
        let supervisor = key(n + 40)
            .sign(&grid::control_message(grid::ControlRole::SupervisorAck, GRID, &ack).unwrap())
            .to_bytes();
        let receipt = self
            .local
            .g
            .borrow_mut()
            .ack(&self.handles[(n - 1) as usize], &ack, &worker, &supervisor)
            .unwrap();
        (ack, receipt)
    }
}
fn task(a: &mut Architect<Authority, LocalGrid>, n: u8, id: u8) -> TaskRequest {
    a.prepare(&n, RequestId([id; 16]), requirement(n)).unwrap()
}
fn dispatched(s: Submission) -> LeaseCorrelation {
    match s {
        Submission::Dispatched(c) => c,
        _ => panic!("expected fresh dispatch"),
    }
}

#[test]
fn two_domains_discovery_read_only_competition_idempotency_and_receipt() {
    let h = Harness::new();
    let mut a = h.architect(1);
    let mut b = h.architect(2);
    let t = task(&mut a, 1, 1);
    let u = task(&mut b, 2, 1);
    let before = h.state_bytes();
    assert_eq!(a.discover(&1, &t).unwrap().len(), 1);
    assert_eq!(b.discover(&2, &u).unwrap().len(), 1);
    assert_eq!(h.state_bytes(), before);
    let c = dispatched(a.submit(&1, &t).unwrap());
    assert_eq!(c.key, t.key);
    assert_eq!(c.worker, wid(1));
    assert_eq!(h.calls(), 1);
    assert!(b.discover(&2, &u).unwrap().is_empty());
    assert_eq!(b.submit(&2, &u), Err(Error::Unavailable));
    assert_eq!(h.calls(), 1);
    assert_eq!(a.submit(&1, &t).unwrap(), Submission::Existing);
    let mut changed = t.clone();
    changed.requirement.inputs.0[0].content = d(78);
    assert_eq!(a.submit(&1, &changed).unwrap(), Submission::Conflict);
    assert_eq!(h.calls(), 1);
    let captured = h.captured();
    let (ack, receipt) = h.ack(&captured);
    assert_eq!(
        validate_terminal(&captured.hold, &ack, &receipt).unwrap(),
        Some(d(84))
    );
    let mut bad = receipt.clone();
    bad.correlation.fence += 1;
    assert!(validate_terminal(&captured.hold, &ack, &bad).is_err());
    assert_eq!(
        a.status(&1, &t).unwrap().unwrap().state,
        TaskState::Completed
    );
    assert!(matches!(a.settlement(&1, &t, &c), Err(Error::Unsupported)));
    // Explicit captured response fixture, not an implemented Grid query.
    *h.local.receipt_fixture.borrow_mut() = Some((ReleaseProof::Ack(ack.clone()), receipt.clone()));
    let settlement = a.settlement(&1, &t, &c).unwrap().unwrap();
    assert_eq!(settlement.receipt, receipt);
    assert_eq!(settlement.result_digest, Some(d(84)));
    let mut unrelated = c.clone();
    unrelated.fence += 1;
    assert!(a.settlement(&1, &t, &unrelated).is_err());
    *h.local.receipt_fixture.borrow_mut() = Some((ReleaseProof::Ack(ack), bad));
    assert!(a.settlement(&1, &t, &c).is_err());
    let second = dispatched(b.submit(&2, &u).unwrap());
    assert!(second.fence > c.fence);
    assert_eq!(second.worker, wid(2));
    assert_eq!(h.calls(), 2);
}
#[test]
fn exact_and_no_fallback_owner_auth_and_authority_mutation() {
    let h = Harness::new();
    let host = h.host(1);
    let sigs = host.signatures.clone();
    let mut a = Architect::new(host, h.local.clone()).unwrap();
    assert!(a.prepare(&2, RequestId([1; 16]), requirement(1)).is_err());
    assert!(a.prepare(&1, RequestId([1; 16]), requirement(2)).is_err());
    let t = task(&mut a, 1, 1);
    let mut foreign = t.clone();
    foreign.key.owner.subject = OwnerId([99; 16]);
    assert_eq!(a.discover(&1, &foreign), Err(Error::Unauthorized));
    let mut wrong_profile = t.clone();
    wrong_profile.requirement.profile.identity = d(99);
    assert!(a.discover(&1, &wrong_profile).is_err());
    let mut bad_cap = t.clone();
    bad_cap.requirement.required = List(vec![q(1, "other")]);
    assert!(a.discover(&1, &bad_cap).is_err());
    let mut hard = t.clone();
    hard.requirement.resources.minimum.0[0].amount = 2000;
    assert!(a.discover(&1, &hard).unwrap().is_empty());
    // Missing affinity is soft, not a hard filter.
    assert_eq!(a.discover(&1, &t).unwrap().len(), 1);
    let baseline = h.state_bytes();
    for fault in [
        Fault::BadGrantSignature,
        Fault::WrongSession,
        Fault::WrongAdmissionContext,
        Fault::WrongOffer,
        Fault::WrongProposal,
    ] {
        h.local.fault.set(fault);
        assert!(a.submit(&1, &t).is_err());
        assert_eq!(sigs.get(), 0, "must not sign uncorrelated proposal");
    }
    h.local.fault.set(Fault::ChangedAdmission);
    assert_eq!(a.submit(&1, &t), Err(Error::Correlation));
    assert_eq!(sigs.get(), 1);
    assert_eq!(h.state_bytes(), baseline);
    assert_eq!(h.calls(), 0);
    h.local.fault.set(Fault::BadAdmissionSignature);
    assert_eq!(a.submit(&1, &t).unwrap(), Submission::Uncertain(None));
    assert!(a.status(&1, &t).unwrap().is_none());
    assert_eq!(h.state_bytes(), baseline);
    assert_eq!(h.calls(), 0);
    h.local.fault.set(Fault::None);
    dispatched(a.submit(&1, &t).unwrap());
    assert_eq!(h.calls(), 1);
}
#[test]
fn review_p1_owner_changes_after_sign_no_reservation_or_dispatch() {
    let h = Harness::new();
    let host = h.host(1);
    let signatures = host.signatures.clone();
    let mut a = Architect::new(host, h.local.clone()).unwrap();
    let t = task(&mut a, 1, 1);
    let baseline = h.state_bytes();
    h.local.fault.set(Fault::OwnerAfterSign);
    let outcome = a.submit(&1, &t);
    assert_eq!(signatures.get(), 1, "valid admission was signed");
    assert_eq!(h.calls(), 0, "owner changed after signing: {outcome:?}");
    assert_eq!(outcome, Err(Error::Correlation));
    assert_eq!(
        h.state_bytes(),
        baseline,
        "no durable reservation or nonce consumption"
    );
    assert_eq!(a.status(&1, &t), Err(Error::Unauthorized));
    assert_eq!(a.cancel(&1, &t), Err(Error::Unauthorized));
    assert_eq!(h.state_bytes(), baseline);
    h.local.fault.set(Fault::None);
    assert!(a.status(&1, &t).unwrap().is_none());
    // Explicitly authorized original owner, not an automatic retry.
    dispatched(a.submit(&1, &t).unwrap());
    assert_eq!(h.calls(), 1);
}
#[test]
fn review_p1_owner_changes_after_admit_preserves_hold_without_dispatch() {
    let h = Harness::new();
    let host = h.host(1);
    let signatures = host.signatures.clone();
    let mut a = Architect::new(host, h.local.clone()).unwrap();
    let mut b = h.architect(2);
    let t = task(&mut a, 1, 1);
    let u = task(&mut b, 2, 1);
    let baseline = h.state_bytes();
    h.local.fault.set(Fault::OwnerAfterAdmit);
    let outcome = a.submit(&1, &t);
    assert_eq!(signatures.get(), 1);
    assert_eq!(h.calls(), 0, "owner changed after admit: {outcome:?}");
    let correlation = match outcome.unwrap() {
        Submission::Uncertain(Some(c)) => c,
        other => panic!("expected correlated uncertainty, got {other:?}"),
    };
    assert_eq!(correlation.key, t.key);
    assert_eq!(correlation.worker, wid(1));
    let reserved = h.state_bytes();
    assert_ne!(reserved, baseline);
    assert_eq!(a.status(&1, &t), Err(Error::Unauthorized));
    assert_eq!(a.cancel(&1, &t), Err(Error::Unauthorized));
    assert_eq!(a.discover(&1, &t), Err(Error::Unauthorized));
    assert_eq!(a.submit(&1, &t), Err(Error::Unauthorized));
    assert_eq!(h.state_bytes(), reserved, "mismatched owner has no effect");
    h.local.fault.set(Fault::None);
    let entry = a.status(&1, &t).unwrap().unwrap();
    assert_eq!(entry.state, TaskState::Held);
    assert_eq!(entry.lease, Some(correlation.lease));
    assert_eq!(entry.semantic_digest, t.semantic_digest().unwrap());
    assert!(
        b.discover(&2, &u).unwrap().is_empty(),
        "overlapping resource still held"
    );
    assert_eq!(a.submit(&1, &t).unwrap(), Submission::Existing);
    assert_eq!(a.status(&1, &t).unwrap().unwrap(), entry);
    assert_eq!(h.calls(), 0);
}
#[test]
fn unknown_dispatch_cancel_recovery_and_mission_are_conservative() {
    let h = Harness::new();
    let mut a = h.architect(1);
    let mut b = h.architect(2);
    let t = task(&mut a, 1, 1);
    let u = task(&mut b, 2, 1);
    let second = task(&mut a, 1, 2);
    h.local.tr.borrow_mut().fail = true;
    let outcome = a.submit(&1, &t).unwrap();
    let correlation = match outcome {
        Submission::Uncertain(Some(c)) => c,
        _ => panic!("uncertain dispatch must retain correlation"),
    };
    assert_eq!(correlation.key, t.key);
    assert_eq!(h.calls(), 1);
    assert_eq!(a.status(&1, &t).unwrap().unwrap().state, TaskState::Unknown);
    a.cancel(&1, &t).unwrap();
    assert!(b.discover(&2, &u).unwrap().is_empty());
    assert_eq!(a.submit(&1, &t).unwrap(), Submission::Existing);
    assert_eq!(h.calls(), 1);
    assert!(Mission::new(RequestId([9; 16]), vec![t.clone(), u.clone()]).is_err());
    assert!(Mission::new(RequestId([9; 16]), vec![t.clone(), t.clone()]).is_err());
    let m = Mission::new(RequestId([9; 16]), vec![t.clone(), second]).unwrap();
    let states = a.mission_status(&1, &m).unwrap();
    assert_eq!(states[0].as_ref().unwrap().state, TaskState::Unknown);
    assert!(states[1].is_none());
    assert!(a.mission_status(&2, &m).is_err());
    let captured = h.captured();
    let mut wrong = captured.hold.clone();
    wrong.fence += 1;
    assert!(recover(&mut h.host(1), &mut h.local.clone(), &wrong).is_err());
    assert!(b.discover(&2, &u).unwrap().is_empty());
    let mut recovery_host = h.host(1);
    let mut recovery_transport = h.local.clone();
    let receipt = recover(&mut recovery_host, &mut recovery_transport, &captured.hold).unwrap();
    assert_eq!(receipt.correlation, correlation);
    assert_eq!(
        recover(&mut recovery_host, &mut recovery_transport, &captured.hold).unwrap(),
        receipt
    );
    // Recovery releases physical hold with positive simulated evidence, but
    // never manufactures a completed result.
    assert_eq!(a.status(&1, &t).unwrap().unwrap().state, TaskState::Unknown);
    assert_eq!(b.discover(&2, &u).unwrap().len(), 1);
    assert_eq!(h.calls(), 1);
}
#[test]
fn lost_admission_response_never_dispatches_and_expiry_fails_closed() {
    let h = Harness::new();
    let mut a = h.architect(1);
    let mut b = h.architect(2);
    let t = task(&mut a, 1, 1);
    let u = task(&mut b, 2, 1);
    h.local.fault.set(Fault::AdmitLost);
    assert_eq!(a.submit(&1, &t).unwrap(), Submission::Uncertain(None));
    assert_eq!(h.calls(), 0);
    assert_eq!(a.status(&1, &t).unwrap().unwrap().state, TaskState::Held);
    h.local.fault.set(Fault::None);
    assert_eq!(a.submit(&1, &t).unwrap(), Submission::Existing);
    assert_eq!(h.calls(), 0);
    assert!(b.discover(&2, &u).unwrap().is_empty());
    a.cancel(&1, &t).unwrap();
    assert_eq!(
        a.status(&1, &t).unwrap().unwrap().state,
        TaskState::CancelRequested
    );
    h.clock.set(20_000);
    assert!(a.discover(&1, &t).is_err());
    assert!(a.submit(&1, &t).is_err());
    assert_eq!(h.calls(), 0);
    assert_eq!(h.local.g.borrow().cancellation_requests().unwrap().len(), 1);
}

#[test]
fn expiry_after_reservation_and_lost_dispatch_no_retry() {
    let h = Harness::new();
    let mut a = h.architect(1);
    let mut b = h.architect(2);
    let t = task(&mut a, 1, 1);
    let u = task(&mut b, 2, 1);
    h.local.fault.set(Fault::ExpireAfterAdmit);
    assert!(matches!(
        a.submit(&1, &t).unwrap(),
        Submission::Uncertain(Some(_))
    ));
    assert_eq!(h.calls(), 0);
    assert_eq!(a.status(&1, &t).unwrap().unwrap().state, TaskState::Held);
    assert_eq!(a.submit(&1, &t).unwrap(), Submission::Existing);
    assert!(b.discover(&2, &u).unwrap().is_empty());
    h.local.g.borrow_mut().watchdog().unwrap();
    assert_eq!(a.status(&1, &t).unwrap().unwrap().state, TaskState::Unknown);
    assert_eq!(h.calls(), 0);
    let h = Harness::new();
    let mut a = h.architect(1);
    let t = task(&mut a, 1, 1);
    h.local.fault.set(Fault::DispatchLost);
    assert!(matches!(
        a.submit(&1, &t).unwrap(),
        Submission::Uncertain(Some(_))
    ));
    assert_eq!(h.calls(), 1);
    assert_eq!(
        a.status(&1, &t).unwrap().unwrap().state,
        TaskState::Dispatched
    );
    assert_eq!(a.submit(&1, &t).unwrap(), Submission::Existing);
    assert_eq!(h.calls(), 1);
    // A separate SDK incarnation whose faulty fixture reuses the consumed
    // issuer/JTI must not get another dispatch; Grid owns durable replay.
    let mut replay = h.architect(1);
    assert_eq!(replay.submit(&1, &t).unwrap(), Submission::CredentialReplay);
    assert_eq!(h.calls(), 1);
}
#[test]
fn recovery_after_owner_revocation_uses_separate_fresh_authority() {
    let h = Harness::new();
    let mut a = h.architect(1);
    let t = task(&mut a, 1, 1);
    h.local.tr.borrow_mut().fail = true;
    assert!(matches!(
        a.submit(&1, &t).unwrap(),
        Submission::Uncertain(Some(_))
    ));
    let captured = h.captured();
    h.clock.set(41_000);
    let mut next = registry();
    next.revision = 2;
    next.confirmed_through_ms = 41_000;
    next.owners.clear();
    next.workers.remove(&wid(1));
    h.local.g.borrow_mut().replace_registry(next).unwrap();
    assert!(a.status(&1, &t).is_err());
    let mut recovery_host = h.host(1);
    recovery_host.watermark.set(41_000);
    let receipt = recover(&mut recovery_host, &mut h.local.clone(), &captured.hold).unwrap();
    assert_eq!(
        receipt.correlation,
        LeaseCorrelation::from_hold(&captured.hold).unwrap()
    );
    assert_eq!(receipt.evidence, EvidenceKind::RecoveredStopped);
    assert_eq!(h.calls(), 1);
}
struct FixtureGate {
    policy: DomainPolicy,
    hold: Hold,
    peer: LeaseCorrelation,
    now: u64,
    watermark: u64,
    allowed: bool,
    stage_allowed: bool,
    output: PayloadRef,
    quota: u64,
    n: u8,
}
impl LiveDataGate for FixtureGate {
    fn with_access<T>(
        &mut self,
        r: &DataRequest<'_>,
        _: ServiceId,
        direction: DataAccess,
        op: impl FnOnce(LiveDataView<'_>) -> Result<T>,
    ) -> Result<T> {
        // Only synthetic state: test real signatures and SDK structural checks.
        // Not a production live Grid lookup or evidence of worker liveness.
        if !self.allowed || (direction == DataAccess::StageWrite && !self.stage_allowed) {
            return Err(Error::Unauthorized);
        }
        if direction == DataAccess::StageWrite
            && (r.ticket.body.payload != self.output || r.ticket.body.payload.bytes > self.quota)
        {
            return Err(Error::Unauthorized);
        }
        let check = |key_n, body: Vec<u8>, sig: &Signature| {
            grid::PublicKey::Ed25519(key(key_n).verifying_key())
                .verify(SignatureAlgorithm::Ed25519, &body, &sig.0 .0)
                .map_err(map)
        };
        check(self.n, encode(&r.owner.body)?, &r.owner.signature)?;
        check(self.n, encode(&r.admission.body)?, &r.admission.signature)?;
        check(self.n + 30, encode(&r.ticket.body)?, &r.ticket.signature)?;
        op(LiveDataView {
            policy: &self.policy,
            hold: &self.hold,
            authenticated_peer: &self.peer,
            now_ms: self.now,
            confirmed_through_ms: self.watermark,
            revocation: RevocationFreshness {
                max_staleness_ms: 10_000,
            },
        })
    }
}
#[derive(Clone)]
struct Provider {
    counts: Rc<Cell<(usize, usize)>>,
    bytes: Vec<u8>,
    staged: Rc<RefCell<BTreeMap<(LeaseId, TicketId), PayloadRef>>>,
}
impl DataProvider for Provider {
    fn read(
        &mut self,
        _: &LeaseCorrelation,
        _: &PayloadRef,
        max: usize,
        deadline_ms: u64,
    ) -> Result<Vec<u8>> {
        assert!(deadline_ms > NOW);
        if self.bytes.len() > max {
            return Err(Error::Limit);
        }
        let (r, s) = self.counts.get();
        self.counts.set((r + 1, s));
        Ok(self.bytes.clone())
    }
    fn stage(
        &mut self,
        c: &LeaseCorrelation,
        ticket: TicketId,
        payload: &PayloadRef,
        _: &[u8],
        deadline_ms: u64,
    ) -> Result<()> {
        assert!(deadline_ms > NOW);
        let mut staged = self.staged.borrow_mut();
        if let Some(prior) = staged.get(&(c.lease, ticket)) {
            return if prior == payload {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        staged.insert((c.lease, ticket), payload.clone());
        let (r, s) = self.counts.get();
        self.counts.set((r, s + 1));
        Ok(())
    }
}
fn ticket(c: &Captured, access: DataAccess, p: PayloadRef) -> SignedDataTicket {
    let a = &c.admission.body;
    let mut context = ctx(1, Purpose::DataAccess);
    context.validity = Validity {
        issued_ms: NOW,
        expires_ms: a.dispatch_deadline_ms,
    };
    let body = DataTicket {
        context,
        ticket: TicketId([if access == DataAccess::Read { 75 } else { 76 }; 16]),
        key: c.task.key.clone(),
        grant: c.grant.body.grant,
        admission_digest: digest(a).unwrap(),
        lease: c.hold.lease,
        worker: c.hold.worker,
        epoch: c.hold.epoch,
        report: c.hold.report,
        connection: c.hold.connection,
        profile: a.profile.clone(),
        resources_digest: digest(&c.hold.resources).unwrap(),
        fence: c.hold.fence,
        access,
        payload: p,
    };
    SignedDataTicket {
        signature: sign(&body, 31),
        body,
    }
}
fn data_request<'a>(c: &'a Captured, t: &'a SignedDataTicket) -> DataRequest<'a> {
    DataRequest {
        task: &c.task,
        owner: &c.grant,
        admission: &c.admission,
        hold: &c.hold,
        ticket: t,
    }
}
fn gate(c: &Captured) -> FixtureGate {
    FixtureGate {
        policy: policy(1),
        hold: c.hold.clone(),
        peer: LeaseCorrelation::from_hold(&c.hold).unwrap(),
        now: NOW,
        watermark: NOW,
        allowed: true,
        stage_allowed: true,
        output: payload(1, true, b"output"),
        quota: 6,
        n: 1,
    }
}
#[test]
fn data_plane_scope_direction_freshness_digest_and_no_live_grid_bypass() {
    let h = Harness::new();
    let mut a = h.architect(1);
    let t = task(&mut a, 1, 1);
    dispatched(a.submit(&1, &t).unwrap());
    let c = h.captured();
    let read = ticket(&c, DataAccess::Read, t.requirement.inputs.0[0].clone());
    let stage = ticket(&c, DataAccess::StageWrite, payload(1, true, b"output"));
    let counts = Rc::new(Cell::new((0, 0)));
    let provider = Provider {
        counts: counts.clone(),
        bytes: b"input".to_vec(),
        staged: Rc::new(RefCell::new(BTreeMap::new())),
    };
    let mut disabled = DataPlane::new(DATA, 100, UnavailableDataGate, provider.clone()).unwrap();
    assert_eq!(
        disabled.read(&data_request(&c, &read)),
        Err(Error::Unsupported)
    );
    assert_eq!(counts.get(), (0, 0));
    let mut plane = DataPlane::new(DATA, 100, gate(&c), provider.clone()).unwrap();
    assert_eq!(plane.read(&data_request(&c, &read)).unwrap(), b"input");
    assert!(plane.stage(&data_request(&c, &read), b"input").is_err());
    assert!(plane.read(&data_request(&c, &stage)).is_err());
    assert!(plane.stage(&data_request(&c, &stage), b"wrong!").is_err());
    assert_eq!(counts.get(), (1, 0));
    let mut wrong = read.clone();
    wrong.body.context.audience_id = ServiceId([99; 16]);
    wrong.signature = sign(&wrong.body, 31);
    assert!(plane.read(&data_request(&c, &wrong)).is_err());
    let mut wrong = read.clone();
    wrong.body.payload = payload(1, false, b"other");
    wrong.signature = sign(&wrong.body, 31);
    assert!(plane.read(&data_request(&c, &wrong)).is_err());
    let mut wrong = read.clone();
    wrong.body.fence += 1;
    wrong.signature = sign(&wrong.body, 31);
    assert!(plane.read(&data_request(&c, &wrong)).is_err());
    let mut wrong = read.clone();
    wrong.signature = sign(&wrong.body, 98);
    assert!(plane.read(&data_request(&c, &wrong)).is_err());
    let mut wrong = read.clone();
    wrong.body.context.validity.expires_ms = c.admission.body.dispatch_deadline_ms + 1;
    wrong.signature = sign(&wrong.body, 31);
    assert!(plane.read(&data_request(&c, &wrong)).is_err());
    let mut expired = gate(&c);
    expired.now = c.admission.body.dispatch_deadline_ms;
    let mut expired = DataPlane::new(DATA, 100, expired, provider.clone()).unwrap();
    assert!(expired.read(&data_request(&c, &read)).is_err());
    let mut revoked = gate(&c);
    revoked.allowed = false;
    let mut revoked = DataPlane::new(DATA, 100, revoked, provider.clone()).unwrap();
    assert!(revoked.read(&data_request(&c, &read)).is_err());
    let mut peer = gate(&c);
    peer.peer.connection = ConnectionId([99; 16]);
    let mut peer = DataPlane::new(DATA, 100, peer, provider.clone()).unwrap();
    assert!(peer.read(&data_request(&c, &read)).is_err());
    let mut held = gate(&c);
    held.hold.slot_state = SlotState::Quarantined;
    let mut held = DataPlane::new(DATA, 100, held, provider.clone()).unwrap();
    assert!(held.read(&data_request(&c, &read)).is_err());
    let mut denied = gate(&c);
    denied.stage_allowed = false;
    let mut denied = DataPlane::new(DATA, 100, denied, provider.clone()).unwrap();
    assert!(denied.stage(&data_request(&c, &stage), b"output").is_err());
    let mut wrong_output = stage.clone();
    wrong_output.body.payload = payload(1, true, b"other!");
    wrong_output.signature = sign(&wrong_output.body, 31);
    assert!(plane
        .stage(&data_request(&c, &wrong_output), b"other!")
        .is_err());
    let mut quota = gate(&c);
    quota.quota = 5;
    let mut quota = DataPlane::new(DATA, 100, quota, provider.clone()).unwrap();
    assert!(quota.stage(&data_request(&c, &stage), b"output").is_err());
    assert_eq!(counts.get(), (1, 0));
    plane.stage(&data_request(&c, &stage), b"output").unwrap();
    assert_eq!(counts.get(), (1, 1));
    plane.stage(&data_request(&c, &stage), b"output").unwrap();
    assert_eq!(counts.get(), (1, 1));
    // Corrupt provider bytes are not released to caller.
    let mut corrupt = DataPlane::new(
        DATA,
        100,
        gate(&c),
        Provider {
            counts: counts.clone(),
            bytes: b"other".to_vec(),
            staged: provider.staged.clone(),
        },
    )
    .unwrap();
    assert_eq!(
        corrupt.read(&data_request(&c, &read)),
        Err(Error::Correlation)
    );
}
