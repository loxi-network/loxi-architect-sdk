//! SDK integration against the pinned, real Grid. All host, Node, owner,
//! recovery custody, data provider and time/physical evidence are synthetic.
use loxi_architect_sdk::{core::*, *};
use loxi_architect_sdk::{Error, Result};
use loxi_orchestrator as grid;
use sha2::{Digest as _, Sha256};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    path::PathBuf,
    rc::Rc,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc,
    },
};
#[path = "consumption_cases/mod.rs"]
mod consumption_tests;
#[allow(dead_code)]
mod support;
use support::{
    barrier_for, context, control, d, fixture_for_duration, signature, Fixture, ManualClock, Temp,
    GRID, NOW,
};
const DATA: ServiceId = ServiceId([22; 16]);
const INPUT: &[u8] = b"payload";
const OUTPUT: &[u8] = b"output";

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
fn sha(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}
fn sign_bad<T: Canonical>(body: &T) -> Signature {
    use ed25519_dalek::Signer;
    Signature(List(
        support::key(98)
            .sign(&encode(body).unwrap())
            .to_bytes()
            .to_vec(),
    ))
}
fn payload(f: &Fixture, output: bool, bytes: &[u8]) -> PayloadRef {
    let schema = if output {
        &f.manifest.output
    } else {
        &f.manifest.inputs.0[0]
    };
    PayloadRef {
        id: d(if output { 15 } else { 14 }),
        content: sha(bytes),
        schema: schema.schema.clone(),
        schema_digest: schema.definition,
        bytes: bytes.len() as u64,
    }
}
fn advance(clock: &ManualClock, time: u64) {
    clock.0.set(time);
    clock.1.set(time - NOW);
}
fn refresh_registry(r: &mut grid::Registry, now: u64) {
    for w in r.workers.values_mut() {
        for x in &mut w.executions {
            let ControlBody::ExecutionAuthorization(mut a) = x.authorization.message.body.clone()
            else {
                panic!()
            };
            a.registry_rev = r.revision;
            a.domain_policy_digest = digest(&r.policies[&a.operation.domain]).unwrap();
            a.node_policy_rev = w.provider_policy.generation;
            a.node_policy_digest = digest(&w.provider_policy).unwrap();
            let e = w
                .executors
                .iter()
                .find(|e| e.executor == a.executor)
                .unwrap();
            a.descriptor_digest = digest(e).unwrap();
            x.provision.descriptor_digest = a.descriptor_digest;
            a.provision_digest = digest(&x.provision).unwrap();
            x.authorization = control(
                ControlBody::ExecutionAuthorization(a),
                w.inventory.host,
                now,
                now + 5000,
            );
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    None,
    BadGrant,
    WrongSession,
    WrongContext,
    WrongOffer,
    WrongProposal,
    WrongPlacement,
    WrongDuration,
    WrongContinuation,
    WrongOperation,
    WrongPolicy,
    ChangedSigned,
    BadSigned,
    OwnerAfterSign,
    OwnerAfterAdmit,
    AdmitLost,
    ConfirmLost,
    ExpireAfterAdmit,
    DispatchLost,
    DispatchFailed,
    WrongReceipt,
    MissingOwnerReceipt,
    RecoveryReadDenied,
    RecoveryReadUnavailable,
    RecoveryReadWrongCorrelation,
    RecoveryReadContradictory,
    RecoveryReceiptLost,
}
#[derive(Default)]
struct Counts {
    sign: Cell<usize>,
    propose: Cell<usize>,
    admit: Cell<usize>,
    confirm: Cell<usize>,
    dispatch: Cell<usize>,
    cancel: Cell<usize>,
    read: Cell<usize>,
    recovery_read: Cell<usize>,
    recovery_sign: RefCell<Vec<SignedRecoveryBinding>>,
    settle: Cell<usize>,
}
#[derive(Clone)]
struct OwnerAuthority {
    local: LocalGrid,
    domain: Name,
}
impl OwnerAuthority {
    fn view(&self) -> Result<DomainRegistry> {
        let r = self.local.registry.borrow();
        let policy = r
            .policies
            .get(&self.domain)
            .ok_or(Error::Unauthorized)?
            .clone();
        Ok(DomainRegistry {
            grid: r.grid,
            authority_epoch: r.authority_epoch,
            registry_revision: r.revision,
            policy,
            profiles: r
                .profiles
                .values()
                .filter(|p| p.profile.schema.domain == self.domain)
                .map(|p| DomainProfile {
                    profile: p.profile.clone(),
                    manifest: p.manifest.clone(),
                })
                .collect(),
            now_ms: self.local.clock.0.get(),
            confirmed_through_ms: r.confirmed_through_ms,
            revocation: r.revocation,
        })
    }
    fn scope(&self, credential: &Name, task: &TaskRequest) -> Result<()> {
        if credential != &self.domain || task.key.domain != self.domain {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn current_context(&self, purpose: Purpose) -> CredentialContext {
        let now = self.local.clock.0.get();
        let mut c = context(&self.domain.0 .0, purpose, Audience::Grid);
        c.policy_generation = self.local.registry.borrow().policies[&self.domain].generation;
        c.validity = Validity {
            issued_ms: now,
            expires_ms: now + 5000,
        };
        c
    }
}
impl DomainAuthority for OwnerAuthority {
    type Credential = Name;
    fn registry(&mut self) -> Result<DomainRegistry> {
        self.view()
    }
    fn authenticate(&mut self, credential: &Name) -> Result<OwnerIdentity> {
        if credential != &self.domain {
            return Err(Error::Unauthorized);
        }
        let r = self.local.registry.borrow();
        let s = r.owners.first().ok_or(Error::Unauthorized)?;
        let mut owner = s.owner.clone();
        if self.local.owner_changed.get()
            && matches!(
                self.local.fault.get(),
                Fault::OwnerAfterSign | Fault::OwnerAfterAdmit
            )
        {
            owner.subject = OwnerId([99; 16]);
        }
        Ok(OwnerIdentity {
            owner,
            session: s.session,
            expires_ms: s.expires_ms,
        })
    }
    fn issue_owner_grant(
        &mut self,
        c: &Name,
        id: &OwnerIdentity,
        t: &TaskRequest,
    ) -> Result<SignedOwnerGrant> {
        self.scope(c, t)?;
        let mut context = self.current_context(Purpose::OwnerGrant);
        context.validity.expires_ms = context.validity.expires_ms.min(id.expires_ms);
        let nonce = self.local.nonce.get();
        self.local
            .nonce
            .set(nonce.checked_add(1).ok_or(Error::Limit)?);
        let body = OwnerGrant {
            context,
            grant: GrantId([nonce; 16]),
            key: t.key.clone(),
            requirement_digest: t.semantic_digest()?,
            session: if self.local.fault.get() == Fault::WrongSession {
                d(99)
            } else {
                id.session
            },
        };
        let signature = if self.local.fault.get() == Fault::BadGrant {
            sign_bad(&body)
        } else {
            signature(&body)
        };
        Ok(SignedOwnerGrant { body, signature })
    }
    fn admission_context(
        &mut self,
        c: &Name,
        t: &TaskRequest,
        _: &SignedOwnerGrant,
    ) -> Result<CredentialContext> {
        self.scope(c, t)?;
        let mut context = self.current_context(Purpose::Admission);
        if self.local.fault.get() == Fault::WrongContext {
            context.purpose = Purpose::OwnerGrant;
        }
        Ok(context)
    }
    fn sign_admission(
        &mut self,
        c: &Name,
        t: &TaskRequest,
        _: &SignedOwnerGrant,
        offer: &Offer,
        a: &Admission,
    ) -> Result<SignedAdmission> {
        self.scope(c, t)?;
        assert_eq!(a.offer_digest, digest(offer)?);
        assert_eq!(a.placement, offer.placement);
        self.local.counts.sign.set(self.local.counts.sign.get() + 1);
        let mut body = a.clone();
        if self.local.fault.get() == Fault::ChangedSigned {
            body.placement.worker = WorkerId([99; 16]);
        }
        if self.local.fault.get() == Fault::OwnerAfterSign {
            self.local.owner_changed.set(true);
        }
        let signature = if self.local.fault.get() == Fault::BadSigned {
            sign_bad(&body)
        } else {
            signature(&body)
        };
        Ok(SignedAdmission { body, signature })
    }
}
impl RecoveryAuthority for OwnerAuthority {
    fn recovery_registry(&mut self) -> Result<DomainRegistry> {
        self.view()
    }
    fn authorize_recovery(&mut self, h: &RecoveryHistory) -> Result<SignedRecoveryBinding> {
        let mut context = self.current_context(Purpose::Recovery);
        context.validity.expires_ms = self.local.clock.0.get() + 400;
        let confirmation_digest = match h.confirmation.as_ref().map(|c| &c.response.message.body) {
            Some(ControlBody::NodeConfirmation(c))
                if c.outcome == ConfirmationOutcomeKind::Confirmed =>
            {
                Some(digest(c)?)
            }
            _ => None,
        };
        let body = RecoveryBinding {
            context,
            correlation: LeaseCorrelation::from_hold(&h.hold)?,
            confirmation_digest,
            intent_digest: h.intent.as_ref().map(digest).transpose()?,
            start_evidence_digest: h.barrier.as_ref().map(digest).transpose()?,
            proof_digest: h.hold.recovery_commitment,
        };
        let b = SignedRecoveryBinding {
            signature: signature(&body),
            body,
        };
        self.local.counts.recovery_sign.borrow_mut().push(b.clone());
        Ok(b)
    }
}

struct ReadGate {
    scope: grid::ReadScope,
    checkpoint: grid::ReadCheckpoint,
    now: u64,
}
impl grid::ReadAccess for ReadGate {
    fn revalidate(
        &mut self,
        scope: &grid::ReadScope,
        checkpoint: &grid::ReadCheckpoint,
    ) -> grid::Result<grid::ReadTime> {
        if scope != &self.scope || checkpoint != &self.checkpoint {
            return Err(grid::Error::Unauthorized);
        }
        Ok(grid::ReadTime {
            observed_ms: self.now,
            expires_ms: self.now + 50,
        })
    }
}
impl grid::ReadAuthority for ReadGate {
    fn with_read(
        &mut self,
        scope: &grid::ReadScope,
        op: impl FnOnce(&mut dyn grid::ReadAccess) -> grid::Result<()>,
    ) -> grid::Result<()> {
        if scope != &self.scope {
            return Err(grid::Error::Unauthorized);
        }
        op(self)
    }
}

#[derive(Clone)]
struct Captured {
    history: RecoveryHistory,
    grant: SignedOwnerGrant,
    node_confirmation: Option<SignedControl>,
    node_barrier: Option<SignedControl>,
}
struct Node {
    fixture: Fixture,
    snapshot: NodeSnapshot,
    handle: Option<grid::SessionHandle>,
}
#[derive(Clone)]
struct LocalGrid {
    g: Rc<RefCell<grid::Grid<ManualClock>>>,
    registry: Rc<RefCell<grid::Registry>>,
    nodes: Rc<RefCell<BTreeMap<WorkerId, Node>>>,
    path: PathBuf,
    custody: Arc<support::Custody>,
    clock: ManualClock,
    fault: Rc<Cell<Fault>>,
    owner_changed: Rc<Cell<bool>>,
    nonce: Rc<Cell<u8>>,
    counts: Rc<Counts>,
    captured: Rc<RefCell<Option<Captured>>>,
    data_local: bool,
    recovery_effected: Rc<Cell<bool>>,
    revoked: Arc<RevocationEvidence>,
}
impl LocalGrid {
    fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.path.join("state.v1")).unwrap()
    }
    fn checkpoint(&self) -> grid::ReadCheckpoint {
        grid::ReadCheckpoint {
            grid: GRID,
            registry_revision: self.registry.borrow().revision,
            snapshot: sha(&self.bytes()),
        }
    }
    fn read_gate(&self, scope: grid::ReadScope) -> ReadGate {
        ReadGate {
            scope,
            checkpoint: self.checkpoint(),
            now: self.clock.0.get(),
        }
    }
    fn refresh(&self, worker: WorkerId) {
        let r = self.registry.borrow();
        let w = &r.workers[&worker];
        let mut nodes = self.nodes.borrow_mut();
        let node = nodes.get_mut(&worker).unwrap();
        let mut g = self.g.borrow_mut();
        let challenge = g.challenge(worker).unwrap();
        let mut s = node.snapshot.clone();
        s.node_policy_rev = w.provider_policy.generation;
        s.node_policy_digest = digest(&w.provider_policy).unwrap();
        let handle = support::register_against(
            &mut g,
            &node.fixture,
            s.clone(),
            self.clock.0.get(),
            challenge,
            &w.executors,
        );
        s.connection = handle.connection();
        s.report = handle.report();
        node.snapshot = s;
        node.handle = Some(handle);
    }
    fn install(&self, r: grid::Registry) {
        self.g.borrow_mut().replace_registry(r.clone()).unwrap();
        *self.registry.borrow_mut() = r;
    }
    fn capture(&self) -> Captured {
        self.captured.borrow().clone().unwrap()
    }
    fn capture_pending(
        &self,
        t: &TaskRequest,
        grant: &SignedOwnerGrant,
        a: &SignedAdmission,
        h: &Hold,
    ) {
        // Recover original role5 from synthetic external custody, not from
        // the SDK or a worker assignment. No secret is passed to application.
        let bytes = std::fs::read(self.custody.path(h)).unwrap();
        let mut pos = 32;
        let mut frames = Vec::new();
        for _ in 0..3 {
            let size = u64::from_be_bytes(bytes[pos..pos + 8].try_into().unwrap()) as usize;
            pos += 8;
            frames.push(&bytes[pos..pos + size]);
            pos += size;
        }
        assert_eq!(frames[0], encode(a).unwrap());
        assert_eq!(frames[1], encode(h).unwrap());
        let confirm_request = decode::<SignedControl>(frames[2]).unwrap();
        *self.captured.borrow_mut() = Some(Captured {
            history: RecoveryHistory {
                task: t.clone(),
                admission: a.clone(),
                hold: h.clone(),
                confirm_request,
                confirmation: None,
                intent: None,
                start: None,
                barrier: None,
                settlement_binding: None,
            },
            grant: grant.clone(),
            node_confirmation: None,
            node_barrier: None,
        });
    }
    fn release_snapshot(&self, h: &Hold) {
        let mut nodes = self.nodes.borrow_mut();
        let node = nodes.get_mut(&h.placement.worker).unwrap();
        node.snapshot
            .charges
            .charges
            .0
            .retain(|r| r.lease != h.lease);
        node.snapshot.states.0.retain(|r| r.lease != h.lease);
        node.snapshot.seq += 1;
        node.snapshot.custody_rev += 3;
        drop(nodes);
        self.refresh(h.placement.worker);
    }
    fn record_barrier(&self, acknowledged: bool) -> SignedControl {
        let captured = self.capture();
        let h = &captured.history;
        let b = barrier_for(
            &h.task,
            h.intent.as_ref().unwrap(),
            h.start.as_ref().unwrap(),
            self.clock.0.get(),
        );
        self.captured.borrow_mut().as_mut().unwrap().node_barrier = Some(b.clone());
        if acknowledged {
            self.g.borrow_mut().record_barrier(&b, None).unwrap();
            self.captured.borrow_mut().as_mut().unwrap().history.barrier = Some(b.clone());
        }
        b
    }
}
struct Enqueue<'a> {
    capture: &'a RefCell<Option<Captured>>,
    fail: bool,
    calls: &'a Cell<usize>,
}
impl grid::Transport for Enqueue<'_> {
    fn enqueue(&mut self, a: grid::Assignment<'_>) -> std::result::Result<(), ()> {
        self.calls.set(self.calls.get() + 1);
        let mut c = self.capture.borrow_mut();
        let h = &mut c.as_mut().unwrap().history;
        assert_eq!(&h.hold, a.hold);
        assert_eq!(&h.confirm_request, a.confirm_request);
        assert_eq!(&h.confirmation.as_ref().unwrap().response, a.confirmation);
        h.intent = Some(a.intent.clone());
        h.start = Some(a.start.clone());
        if self.fail {
            Err(())
        } else {
            Ok(())
        }
    }
}
impl GridTransport for LocalGrid {
    fn service(&self) -> ServiceId {
        GRID
    }
    fn catalogue(&mut self, t: &TaskRequest, gr: &SignedOwnerGrant) -> Result<Vec<Offer>> {
        let mut offers = self.g.borrow_mut().catalogue(t, gr).map_err(map)?;
        if self.fault.get() == Fault::WrongOffer {
            if let Some(o) = offers.first_mut() {
                o.profile.identity = d(99);
            }
        }
        Ok(offers)
    }
    fn propose(
        &mut self,
        t: &TaskRequest,
        gr: &SignedOwnerGrant,
        c: CredentialContext,
        offer: &Offer,
    ) -> Result<Admission> {
        self.counts.propose.set(self.counts.propose.get() + 1);
        let mut a = self.g.borrow_mut().propose(t, gr, c, offer).map_err(map)?;
        match self.fault.get() {
            Fault::WrongProposal => a.requirement_digest = d(99),
            Fault::WrongPlacement => a.placement.executor = ExecutorId([99; 16]),
            Fault::WrongDuration => a.duration.estimate_ms = Some(1),
            Fault::WrongContinuation => a.continuation = ContinuationMode::StopOnAuthorityLoss,
            Fault::WrongOperation => a.operation.name = support::n("wrong"),
            Fault::WrongPolicy => a.policy_digest = d(99),
            _ => {}
        }
        Ok(a)
    }
    fn entry(&mut self, t: &TaskRequest, gr: &SignedOwnerGrant) -> Result<Option<JournalEntry>> {
        self.g.borrow_mut().entry(t, gr).map_err(map)
    }
    fn admit(
        &mut self,
        t: &TaskRequest,
        gr: &SignedOwnerGrant,
        a: &SignedAdmission,
    ) -> Result<AdmissionOutcome> {
        self.counts.admit.set(self.counts.admit.get() + 1);
        let result = self
            .g
            .borrow_mut()
            .admit(t, gr, a)
            .map_err(|_| Error::Uncertain)?;
        if let AdmissionOutcome::Pending(h) = &result {
            self.capture_pending(t, gr, a, h);
        }
        match self.fault.get() {
            Fault::AdmitLost => Err(Error::Uncertain),
            Fault::ExpireAfterAdmit => {
                advance(&self.clock, a.body.dispatch_deadline_ms);
                Ok(result)
            }
            Fault::OwnerAfterAdmit => {
                self.owner_changed.set(true);
                Ok(result)
            }
            _ => Ok(result),
        }
    }
    fn confirm_once(
        &mut self,
        t: &TaskRequest,
        gr: &SignedOwnerGrant,
    ) -> Result<ConfirmationOutcome> {
        let mut c = support::Confirm {
            calls: 0,
            response: None,
            now: self.clock.0.get(),
            fail: self.fault.get() == Fault::ConfirmLost,
        };
        let result = self.g.borrow_mut().confirm_once(t, gr, &mut c);
        self.counts.confirm.set(self.counts.confirm.get() + c.calls);
        if let Some(response) = c.response {
            let h = self.capture().history.hold;
            let mut capture = self.captured.borrow_mut();
            let capture = capture.as_mut().unwrap();
            capture.node_confirmation = Some(response.clone());
            if result
                .as_ref()
                .is_ok_and(|r| *r == ConfirmationOutcome::Confirmed)
            {
                capture.history.confirmation = Some(HistoricalConfirmation {
                    response,
                    fence: None,
                });
            }
            let mut nodes = self.nodes.borrow_mut();
            let node = nodes.get_mut(&h.placement.worker).unwrap();
            node.snapshot.seq += 1;
            node.snapshot.custody_rev += 1;
            support::add_charge(&mut node.snapshot, &h, ChargeState::Confirmed);
            drop(nodes);
            self.refresh(h.placement.worker);
        }
        result.map_err(|_| Error::Uncertain)
    }
    fn dispatch_once(&mut self, t: &TaskRequest, gr: &SignedOwnerGrant) -> Result<()> {
        if self.data_local {
            self.g
                .borrow_mut()
                .dispatch_local_once(t, gr)
                .map_err(|_| Error::Uncertain)?;
            self.counts.dispatch.set(self.counts.dispatch.get() + 1);
            let corr = LeaseCorrelation::from_hold(&self.capture().history.hold)?;
            let mut gate = self.read_gate(grid::ReadScope::WorkerHeld(corr.clone()));
            let view = self
                .g
                .borrow_mut()
                .observe_held(&corr, &mut gate)
                .map_err(map)?;
            let mut capture = self.captured.borrow_mut();
            let h = &mut capture.as_mut().unwrap().history;
            h.intent = Some(view.intent);
            h.start = Some(view.start);
        } else {
            self.g
                .borrow_mut()
                .dispatch_once(
                    t,
                    gr,
                    &mut Enqueue {
                        capture: &self.captured,
                        fail: self.fault.get() == Fault::DispatchFailed,
                        calls: &self.counts.dispatch,
                    },
                )
                .map_err(|_| Error::Uncertain)?;
        }
        if self.fault.get() == Fault::DispatchLost {
            Err(Error::Uncertain)
        } else {
            Ok(())
        }
    }
    fn cancel(&mut self, t: &TaskRequest, gr: &SignedOwnerGrant) -> Result<()> {
        self.counts.cancel.set(self.counts.cancel.get() + 1);
        let command = self
            .g
            .borrow_mut()
            .cancel(t, gr)
            .map_err(|_| Error::Uncertain)?;
        assert!(matches!(
            command.message.body,
            ControlBody::CancelCommand(_)
        ));
        // Synthetic delivery; SDK never treats role8 as a stop receipt.
        Ok(())
    }
}
impl SettlementTransport for LocalGrid {
    fn read_owner(
        &mut self,
        t: &TaskRequest,
        gr: &SignedOwnerGrant,
    ) -> Result<Option<OwnerReadback>> {
        let mut gate = self.read_gate(grid::ReadScope::Owner {
            key: t.key.clone(),
            semantic_digest: t.semantic_digest()?,
            session: gr.body.session,
        });
        self.counts.read.set(self.counts.read.get() + 1);
        let result = self
            .g
            .borrow_mut()
            .read_owner(t, gr, &mut gate)
            .map_err(map)?;
        Ok(result.map(|r| OwnerReadback {
            entry: r.entry,
            correlation: r.correlation,
            settlement: r
                .settlement
                .filter(|_| self.fault.get() != Fault::MissingOwnerReceipt)
                .map(|mut s| {
                    if self.fault.get() == Fault::WrongReceipt {
                        if let ControlBody::SettlementReceipt(b) = &mut s.receipt.message.body {
                            b.correlation.fence += 1;
                        }
                    }
                    SettlementEvidence {
                        proof: s.proof,
                        receipt: s.receipt,
                    }
                }),
        }))
    }
}
struct FenceCapture {
    inner: support::Fence,
    fence: Option<SignedControl>,
}
impl grid::RecoveryTransport for FenceCapture {
    fn fence_never_confirmed(
        &mut self,
        a: grid::RecoveryAssignment<'_>,
    ) -> grid::Result<SignedControl> {
        self.fence = Some(a.fence.clone());
        grid::RecoveryTransport::fence_never_confirmed(&mut self.inner, a)
    }
}
impl RecoveryTransport for LocalGrid {
    fn service(&self) -> ServiceId {
        GRID
    }
    fn read_settlement(&mut self, c: &LeaseCorrelation) -> Result<Option<SettlementEvidence>> {
        self.counts
            .recovery_read
            .set(self.counts.recovery_read.get() + 1);
        if self.fault.get() == Fault::RecoveryReadUnavailable {
            return Err(Error::Unavailable);
        }
        // Independent synthetic enrolled-worker channel. The scope is taken
        // from original captured custody, not from the requested correlation,
        // an owner grant, or a recovery binding.
        let mut scope = LeaseCorrelation::from_hold(&self.capture().history.hold)?;
        if self.fault.get() == Fault::RecoveryReadDenied {
            scope.fence += 1;
        }
        let mut gate = self.read_gate(grid::ReadScope::WorkerSettlement(scope));
        let read = self
            .g
            .borrow_mut()
            .read_worker_settlement(c, &mut gate)
            .map_err(map)?;
        Ok(read.map(|mut s| {
            match self.fault.get() {
                Fault::RecoveryReadWrongCorrelation => {
                    if let ControlBody::SettlementReceipt(b) = &mut s.receipt.message.body {
                        b.correlation.fence += 1;
                    }
                }
                Fault::RecoveryReadContradictory => {
                    if let ControlBody::SettlementReceipt(b) = &mut s.receipt.message.body {
                        b.evidence_digest = d(99);
                    }
                }
                _ => {}
            }
            SettlementEvidence {
                proof: s.proof,
                receipt: s.receipt,
            }
        }))
    }
    fn recover_confirmation(
        &mut self,
        b: &SignedRecoveryBinding,
        h: &RecoveryHistory,
    ) -> Result<HistoricalConfirmation> {
        let original = self.capture();
        if original.history.hold != h.hold {
            return Err(Error::Correlation);
        }
        let secret = self.custody.secret(&h.hold);
        if let Some(response) = original.node_confirmation {
            self.g
                .borrow_mut()
                .recover_confirmation(&response, b, &secret)
                .map_err(|_| Error::Uncertain)?;
            return Ok(HistoricalConfirmation {
                response,
                fence: None,
            });
        }
        let mut f = FenceCapture {
            inner: support::Fence {
                calls: 0,
                now: self.clock.0.get(),
                response: None,
            },
            fence: None,
        };
        self.g
            .borrow_mut()
            .fence_never_confirmed(b, &secret, &mut f)
            .map_err(|_| Error::Uncertain)?;
        Ok(HistoricalConfirmation {
            response: f.inner.response.unwrap(),
            fence: Some((f.fence.unwrap(), b.clone())),
        })
    }
    fn recover_barrier(
        &mut self,
        b: &SignedRecoveryBinding,
        h: &RecoveryHistory,
    ) -> Result<Option<SignedControl>> {
        let c = self.capture();
        if c.history.hold != h.hold {
            return Err(Error::Correlation);
        }
        if let Some(original) = c.node_barrier {
            self.g
                .borrow_mut()
                .record_barrier(&original, Some((b, &self.custody.secret(&h.hold))))
                .map_err(|_| Error::Uncertain)?;
            Ok(Some(original))
        } else {
            Ok(None)
        }
    }
    fn recovery_proof(
        &mut self,
        b: &SignedRecoveryBinding,
        h: &RecoveryHistory,
    ) -> Result<ReleaseProof> {
        // Independent synthetic positive stop/no-effect source for tests.
        let now = self.clock.0.get();
        let c = match &h
            .confirmation
            .as_ref()
            .ok_or(Error::Uncertain)?
            .response
            .message
            .body
        {
            ControlBody::NodeConfirmation(c) => c,
            _ => return Err(Error::Correlation),
        };
        let corr = LeaseCorrelation::from_hold(&h.hold)?;
        let positive = c.outcome == ConfirmationOutcomeKind::Confirmed;
        let confirmation_digest = positive.then(|| digest(c)).transpose()?;
        let intent_digest = h.intent.as_ref().map(digest).transpose()?;
        let start_evidence_digest = h.barrier.as_ref().map(digest).transpose()?;
        let host = h.hold.placement.host;
        let rev = h
            .intent
            .as_ref()
            .map_or(c.committed_custody_rev + 1, |i| i.confirmed_custody_rev + 3);
        if self.recovery_effected.get() && start_evidence_digest.is_some() {
            let body = Reconciliation {
                correlation: corr,
                confirmation_digest: confirmation_digest.ok_or(Error::Correlation)?,
                intent_digest,
                start_evidence_digest,
                recovery_binding_digest: digest(b)?,
                recovery_commitment: h.hold.recovery_commitment,
                evidence: EvidenceKind::RecoveredStopped,
                evidence_digest: d(94),
                stopped_custody_rev: rev,
                stopped_ms: now,
            };
            Ok(ReleaseProof::Recovery(control(
                ControlBody::Reconciliation(body),
                host,
                now,
                now + 200,
            )))
        } else {
            let body = NoDispatchProof {
                correlation: corr,
                confirmation_digest,
                rejection_digest: (!positive).then(|| digest(c)).transpose()?,
                intent_digest,
                start_evidence_digest,
                evidence: if start_evidence_digest.is_some() {
                    EvidenceKind::NeverEffected
                } else {
                    EvidenceKind::NeverEnqueued
                },
                evidence_digest: d(94),
                stopped_custody_rev: rev,
                stopped_ms: now,
            };
            let mut signed = control(ControlBody::NoDispatchProof(body), host, now, now + 200);
            // A current rotated role11 may sign fresh recovered no-effect,
            // never rewrite the original historical role6.
            let r = self.registry.borrow();
            if r.control_keys
                .contains_key(&(AuthorityId([35; 16]), KeyId([35; 16])))
            {
                signed.message.context.issuer = AuthorityId([35; 16]);
                signed.message.context.key = KeyId([35; 16]);
                signed = support::signed(signed.message, 35);
            }
            Ok(ReleaseProof::NeverDispatched(signed))
        }
    }
    fn settle_recovery(
        &mut self,
        b: Option<&SignedRecoveryBinding>,
        h: &RecoveryHistory,
        p: &ReleaseProof,
    ) -> Result<SignedControl> {
        self.counts.settle.set(self.counts.settle.get() + 1);
        let secret = self.custody.secret(&h.hold);
        let receipt = self
            .g
            .borrow_mut()
            .settle(p.clone(), b.map(|b| (b, &secret)))
            .map_err(|_| Error::Uncertain)?;
        if self.fault.get() == Fault::RecoveryReceiptLost {
            return Err(Error::Uncertain);
        }
        Ok(receipt)
    }
}
struct RevocationEvidence(AtomicU8);
impl grid::RegistryEvidence for RevocationEvidence {
    fn invocation_revocation(
        &self,
        _: &grid::InvocationRecords<'_>,
        _: u64,
        _: u64,
        _: u64,
    ) -> grid::Result<grid::InvocationRevocation> {
        match self.0.load(Ordering::SeqCst) {
            0 => Ok(grid::InvocationRevocation::Clear),
            1 => Ok(grid::InvocationRevocation::ExplicitlyRevoked),
            _ => Err(grid::Error::Stale),
        }
    }
    fn snapshot(
        &self,
        i: &ResourceInventory,
        r: &SignedControl,
        s: &NodeSnapshot,
        now: u64,
    ) -> grid::Result<()> {
        grid::RegistryEvidence::snapshot(&support::Evidence, i, r, s, now)
    }
    fn execution(
        &self,
        p: &grid::RegisteredProfile,
        i: &ResourceInventory,
        s: &NodeSnapshot,
        e: &ExecutorDescriptor,
        x: &grid::AuthorizedExecution,
        provider: &ProviderPolicy,
        t: &TaskRequest,
        now: u64,
    ) -> grid::Result<()> {
        grid::RegistryEvidence::execution(&support::Evidence, p, i, s, e, x, provider, t, now)
    }
}
struct Harness {
    _temp: Temp,
    local: LocalGrid,
    a: Fixture,
    b: Option<Fixture>,
}
impl Harness {
    fn new(
        cap: Option<u64>,
        alternative: bool,
        cross_domain: bool,
        data_local: bool,
        short: bool,
    ) -> Self {
        Self::build(cap, alternative, cross_domain, data_local, short, false)
    }
    fn build(
        cap: Option<u64>,
        alternative: bool,
        cross_domain: bool,
        data_local: bool,
        short: bool,
        registered: bool,
    ) -> Self {
        let temp = Temp::new();
        let custody = Arc::new(support::Custody {
            dir: temp.custody(),
            mode: AtomicU8::new(0),
        });
        let mut a = fixture_for_duration("domain-a", "execute", 8, 3, 27, cap);
        if registered {
            consumption_tests::bind_definitions(&mut a, false);
        }
        a.task.requirement.inputs.0[0] = payload(&a, false, INPUT);
        let mut result_target = a.stage_target.clone();
        result_target.access = DataAccess::PublishResult;
        result_target.scope_descriptor = d(97);
        a.task.requirement.result_target = Some(result_target);
        if short {
            for g in &mut a.executor.guarantees.0 {
                g.validity.expires_ms = NOW + 100;
            }
            a.provision.descriptor_digest = digest(&a.executor).unwrap();
            a.authorization.descriptor_digest = digest(&a.executor).unwrap();
            a.authorization.provision_digest = digest(&a.provision).unwrap();
        }
        let mut r = support::registry(&a, custody.clone());
        let b = cross_domain.then(|| {
            let mut b = fixture_for_duration("domain-b", "execute", 8, 3, 28, cap);
            if registered {
                consumption_tests::bind_definitions(&mut b, true);
            }
            b
        });
        if let Some(b) = &b {
            let rb = support::registry(b, custody.clone());
            r.policies.extend(rb.policies);
            r.profiles.extend(rb.profiles);
            let w = r.workers.get_mut(&a.inventory.worker).unwrap();
            let bw = &rb.workers[&a.inventory.worker];
            w.domains.extend(bw.domains.clone());
            w.executors.extend(bw.executors.clone());
            w.executions.extend(bw.executions.clone());
            w.provider_policy
                .rules
                .0
                .extend(bw.provider_policy.rules.0.clone());
            w.provider_policy.rules.0.sort_by_key(|p| {
                (
                    p.operation.clone(),
                    p.module.clone(),
                    p.profile.schema.clone(),
                    p.profile.identity,
                    p.executor,
                )
            });
            let pd = digest(&w.provider_policy).unwrap();
            for e in &mut w.executors {
                e.policy_digest = pd;
            }
            a.snapshot.node_policy_digest = pd;
        }
        let mut fixtures = vec![a.clone()];
        if alternative {
            let mut other = fixture_for_duration("domain-a", "execute", 9, 4, 28, cap);
            if registered {
                consumption_tests::bind_definitions(&mut other, false);
            }
            let ro = support::registry(&other, custody.clone());
            r.workers.extend(ro.workers);
            r.control_keys.extend(ro.control_keys);
            fixtures.push(other);
        }
        if short {
            r.revocation.max_staleness_ms = 500;
        }
        refresh_registry(&mut r, NOW);
        let revoked = Arc::new(RevocationEvidence(AtomicU8::new(0)));
        r.evidence = revoked.clone();
        let clock = ManualClock::new();
        let g = grid::Grid::create(&temp.store(), r.clone(), clock.clone()).unwrap();
        let local = LocalGrid {
            g: Rc::new(RefCell::new(g)),
            registry: Rc::new(RefCell::new(r)),
            nodes: Rc::new(RefCell::new(
                fixtures
                    .into_iter()
                    .map(|f| {
                        (
                            f.inventory.worker,
                            Node {
                                snapshot: f.snapshot.clone(),
                                fixture: f,
                                handle: None,
                            },
                        )
                    })
                    .collect(),
            )),
            path: temp.store(),
            custody,
            clock,
            fault: Rc::new(Cell::new(Fault::None)),
            owner_changed: Rc::new(Cell::new(false)),
            nonce: Rc::new(Cell::new(1)),
            counts: Rc::new(Counts::default()),
            captured: Rc::new(RefCell::new(None)),
            data_local,
            recovery_effected: Rc::new(Cell::new(false)),
            revoked,
        };
        let workers = local.nodes.borrow().keys().copied().collect::<Vec<_>>();
        for worker in workers {
            local.refresh(worker);
        }
        Self {
            _temp: temp,
            local,
            a,
            b,
        }
    }
    fn host(&self, f: &Fixture) -> OwnerAuthority {
        OwnerAuthority {
            local: self.local.clone(),
            domain: f.task.key.domain.clone(),
        }
    }
    fn architect(&self, f: &Fixture) -> Architect<OwnerAuthority, LocalGrid> {
        Architect::new(self.host(f), self.local.clone()).unwrap()
    }
    fn task(
        &self,
        a: &mut Architect<OwnerAuthority, LocalGrid>,
        f: &Fixture,
        id: u8,
    ) -> TaskRequest {
        a.prepare(
            &f.task.key.domain,
            RequestId([id; 16]),
            f.task.requirement.clone(),
        )
        .unwrap()
    }
    fn select(&self, a: &mut Architect<OwnerAuthority, LocalGrid>, t: &TaskRequest) -> Offer {
        let offers = a.discover(&t.key.domain, t).unwrap();
        assert_eq!(offers.len(), 1);
        offers[0].clone()
    }
    fn renew_registry(&self, now: u64, change: impl FnOnce(&mut grid::Registry)) {
        advance(&self.local.clock, now);
        let mut r = self.local.registry.borrow().clone();
        r.revision += 1;
        r.confirmed_through_ms = now;
        change(&mut r);
        refresh_registry(&mut r, now);
        self.local.install(r);
    }
}
fn dispatched(s: Submission) -> LeaseCorrelation {
    match s {
        Submission::Dispatched(c) => c,
        _ => panic!("expected dispatched, got {s:?}"),
    }
}
fn unknown(s: Submission) -> LeaseCorrelation {
    match s {
        Submission::Uncertain(Some(c)) => c,
        _ => panic!("expected correlated uncertainty, got {s:?}"),
    }
}
fn entry(a: &mut Architect<OwnerAuthority, LocalGrid>, t: &TaskRequest) -> Option<JournalEntry> {
    a.status(&t.key.domain, t).unwrap()
}
fn terminal_receipt(s: &SignedControl) -> &SettlementReceipt {
    let ControlBody::SettlementReceipt(r) = &s.message.body else {
        panic!()
    };
    r
}

#[test]
fn two_domains_discovery_read_only_competition_idempotency_and_receipt() {
    let h = Harness::new(Some(2000), false, true, false, false);
    let b = h.b.as_ref().unwrap();
    let mut a = h.architect(&h.a);
    let mut other = h.architect(b);
    let t = h.task(&mut a, &h.a, 1);
    let u = h.task(&mut other, b, 2);
    let before = h.local.bytes();
    let oa = h.select(&mut a, &t);
    let ob = h.select(&mut other, &u);
    assert_eq!(h.local.bytes(), before);
    assert_eq!(oa.placement.host, ob.placement.host);
    advance(&h.local.clock, NOW + 1);
    let c = dispatched(a.submit(&t.key.domain, &t, &oa).unwrap());
    assert_eq!(c.key, t.key);
    assert_eq!(
        h.local.capture().history.admission.body.offer_digest,
        digest(&oa).unwrap()
    );
    assert_eq!(h.local.counts.dispatch.get(), 1);
    // G/N already contain the original charge. An exact selected old offer
    // cannot be rebound to the new ledger even though another domain exists.
    assert!(other.submit(&u.key.domain, &u, &ob).is_err());
    let held = h.local.bytes();
    assert_eq!(
        a.submit(&t.key.domain, &t, &oa).unwrap(),
        Submission::Existing
    );
    let mut changed = t.clone();
    changed.requirement.inputs.0[0].content = d(78);
    assert_eq!(
        a.submit(&t.key.domain, &changed, &oa),
        Err(Error::Unauthorized)
    );
    assert_eq!(h.local.bytes(), held);
    assert_eq!(h.local.counts.dispatch.get(), 1);
    let barrier = h.local.record_barrier(true);
    let capture = h.local.capture();
    let history = &capture.history;
    let intent = history.intent.as_ref().unwrap();
    let ack = control(
        ControlBody::TerminalAck(TerminalAck {
            correlation: c.clone(),
            confirmation_digest: intent.confirmation_digest,
            intent_digest: digest(intent).unwrap(),
            start_evidence_digest: Some(digest(&barrier).unwrap()),
            terminal: TerminalState::Completed,
            evidence: EvidenceKind::OriginalProcessStopped,
            evidence_digest: d(82),
            result: Some(d(84)),
            stopped_custody_rev: intent.confirmed_custody_rev + 2,
            stopped_ms: NOW + 1,
        }),
        c.placement.host,
        NOW + 1,
        NOW + 200,
    );
    let receipt = h
        .local
        .g
        .borrow_mut()
        .settle(ReleaseProof::Ack(ack.clone()), None)
        .unwrap();
    let records = ReleaseRecords {
        task: &history.task,
        admission: &history.admission.body,
        confirm_request: &history.confirm_request,
        confirmation: Some(&history.confirmation.as_ref().unwrap().response),
        intent: history.intent.as_ref(),
        start_command: history.start.as_ref(),
        start_evidence: Some(&barrier),
        recovery: None,
        recovery_fence: None,
    };
    assert_eq!(
        validate_terminal(&history.hold, &records, &ack, &receipt).unwrap(),
        Some(d(84))
    );
    assert_eq!(entry(&mut a, &t).unwrap().state, TaskState::Completed);
    let settlement = a.settlement(&t.key.domain, &t, &c).unwrap().unwrap();
    assert_eq!(settlement.receipt, receipt);
    assert_eq!(settlement.result_digest, Some(d(84)));
    let mut unrelated = c.clone();
    unrelated.fence += 1;
    assert!(a.settlement(&t.key.domain, &t, &unrelated).is_err());
    h.local.fault.set(Fault::WrongReceipt);
    assert!(a.settlement(&t.key.domain, &t, &c).is_err());
    h.local.fault.set(Fault::None);
    h.local.release_snapshot(&history.hold);
    let fresh = h.select(&mut other, &u);
    let second = dispatched(other.submit(&u.key.domain, &u, &fresh).unwrap());
    assert!(second.fence > c.fence);
    assert_eq!(h.local.counts.dispatch.get(), 2);
}

#[test]
fn exact_and_no_fallback_owner_auth_and_authority_mutation() {
    let h = Harness::new(Some(2000), true, false, false, false);
    let mut a = h.architect(&h.a);
    let t = h.task(&mut a, &h.a, 1);
    assert!(a
        .prepare(
            &support::n("wrong"),
            RequestId([1; 16]),
            t.requirement.clone()
        )
        .is_err());
    let mut foreign = t.clone();
    foreign.key.owner.subject = OwnerId([99; 16]);
    assert_eq!(
        a.discover(&t.key.domain, &foreign),
        Err(Error::Unauthorized)
    );
    let mut wrong = t.clone();
    wrong.requirement.profile.identity = d(99);
    assert!(a.discover(&t.key.domain, &wrong).is_err());
    let mut wrong = t.clone();
    wrong.requirement.required = List(vec![support::q("domain-a", "other")]);
    assert!(a.discover(&t.key.domain, &wrong).is_err());
    // Both advertised exact plans charge 1000 millicores. The requested
    // range is valid within the profile but neither plan satisfies it.
    let mut hard = t.clone();
    hard.requirement.resources.axes.0[0].min = 1500;
    let before = h.local.bytes();
    assert!(a.discover(&t.key.domain, &hard).unwrap().is_empty());
    assert_eq!(h.local.bytes(), before);
    assert_eq!(h.local.counts.sign.get(), 0);
    assert_eq!(h.local.counts.dispatch.get(), 0);
    let offers = a.discover(&t.key.domain, &t).unwrap();
    assert_eq!(offers.len(), 2);
    let selected = offers[1].clone();
    h.local.fault.set(Fault::WrongOffer);
    assert!(a.discover(&t.key.domain, &t).is_err());
    for fault in [
        Fault::BadGrant,
        Fault::WrongSession,
        Fault::WrongContext,
        Fault::WrongProposal,
        Fault::WrongPlacement,
        Fault::WrongDuration,
        Fault::WrongContinuation,
        Fault::WrongOperation,
        Fault::WrongPolicy,
    ] {
        h.local.fault.set(fault);
        assert!(a.submit(&t.key.domain, &t, &selected).is_err(), "{fault:?}");
        assert_eq!(h.local.counts.sign.get(), 0);
        assert_eq!(h.local.counts.admit.get(), 0);
        assert_eq!(h.local.counts.dispatch.get(), 0);
    }
    h.local.fault.set(Fault::ChangedSigned);
    assert_eq!(
        a.submit(&t.key.domain, &t, &selected),
        Err(Error::Correlation)
    );
    assert_eq!(h.local.counts.sign.get(), 1);
    assert_eq!(h.local.counts.admit.get(), 0);
    h.local.fault.set(Fault::BadSigned);
    assert_eq!(
        a.submit(&t.key.domain, &t, &selected).unwrap(),
        Submission::Uncertain(None)
    );
    assert_eq!(h.local.counts.confirm.get(), 0);
    assert!(entry(&mut a, &t).is_none());
    h.local.fault.set(Fault::None);
    let c = dispatched(a.submit(&t.key.domain, &t, &selected).unwrap());
    assert_eq!(c.placement, selected.placement);
    assert_eq!(h.local.counts.dispatch.get(), 1);
}

#[test]
fn review_p1_owner_changes_after_sign_no_reservation_or_dispatch() {
    let h = Harness::new(Some(2000), false, false, false, false);
    let mut a = h.architect(&h.a);
    let t = h.task(&mut a, &h.a, 1);
    let offer = h.select(&mut a, &t);
    h.local.fault.set(Fault::OwnerAfterSign);
    assert!(a.submit(&t.key.domain, &t, &offer).is_err());
    assert_eq!(h.local.counts.sign.get(), 1);
    assert_eq!(h.local.counts.admit.get(), 0);
    assert_eq!(h.local.counts.confirm.get(), 0);
    assert_eq!(h.local.counts.dispatch.get(), 0);
    assert_eq!(a.status(&t.key.domain, &t), Err(Error::Unauthorized));
    assert_eq!(a.cancel(&t.key.domain, &t), Err(Error::Unauthorized));
    h.local.fault.set(Fault::None);
    assert!(entry(&mut a, &t).is_none());
    assert!(!h.local.custody.dir.exists());
    dispatched(a.submit(&t.key.domain, &t, &offer).unwrap());
}
#[test]
fn review_p1_owner_changes_after_admit_preserves_hold_without_dispatch() {
    let h = Harness::new(Some(2000), false, true, false, false);
    let mut a = h.architect(&h.a);
    let b = h.b.as_ref().unwrap();
    let mut other = h.architect(b);
    let t = h.task(&mut a, &h.a, 1);
    let u = h.task(&mut other, b, 2);
    let offer = h.select(&mut a, &t);
    h.local.fault.set(Fault::OwnerAfterAdmit);
    let c = unknown(a.submit(&t.key.domain, &t, &offer).unwrap());
    assert_eq!(c.key, t.key);
    assert_eq!(h.local.counts.confirm.get(), 0);
    assert_eq!(h.local.counts.dispatch.get(), 0);
    let reserved = h.local.bytes();
    assert_eq!(a.status(&t.key.domain, &t), Err(Error::Unauthorized));
    assert_eq!(a.cancel(&t.key.domain, &t), Err(Error::Unauthorized));
    assert_eq!(
        a.submit(&t.key.domain, &t, &offer),
        Err(Error::Unauthorized)
    );
    assert_eq!(h.local.bytes(), reserved);
    h.local.fault.set(Fault::None);
    assert_eq!(entry(&mut a, &t).unwrap().lease, Some(c.lease_key()));
    assert!(other.discover(&u.key.domain, &u).unwrap().is_empty());
    assert_eq!(
        a.submit(&t.key.domain, &t, &offer).unwrap(),
        Submission::Existing
    );
    assert_eq!(h.local.bytes(), reserved);
}
#[test]
fn lost_admission_confirmation_and_dispatch_responses_never_retry() {
    for fault in [
        Fault::AdmitLost,
        Fault::ConfirmLost,
        Fault::ExpireAfterAdmit,
        Fault::DispatchLost,
        Fault::DispatchFailed,
    ] {
        let h = Harness::new(Some(2000), false, false, false, false);
        let mut a = h.architect(&h.a);
        let t = h.task(&mut a, &h.a, 1);
        let offer = h.select(&mut a, &t);
        h.local.fault.set(fault);
        let s = a.submit(&t.key.domain, &t, &offer).unwrap();
        if fault == Fault::AdmitLost {
            assert_eq!(s, Submission::Uncertain(None));
        } else {
            unknown(s);
        }
        let confirms = usize::from(matches!(
            fault,
            Fault::ConfirmLost | Fault::DispatchLost | Fault::DispatchFailed
        ));
        let dispatches = usize::from(matches!(fault, Fault::DispatchLost | Fault::DispatchFailed));
        assert_eq!(h.local.counts.confirm.get(), confirms);
        assert_eq!(h.local.counts.dispatch.get(), dispatches);
        let before = h.local.bytes();
        h.local.fault.set(Fault::None);
        // Existing is evaluated before expired offer and consumes no JTI.
        let mut next = h.architect(&h.a);
        assert_eq!(
            next.submit(&t.key.domain, &t, &offer).unwrap(),
            Submission::Existing
        );
        assert_eq!(h.local.bytes(), before);
        assert_eq!(h.local.counts.admit.get(), 1);
        assert_eq!(h.local.counts.confirm.get(), confirms);
        assert_eq!(h.local.counts.dispatch.get(), dispatches);
        assert!(entry(&mut a, &t).is_some());
        a.cancel(&t.key.domain, &t).unwrap();
        assert_eq!(h.local.g.borrow().cancellation_requests().unwrap().len(), 1);
    }
}
#[test]
fn exact_read_existing_and_mutation_replay_conflict() {
    let h = Harness::new(None, false, false, false, false);
    let mut a = h.architect(&h.a);
    let t = h.task(&mut a, &h.a, 1);
    let offer = h.select(&mut a, &t);
    dispatched(a.submit(&t.key.domain, &t, &offer).unwrap());
    let c = h.local.capture();
    let before = h.local.bytes();
    h.local.nonce.set(c.grant.body.grant.0[0]);
    let mut restarted = h.architect(&h.a);
    assert_eq!(
        restarted.submit(&t.key.domain, &t, &offer).unwrap(),
        Submission::Existing
    );
    assert_eq!(h.local.bytes(), before);
    assert_eq!(
        h.local
            .g
            .borrow_mut()
            .admit(&t, &c.grant, &c.history.admission)
            .unwrap(),
        AdmissionOutcome::CredentialReplay
    );
    let mut changed = t.clone();
    changed.requirement.inputs.0[0].content = d(99);
    let mut auth = h.host(&h.a);
    let id = auth.authenticate(&t.key.domain).unwrap();
    let gr = auth
        .issue_owner_grant(&t.key.domain, &id, &changed)
        .unwrap();
    assert!(matches!(
        h.local.g.borrow_mut().entry(&changed, &gr),
        Err(grid::Error::Unauthorized)
    ));
    // Mutation conflict is still a cryptographically signed admission, not
    // an inferred Conflict from the read error.
    let mut body = c.history.admission.body.clone();
    body.grant = gr.body.grant;
    body.grant_digest = digest(&gr.body).unwrap();
    body.requirement_digest = changed.semantic_digest().unwrap();
    let signed = SignedAdmission {
        signature: signature(&body),
        body,
    };
    assert_eq!(
        h.local
            .g
            .borrow_mut()
            .admit(&changed, &gr, &signed)
            .unwrap(),
        AdmissionOutcome::Conflict
    );
    assert_eq!(
        h.local
            .g
            .borrow_mut()
            .admit(&changed, &gr, &signed)
            .unwrap(),
        AdmissionOutcome::CredentialReplay
    );
    assert_eq!(h.local.counts.dispatch.get(), 1);
}

#[test]
fn unknown_dispatch_cancel_recovery_and_mission_are_conservative() {
    let h = Harness::new(Some(2000), false, true, false, false);
    let mut a = h.architect(&h.a);
    let b = h.b.as_ref().unwrap();
    let mut other = h.architect(b);
    let t = h.task(&mut a, &h.a, 1);
    let u = h.task(&mut other, b, 2);
    let second = h.task(&mut a, &h.a, 3);
    let offer = h.select(&mut a, &t);
    h.local.fault.set(Fault::DispatchFailed);
    let c = unknown(a.submit(&t.key.domain, &t, &offer).unwrap());
    assert_eq!(entry(&mut a, &t).unwrap().state, TaskState::Unknown);
    a.cancel(&t.key.domain, &t).unwrap();
    assert!(Mission::new(RequestId([9; 16]), vec![t.clone(), u.clone()]).is_err());
    assert!(Mission::new(RequestId([9; 16]), vec![t.clone(), t.clone()]).is_err());
    let mission = Mission::new(RequestId([9; 16]), vec![t.clone(), second]).unwrap();
    let states = a.mission_status(&t.key.domain, &mission).unwrap();
    assert_eq!(
        states[0].as_ref().unwrap().state,
        TaskState::CancelRequested
    );
    assert!(states[1].is_none());
    assert!(a.mission_status(&u.key.domain, &mission).is_err());
    h.local.fault.set(Fault::None);
    let mut history = h.local.capture().history;
    let mut wrong = history.clone();
    wrong.hold.fence += 1;
    assert!(recover(&mut h.host(&h.a), &mut h.local.clone(), &mut wrong).is_err());
    let receipt = recover(&mut h.host(&h.a), &mut h.local.clone(), &mut history).unwrap();
    assert_eq!(terminal_receipt(&receipt).correlation, c);
    assert_eq!(
        terminal_receipt(&receipt).evidence,
        EvidenceKind::NeverEnqueued
    );
    assert_eq!(entry(&mut a, &t).unwrap().state, TaskState::Cancelled);
    assert_eq!(
        a.settlement(&t.key.domain, &t, &c)
            .unwrap()
            .unwrap()
            .result_digest,
        None
    );
    h.local.release_snapshot(&history.hold);
    assert_eq!(other.discover(&u.key.domain, &u).unwrap().len(), 1);
    assert_eq!(h.local.counts.dispatch.get(), 1);
}
#[test]
fn recovery_after_owner_revocation_lost_barrier_and_current_role11() {
    for effected in [false, true] {
        let h = Harness::new(Some(2000), false, false, false, false);
        let mut a = h.architect(&h.a);
        let t = h.task(&mut a, &h.a, 1);
        let offer = h.select(&mut a, &t);
        let c = dispatched(a.submit(&t.key.domain, &t, &offer).unwrap());
        let original = h.local.record_barrier(false);
        h.local.recovery_effected.set(effected);
        h.renew_registry(NOW + 11_000, |r| {
            r.owners.clear();
            r.control_keys
                .remove(&(AuthorityId([25; 16]), KeyId([25; 16])));
            r.control_keys.insert(
                (AuthorityId([35; 16]), KeyId([35; 16])),
                grid::PublicKey::Ed25519(support::key(35).verifying_key()),
            );
            for w in r.workers.values_mut() {
                for scope in &mut w.scopes.0 {
                    if scope.key == KeyId([25; 16]) {
                        scope.key = KeyId([35; 16]);
                        scope.issuer = AuthorityId([35; 16]);
                    }
                }
                w.scopes.0.sort_by_key(|s| encode(s).unwrap());
            }
        });
        assert!(a.status(&t.key.domain, &t).is_err());
        let mut history = h.local.capture().history;
        assert!(history.barrier.is_none());
        let receipt = recover(&mut h.host(&h.a), &mut h.local.clone(), &mut history).unwrap();
        assert_eq!(history.barrier, Some(original.clone()));
        let bindings = h.local.counts.recovery_sign.borrow();
        assert_eq!(bindings.len(), 2);
        assert_eq!(bindings[0].body.start_evidence_digest, None);
        assert_eq!(
            bindings[1].body.start_evidence_digest,
            Some(digest(&original).unwrap())
        );
        assert_eq!(terminal_receipt(&receipt).correlation, c);
        assert_eq!(
            terminal_receipt(&receipt).start_evidence_digest,
            Some(digest(&original).unwrap())
        );
        assert_eq!(
            terminal_receipt(&receipt).evidence,
            if effected {
                EvidenceKind::RecoveredStopped
            } else {
                EvidenceKind::NeverEffected
            }
        );
        assert_eq!(h.local.counts.dispatch.get(), 1);
    }
}
#[test]
fn lost_confirmation_and_never_confirmed_recover_exact_history() {
    for fault in [Fault::ConfirmLost, Fault::AdmitLost] {
        let h = Harness::new(None, false, false, false, false);
        let mut a = h.architect(&h.a);
        let t = h.task(&mut a, &h.a, 1);
        let offer = h.select(&mut a, &t);
        h.local.fault.set(fault);
        assert!(matches!(
            a.submit(&t.key.domain, &t, &offer).unwrap(),
            Submission::Uncertain(_)
        ));
        let mut history = h.local.capture().history;
        assert!(history.confirmation.is_none());
        advance(&h.local.clock, NOW + 5001);
        let receipt = recover(&mut h.host(&h.a), &mut h.local.clone(), &mut history).unwrap();
        assert_eq!(
            terminal_receipt(&receipt).evidence,
            EvidenceKind::NeverEnqueued
        );
        let confirmed = history.confirmation.unwrap();
        assert_eq!(confirmed.fence.is_some(), fault == Fault::AdmitLost);
        assert_eq!(h.local.counts.dispatch.get(), 0);
    }
}

#[test]
fn lost_recovery_receipt_reads_original_without_new_authority_or_settlement() {
    for effected in [false, true] {
        let h = Harness::new(None, false, false, false, false);
        let mut a = h.architect(&h.a);
        let t = h.task(&mut a, &h.a, 1);
        let offer = h.select(&mut a, &t);
        let corr = dispatched(a.submit(&t.key.domain, &t, &offer).unwrap());
        if effected {
            h.local.record_barrier(false);
            h.local.recovery_effected.set(true);
        }
        h.renew_registry(NOW + 11_000, |r| r.owners.clear());
        let mut history = h.local.capture().history;
        h.local.fault.set(Fault::RecoveryReadDenied);
        let before = h.local.bytes();
        assert_eq!(
            recover(&mut h.host(&h.a), &mut h.local.clone(), &mut history),
            Err(Error::Uncertain)
        );
        assert_eq!(h.local.bytes(), before);
        assert_eq!(h.local.counts.recovery_sign.borrow().len(), 0);
        assert_eq!(h.local.counts.settle.get(), 0);

        h.local.fault.set(Fault::RecoveryReceiptLost);
        assert_eq!(
            recover(&mut h.host(&h.a), &mut h.local.clone(), &mut history),
            Err(Error::Uncertain)
        );
        let mut gate = h
            .local
            .read_gate(grid::ReadScope::WorkerSettlement(corr.clone()));
        let original = h
            .local
            .g
            .borrow_mut()
            .read_worker_settlement(&corr, &mut gate)
            .unwrap()
            .unwrap();
        assert!(a.settlement(&t.key.domain, &t, &corr).is_err());
        let settled = h.local.bytes();
        let signatures = h.local.counts.recovery_sign.borrow().len();
        assert_eq!(h.local.counts.settle.get(), 1);

        for fault in [
            Fault::RecoveryReadDenied,
            Fault::RecoveryReadUnavailable,
            Fault::RecoveryReadWrongCorrelation,
            Fault::RecoveryReadContradictory,
        ] {
            h.local.fault.set(fault);
            assert_eq!(
                recover(&mut h.host(&h.a), &mut h.local.clone(), &mut history),
                Err(Error::Uncertain),
                "{fault:?}"
            );
            assert_eq!(h.local.bytes(), settled);
        }
        h.local.fault.set(Fault::None);
        let mut contradictory = history.clone();
        contradictory.confirmation = None;
        assert_eq!(
            recover(&mut h.host(&h.a), &mut h.local.clone(), &mut contradictory),
            Err(Error::Uncertain)
        );
        if effected {
            let mut missing = history.clone();
            missing.settlement_binding = None;
            assert_eq!(
                recover(&mut h.host(&h.a), &mut h.local.clone(), &mut missing),
                Err(Error::Uncertain)
            );
        }
        for _ in 0..2 {
            assert_eq!(
                recover(&mut h.host(&h.a), &mut h.local.clone(), &mut history).unwrap(),
                original.receipt
            );
            assert_eq!(h.local.bytes(), settled);
        }
        assert_eq!(h.local.counts.recovery_sign.borrow().len(), signatures);
        assert_eq!(h.local.counts.settle.get(), 1);
        assert_eq!(h.local.counts.dispatch.get(), 1);
    }
}

#[test]
fn frozen_clock_expiry_and_provider_registry_no_fallback() {
    for edge in [99, 100, 101] {
        let h = Harness::new(Some(2000), false, false, false, true);
        let mut a = h.architect(&h.a);
        let t = h.task(&mut a, &h.a, 1);
        let offer = h.select(&mut a, &t);
        assert_eq!(offer.validity.expires_ms, NOW + 100);
        h.local.clock.1.set(edge);
        let outcome = a.submit(&t.key.domain, &t, &offer);
        if edge < 100 {
            dispatched(outcome.unwrap());
        } else {
            assert!(outcome.is_err());
            assert_eq!(h.local.counts.sign.get(), 0);
        }
    }
    let h = Harness::new(None, true, false, false, false);
    let mut a = h.architect(&h.a);
    let t = h.task(&mut a, &h.a, 1);
    let offers = a.discover(&t.key.domain, &t).unwrap();
    let chosen = offers[1].clone();
    // Same registry, selected report replaced; first plan is still available.
    {
        let mut nodes = h.local.nodes.borrow_mut();
        nodes
            .get_mut(&chosen.placement.worker)
            .unwrap()
            .snapshot
            .seq += 1;
    }
    h.local.refresh(chosen.placement.worker);
    assert!(a.submit(&t.key.domain, &t, &chosen).is_err());
    assert_eq!(h.local.counts.sign.get(), 0);
    let offers = a.discover(&t.key.domain, &t).unwrap();
    let chosen = offers[1].clone();
    h.renew_registry(NOW + 1, |r| {
        let w = r.workers.get_mut(&chosen.placement.worker).unwrap();
        w.provider_policy.generation += 1;
        w.provider_policy.rules = List(vec![]);
        let pd = digest(&w.provider_policy).unwrap();
        for e in &mut w.executors {
            e.policy_digest = pd;
        }
    });
    for worker in [offers[0].placement.worker, chosen.placement.worker] {
        h.local
            .nodes
            .borrow_mut()
            .get_mut(&worker)
            .unwrap()
            .snapshot
            .seq += 1;
        h.local.refresh(worker);
    }
    let offers = a.discover(&t.key.domain, &t).unwrap();
    assert_eq!(offers.len(), 1);
    assert!(a.submit(&t.key.domain, &t, &chosen).is_err());
    assert_eq!(h.local.counts.sign.get(), 0);
    dispatched(a.submit(&t.key.domain, &t, &offers[0]).unwrap());
}

// Synthetic independent Node authority: actual Grid effect gate is used, but
// these in-memory observations/mediations are not production custody evidence.
struct NodeEffectState {
    phase: DataPhase,
    accepted: Option<u64>,
    deny: bool,
    mediated: usize,
    peer_override: Option<grid::SessionHandle>,
}
struct DataGate {
    local: LocalGrid,
    state: Rc<RefCell<NodeEffectState>>,
    provider: Rc<RefCell<FixtureProvider>>,
}
struct Gate<'a> {
    request: &'a DataRequest<'a>,
    scope: grid::EffectScope,
    checkpoint: grid::ReadCheckpoint,
    policy: DomainPolicy,
    watermark: u64,
    now: u64,
    state: Rc<RefCell<NodeEffectState>>,
}
impl Gate<'_> {
    fn verify(
        &self,
        scope: &grid::EffectScope,
        records: &grid::EffectRecords<'_>,
    ) -> grid::Result<()> {
        let r = self.request;
        let o = &records.original;
        let credential_matches = match (&scope.action, &records.credential) {
            (
                grid::EffectAction::Issue(b, h)
                | grid::EffectAction::Read(b, h)
                | grid::EffectAction::Stage(b, h),
                grid::EffectCredential::Data(t, target),
            ) => b == &t.body && *h == digest(*t)? && *target == r.target,
            (grid::EffectAction::Publish(b, h), grid::EffectCredential::Result(t, target)) => {
                b == &t.body && *h == digest(*t)? && *target == r.target
            }
            _ => false,
        };
        if self.state.borrow().deny
            || scope != &self.scope
            || !credential_matches
            || o.task != r.task
            || o.grant != r.owner
            || o.admission != r.admission
            || o.hold != r.hold
            || o.confirm_request != r.confirm_request
            || o.confirmation != Some(r.confirmation)
            || o.intent != Some(r.intent)
            || o.start != Some(r.start)
            || o.barrier != r.barrier
            || records.current_policy != &self.policy
            || records.registry_revision != self.checkpoint.registry_revision
            || records.confirmed_through_ms != self.watermark
            || digest(&records.selection.offer)? != r.admission.body.offer_digest
        {
            return Err(grid::Error::Unauthorized);
        }
        Ok(())
    }
}
impl grid::EffectAccess for Gate<'_> {
    fn revalidate(
        &mut self,
        scope: &grid::EffectScope,
        records: &grid::EffectRecords<'_>,
        checkpoint: &grid::ReadCheckpoint,
    ) -> grid::Result<grid::EffectObservation> {
        self.verify(scope, records)?;
        if checkpoint != &self.checkpoint {
            return Err(grid::Error::Unauthorized);
        }
        let s = self.state.borrow();
        Ok(grid::EffectObservation {
            time: grid::ReadTime {
                observed_ms: self.now,
                expires_ms: self.now + 50,
            },
            phase: s.phase,
            first_effect_accepted_ms: s.accepted,
            current_scope_horizon_ms: self.now + 1000,
        })
    }
    fn mediate(
        &mut self,
        scope: &grid::EffectScope,
        records: &grid::EffectRecords<'_>,
        effect: &mut dyn FnMut() -> grid::Result<()>,
    ) -> grid::Result<()> {
        self.verify(scope, records)?;
        effect()?;
        let mut s = self.state.borrow_mut();
        s.mediated += 1;
        if s.phase == DataPhase::FirstEffectRead {
            s.phase = DataPhase::Active;
            s.accepted = Some(self.now);
        }
        Ok(())
    }
}
impl grid::EffectAuthority for Gate<'_> {
    fn with_effect(
        &mut self,
        scope: &grid::EffectScope,
        records: &grid::EffectRecords<'_>,
        op: impl FnOnce(&mut dyn grid::EffectAccess) -> grid::Result<()>,
    ) -> grid::Result<()> {
        self.verify(scope, records)?;
        op(self)
    }
}
#[derive(Default)]
struct FixtureProvider {
    reads: usize,
    stages: usize,
    publications: usize,
    staged: Option<(LeaseCorrelation, PayloadRef, Digest)>,
    corrupt: bool,
}
impl grid::LocalDataProvider for FixtureProvider {
    fn read(&mut self, e: grid::LocalDataEffect<'_>, max: usize) -> grid::Result<Vec<u8>> {
        assert_eq!(e.target.access, DataAccess::Read);
        assert_eq!(e.payload.content, sha(INPUT));
        assert_eq!(max, INPUT.len());
        assert!(e.deadline_ms > 0);
        self.reads += 1;
        Ok(if self.corrupt {
            b"corrupt".to_vec()
        } else {
            INPUT.to_vec()
        })
    }
    fn stage(&mut self, e: grid::LocalDataEffect<'_>, bytes: &[u8]) -> grid::Result<()> {
        assert_eq!(e.phase, DataPhase::Active);
        assert_eq!(bytes, OUTPUT);
        assert_eq!(e.payload.content, sha(bytes));
        self.stages += 1;
        self.staged = Some((e.correlation.clone(), e.payload.clone(), sha(bytes)));
        Ok(())
    }
    fn publish(
        &mut self,
        c: &SignedResultCommit,
        _: &DataTarget,
        _: u64,
        _: u64,
    ) -> grid::Result<()> {
        if self.staged.as_ref()
            != Some(&(
                c.body.correlation.clone(),
                c.body.payload.clone(),
                c.body.staged_digest,
            ))
        {
            return Err(grid::Error::Unauthorized);
        }
        self.publications += 1;
        Ok(())
    }
}
impl DataGate {
    fn gate<'a>(&self, r: &'a DataRequest<'a>, action: grid::EffectAction) -> Result<Gate<'a>> {
        let registry = self.local.registry.borrow();
        Ok(Gate {
            request: r,
            scope: grid::EffectScope {
                correlation: LeaseCorrelation::from_hold(r.hold)?,
                owner_session: r.owner.body.session,
                semantic_digest: r.task.semantic_digest()?,
                intent_digest: digest(r.intent)?,
                start_evidence_digest: r.barrier.map(digest).transpose()?,
                action,
            },
            checkpoint: self.local.checkpoint(),
            policy: registry.policies[&r.task.key.domain].clone(),
            watermark: registry.confirmed_through_ms,
            now: self.local.clock.0.get(),
            state: self.state.clone(),
        })
    }
    fn handle(&self, r: &DataRequest<'_>) -> grid::SessionHandle {
        if let Some(handle) = &self.state.borrow().peer_override {
            return handle.clone();
        }
        self.local.nodes.borrow()[&r.hold.placement.worker]
            .handle
            .clone()
            .unwrap()
    }
}
fn effect_request<'a>(
    r: &'a DataRequest<'a>,
    handle: &'a grid::SessionHandle,
) -> grid::LiveEffectRequest<'a> {
    grid::LiveEffectRequest {
        handle,
        task: r.task,
        grant: r.owner,
        admission: r.admission,
        hold: r.hold,
        intent: r.intent,
    }
}
impl LiveDataGate for DataGate {
    fn issue(&mut self, r: &DataRequest<'_>, t: &SignedDataTicket) -> Result<SignedDataTicket> {
        let mut gate = self.gate(r, grid::EffectAction::Issue(t.body.clone(), digest(t)?))?;
        let handle = self.handle(r);
        self.local
            .g
            .borrow_mut()
            .issue_local_ticket(
                &effect_request(r, &handle),
                t,
                DATA,
                t.body.access,
                r.target,
                &t.body.payload,
                &mut gate,
            )
            .map_err(map)
    }
    fn read(&mut self, r: &DataRequest<'_>, t: &SignedDataTicket, max: usize) -> Result<Vec<u8>> {
        if t.body.payload.bytes > max as u64 {
            return Err(Error::Limit);
        }
        let mut gate = self.gate(r, grid::EffectAction::Read(t.body.clone(), digest(t)?))?;
        let handle = self.handle(r);
        self.local
            .g
            .borrow_mut()
            .read_local(
                &effect_request(r, &handle),
                t,
                DATA,
                r.target,
                &t.body.payload,
                &mut gate,
                &mut *self.provider.borrow_mut(),
            )
            .map_err(map)
    }
    fn stage(&mut self, r: &DataRequest<'_>, t: &SignedDataTicket, bytes: &[u8]) -> Result<()> {
        let mut gate = self.gate(r, grid::EffectAction::Stage(t.body.clone(), digest(t)?))?;
        let handle = self.handle(r);
        self.local
            .g
            .borrow_mut()
            .stage_local(
                &effect_request(r, &handle),
                t,
                DATA,
                r.target,
                &t.body.payload,
                bytes,
                &mut gate,
                &mut *self.provider.borrow_mut(),
            )
            .map_err(map)
    }
    fn publish(&mut self, r: &DataRequest<'_>, t: &SignedResultCommit) -> Result<()> {
        let mut gate = self.gate(r, grid::EffectAction::Publish(t.body.clone(), digest(t)?))?;
        let handle = self.handle(r);
        self.local
            .g
            .borrow_mut()
            .publish_local(
                &effect_request(r, &handle),
                t,
                DATA,
                r.target,
                &mut gate,
                &mut *self.provider.borrow_mut(),
            )
            .map_err(map)
    }
}
fn data_request<'a>(c: &'a Captured, target: &'a DataTarget) -> DataRequest<'a> {
    let h = &c.history;
    DataRequest {
        task: &h.task,
        owner: &c.grant,
        admission: &h.admission,
        hold: &h.hold,
        confirm_request: &h.confirm_request,
        confirmation: &h.confirmation.as_ref().unwrap().response,
        intent: h.intent.as_ref().unwrap(),
        start: h.start.as_ref().unwrap(),
        barrier: h.barrier.as_ref(),
        target,
    }
}
fn data_context(r: &DataRequest<'_>, purpose: Purpose, now: u64) -> CredentialContext {
    let mut c = context(&r.task.key.domain.0 .0, purpose, Audience::DataPlane);
    c.validity = Validity {
        issued_ms: now,
        expires_ms: now + 400,
    };
    c
}
fn ticket(
    r: &DataRequest<'_>,
    id: u8,
    phase: DataPhase,
    p: PayloadRef,
    now: u64,
) -> SignedDataTicket {
    let body = DataTicket {
        context: data_context(
            r,
            if r.target.access == DataAccess::Read {
                Purpose::DataAccess
            } else {
                Purpose::StageWrite
            },
            now,
        ),
        ticket: TicketId([id; 16]),
        correlation: LeaseCorrelation::from_hold(r.hold).unwrap(),
        confirmation_digest: r.intent.confirmation_digest,
        intent_digest: digest(r.intent).unwrap(),
        start_evidence_digest: r.barrier.map(|b| digest(b).unwrap()),
        phase,
        max_execution_ms: r.intent.max_execution_ms,
        access: r.target.access,
        target: digest(r.target).unwrap(),
        limit_bytes: 64,
        payload: p,
    };
    SignedDataTicket {
        signature: signature(&body),
        body,
    }
}
fn publication(r: &DataRequest<'_>, id: u8, p: PayloadRef, now: u64) -> SignedResultCommit {
    let body = ResultCommit {
        context: data_context(r, Purpose::ResultPublication, now),
        commit: TicketId([id; 16]),
        correlation: LeaseCorrelation::from_hold(r.hold).unwrap(),
        confirmation_digest: r.intent.confirmation_digest,
        intent_digest: digest(r.intent).unwrap(),
        start_evidence_digest: digest(r.barrier.unwrap()).unwrap(),
        target: digest(r.target).unwrap(),
        staged_digest: p.content,
        payload: p,
    };
    SignedResultCommit {
        signature: signature(&body),
        body,
    }
}
fn data_fixture(
    h: &Harness,
) -> (
    DataPlane<DataGate>,
    Rc<RefCell<NodeEffectState>>,
    Rc<RefCell<FixtureProvider>>,
) {
    let mut a = h.architect(&h.a);
    let t = h.task(&mut a, &h.a, 1);
    let offer = a.discover(&t.key.domain, &t).unwrap()[0].clone();
    dispatched(a.submit(&t.key.domain, &t, &offer).unwrap());
    let state = Rc::new(RefCell::new(NodeEffectState {
        phase: DataPhase::PreBarrierRead,
        accepted: None,
        deny: false,
        mediated: 0,
        peer_override: None,
    }));
    let provider = Rc::new(RefCell::new(FixtureProvider::default()));
    let plane = DataPlane::new(
        DATA,
        MAX_BUFFERED_BYTES,
        DataGate {
            local: h.local.clone(),
            state: state.clone(),
            provider: provider.clone(),
        },
    )
    .unwrap();
    (plane, state, provider)
}
#[test]
fn data_plane_scope_direction_freshness_digest_and_no_live_grid_bypass() {
    let h = Harness::new(Some(2000), false, false, true, false);
    let (mut plane, state, provider) = data_fixture(&h);
    let pre = h.local.capture();
    let r = data_request(&pre, &h.a.read_target);
    let input = payload(&h.a, false, INPUT);
    let t = ticket(&r, 1, DataPhase::PreBarrierRead, input.clone(), NOW);
    assert!(plane.read(&r, &t).is_err());
    assert_eq!(provider.borrow().reads, 0);
    let mut bad = t.clone();
    bad.signature = sign_bad(&bad.body);
    assert!(plane.issue(&r, &bad).is_err());
    let mut bad = t.clone();
    bad.body.target = d(99);
    bad.signature = signature(&bad.body);
    assert!(plane.issue(&r, &bad).is_err());
    let mut bad = t.clone();
    bad.body.correlation.fence += 1;
    bad.signature = signature(&bad.body);
    assert!(plane.issue(&r, &bad).is_err());
    let mut bad = t.clone();
    bad.body.context.audience_id = ServiceId([99; 16]);
    bad.signature = signature(&bad.body);
    assert!(plane.issue(&r, &bad).is_err());
    let mut bad = t.clone();
    bad.body.payload = payload(&h.a, false, b"foreign");
    bad.signature = signature(&bad.body);
    assert!(plane.issue(&r, &bad).is_err());
    let mut corrupt = pre.clone();
    corrupt.history.hold.recovery_commitment = d(99);
    assert!(plane
        .issue(&data_request(&corrupt, &h.a.read_target), &t)
        .is_err());
    state.borrow_mut().deny = true;
    assert!(plane.issue(&r, &t).is_err());
    state.borrow_mut().deny = false;
    assert_eq!(plane.issue(&r, &t).unwrap(), t);
    assert!(plane.issue(&r, &t).is_err());
    assert_eq!(plane.read(&r, &t).unwrap(), INPUT);
    assert!(plane.read(&r, &t).is_err());
    assert_eq!(provider.borrow().reads, 1);
    h.local.record_barrier(true);
    state.borrow_mut().phase = DataPhase::FirstEffectRead;
    let active = h.local.capture();
    let rr = data_request(&active, &h.a.read_target);
    let sr = data_request(&active, &h.a.stage_target);
    let pr = data_request(
        &active,
        active
            .history
            .task
            .requirement
            .result_target
            .as_ref()
            .unwrap(),
    );
    let out = payload(&h.a, true, OUTPUT);
    let first = ticket(&rr, 2, DataPhase::FirstEffectRead, input, NOW);
    let stage = ticket(&sr, 3, DataPhase::Active, out.clone(), NOW);
    let commit = publication(&pr, 40, out.clone(), NOW);
    assert!(plane.read(&r, &t).is_err());
    assert!(plane.issue(&sr, &stage).is_err());
    assert!(plane.publish(&pr, &commit).is_err());
    assert_eq!(plane.issue(&rr, &first).unwrap(), first);
    assert_eq!(plane.read(&rr, &first).unwrap(), INPUT);
    assert_eq!(state.borrow().phase, DataPhase::Active);
    assert!(plane.read(&rr, &first).is_err());
    let mut foreign_target = h.a.stage_target.clone();
    foreign_target.scope_descriptor = d(99);
    let wrong_stage = data_request(&active, &foreign_target);
    let wrong = ticket(&wrong_stage, 30, DataPhase::Active, out.clone(), NOW);
    assert!(plane.issue(&wrong_stage, &wrong).is_err());
    state.borrow_mut().deny = true;
    assert!(plane.issue(&sr, &stage).is_err());
    state.borrow_mut().deny = false;
    assert!(plane.stage(&sr, &stage, OUTPUT).is_err());
    assert_eq!(plane.issue(&sr, &stage).unwrap(), stage);
    state.borrow_mut().deny = true;
    assert!(plane.stage(&sr, &stage, OUTPUT).is_err());
    state.borrow_mut().deny = false;
    assert!(plane.stage(&sr, &stage, b"wrong!").is_err());
    assert_eq!(provider.borrow().stages, 0);
    plane.stage(&sr, &stage, OUTPUT).unwrap();
    assert!(plane.stage(&sr, &stage, OUTPUT).is_err());
    let mut wrong_commit = commit.clone();
    wrong_commit.body.target = digest(&h.a.stage_target).unwrap();
    wrong_commit.signature = signature(&wrong_commit.body);
    assert!(plane.publish(&pr, &wrong_commit).is_err());
    assert!(plane.publish(&sr, &commit).is_err());
    plane.publish(&pr, &commit).unwrap();
    assert!(plane.publish(&pr, &commit).is_err());
    assert_eq!(provider.borrow().publications, 1);
    // Signed per-ticket limits are also cumulative for this invocation/target.
    for id in 4..13 {
        let next = ticket(&sr, id, DataPhase::Active, out.clone(), NOW);
        plane.issue(&sr, &next).unwrap();
        plane.stage(&sr, &next, OUTPUT).unwrap();
    }
    let over = ticket(&sr, 13, DataPhase::Active, out, NOW);
    plane.issue(&sr, &over).unwrap();
    assert!(plane.stage(&sr, &over, OUTPUT).is_err());
    assert_eq!(provider.borrow().stages, 10);
    assert_eq!(state.borrow().mediated, 13);
    assert_eq!(h.local.counts.dispatch.get(), 1);
}
#[test]
fn pre_effect_peer_connection_and_ticket_expiry_deny_without_disclosure() {
    let h = Harness::new(None, true, false, true, false);
    // Obtain real previous connection handles before admitting anything.
    // A report refresh alone deliberately preserves the connection.
    let old: BTreeMap<_, _> = h
        .local
        .nodes
        .borrow()
        .iter()
        .map(|(id, node)| (*id, node.handle.clone().unwrap()))
        .collect();
    for (worker, handle) in &old {
        h.local.g.borrow_mut().disconnect(handle).unwrap();
        h.local
            .nodes
            .borrow_mut()
            .get_mut(worker)
            .unwrap()
            .snapshot
            .seq += 1;
        h.local.refresh(*worker);
    }
    let (mut plane, state, provider) = data_fixture(&h);
    let c = h.local.capture();
    let r = data_request(&c, &h.a.read_target);
    let t = ticket(
        &r,
        1,
        DataPhase::PreBarrierRead,
        payload(&h.a, false, INPUT),
        NOW,
    );
    let worker = r.hold.placement.worker;
    let other = h
        .local
        .nodes
        .borrow()
        .iter()
        .find(|(id, _)| **id != worker)
        .unwrap()
        .1
        .handle
        .clone()
        .unwrap();
    state.borrow_mut().peer_override = Some(other);
    assert!(plane.issue(&r, &t).is_err());
    let current = h.local.nodes.borrow()[&worker].handle.clone().unwrap();
    assert_ne!(old[&worker].connection(), current.connection());
    state.borrow_mut().peer_override = Some(old[&worker].clone());
    assert!(plane.issue(&r, &t).is_err());
    state.borrow_mut().peer_override = None;
    plane.issue(&r, &t).unwrap();
    advance(&h.local.clock, t.body.context.validity.expires_ms);
    assert!(plane.read(&r, &t).is_err());
    assert_eq!(provider.borrow().reads, 0);
    assert_eq!(state.borrow().mediated, 0);
}
#[test]
fn active_data_after_start_window_and_long_runtime_optional_cap() {
    for cap in [None, Some(48 * 60 * 60 * 1000)] {
        let h = Harness::new(cap, false, false, true, false);
        let (mut plane, state, provider) = data_fixture(&h);
        h.local.record_barrier(true);
        state.borrow_mut().phase = DataPhase::FirstEffectRead;
        let c = h.local.capture();
        let r = data_request(&c, &h.a.read_target);
        let input = payload(&h.a, false, INPUT);
        let first = ticket(&r, 1, DataPhase::FirstEffectRead, input.clone(), NOW);
        plane.issue(&r, &first).unwrap();
        assert_eq!(plane.read(&r, &first).unwrap(), INPUT);
        let later = NOW + 24 * 60 * 60 * 1000;
        h.renew_registry(later, |_| {});
        assert!(later > r.intent.dispatch_deadline_ms);
        assert!(plane.read(&r, &first).is_err());
        let fresh = ticket(&r, 2, DataPhase::Active, input.clone(), later);
        plane.issue(&r, &fresh).unwrap();
        assert_eq!(plane.read(&r, &fresh).unwrap(), INPUT);
        let next = ticket(&r, 3, DataPhase::Active, input, later);
        if let Some(duration) = cap {
            let at_cap = NOW + duration;
            h.renew_registry(at_cap, |_| {});
            let mut expired = next.clone();
            expired.body.context.validity = Validity {
                issued_ms: at_cap,
                expires_ms: at_cap + 400,
            };
            expired.signature = signature(&expired.body);
            assert!(plane.issue(&r, &expired).is_err());
        } else {
            h.local.revoked.0.store(1, Ordering::SeqCst);
            assert!(plane.issue(&r, &next).is_err());
        }
        assert_eq!(provider.borrow().reads, 2);
        assert_eq!(h.local.counts.dispatch.get(), 1);
    }
}
#[test]
fn corrupt_data_is_not_disclosed_or_replayed() {
    let h = Harness::new(None, false, false, true, false);
    let (mut plane, _, provider) = data_fixture(&h);
    let c = h.local.capture();
    let r = data_request(&c, &h.a.read_target);
    let t = ticket(
        &r,
        1,
        DataPhase::PreBarrierRead,
        payload(&h.a, false, INPUT),
        NOW,
    );
    plane.issue(&r, &t).unwrap();
    provider.borrow_mut().corrupt = true;
    assert!(plane.read(&r, &t).is_err());
    assert!(plane.read(&r, &t).is_err());
    assert_eq!(provider.borrow().reads, 1);
}
