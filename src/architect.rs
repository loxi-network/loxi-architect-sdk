use crate::{Error, Result};
use loxi_core::*;
use std::collections::BTreeSet;

pub const MAX_PROFILES: usize = 1024;
pub const MAX_MISSION_TASKS: usize = 64;

/// Trusted host snapshot, never constructed from a client request. The host
/// authenticates provenance/completeness, applies revocations and guarantees
/// non-regressive time and policy generations. Core validates its structure.
#[derive(Clone)]
pub struct DomainRegistry {
    pub grid: ServiceId,
    pub policy: DomainPolicy,
    pub profiles: Vec<ProfileIdentity>,
    pub now_ms: u64,
    pub confirmed_through_ms: u64,
    pub revocation: RevocationFreshness,
}
impl DomainRegistry {
    pub fn validate(&self) -> Result<()> {
        self.policy.validate()?;
        self.revocation
            .deadline(self.confirmed_through_ms, self.now_ms)?;
        if self.grid.0 == [0; 16] || self.profiles.len() > MAX_PROFILES {
            return Err(Error::Limit);
        }
        let mut identities = BTreeSet::new();
        for p in &self.profiles {
            p.validate()?;
            if !self.policy.profile_schemas.0.contains(&p.schema)
                || !p
                    .capabilities
                    .0
                    .iter()
                    .all(|c| self.policy.capabilities.0.contains(c))
                || !identities.insert(p.reference()?.identity)
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
    fn profile(&self, reference: &ProfileRef) -> Result<&ProfileIdentity> {
        self.profiles
            .iter()
            .find(|p| p.reference().is_ok_and(|r| r == *reference))
            .ok_or(Error::Unavailable)
    }
    fn task(&self, task: &TaskRequest) -> Result<()> {
        self.validate()?;
        self.policy
            .permits_task(task, self.profile(&task.requirement.profile)?)?;
        if task.requirement.policy.payment != PaymentPolicy::FreeOnly {
            return Err(Error::Unsupported);
        }
        task.requirement.window.live(self.now_ms, 0)?;
        Ok(())
    }
    fn context(
        &self,
        c: &CredentialContext,
        purpose: Purpose,
        audience: Audience,
        audience_id: ServiceId,
    ) -> Result<()> {
        self.policy.permits_credential(c)?;
        c.validity
            .live(self.now_ms, self.policy.freshness.issuance_skew_ms)?;
        if c.purpose != purpose || c.audience != audience || c.audience_id != audience_id {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
/// Returned ONLY by trusted host authentication. The SDK derives task owner
/// from this, not from a user-provided IdempotencyKey or self-declared owner.
#[derive(Clone)]
pub struct OwnerIdentity {
    pub owner: Owner,
    pub session: Digest,
    pub expires_ms: u64,
}
/// The integrator supplies real authentication, current domain registration,
/// consent and signing. No private key, bearer or fallback secret in SDK.
/// Each method is a trusted code boundary, not a network deserializer.
/// Signing methods must independently revalidate authority/owner, session,
/// policy, purpose and authorization against current revocation and time.
/// Admission signing is ONLY for the authenticated Grid's exact proposal.
/// Owner-grant IDs must be unique for the stable issuer across all domains,
/// keys, sessions and process incarnations; the Grid consumes them durably.
pub trait DomainAuthority {
    type Credential;
    fn registry(&mut self) -> Result<DomainRegistry>;
    fn authenticate(&mut self, credential: &Self::Credential) -> Result<OwnerIdentity>;
    fn issue_owner_grant(
        &mut self,
        credential: &Self::Credential,
        identity: &OwnerIdentity,
        task: &TaskRequest,
    ) -> Result<SignedOwnerGrant>;
    fn admission_context(
        &mut self,
        credential: &Self::Credential,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<CredentialContext>;
    fn sign_admission(
        &mut self,
        credential: &Self::Credential,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        exact: &Admission,
    ) -> Result<SignedAdmission>;
}
/// Trusted authenticated Grid channel. All calls must be bound to the configured
/// Grid service identity. Receiver performs full live Core auth/binding and
/// durable fencing; SDK checks returned correlations, not physical evidence.
/// Errors after possible mutation MUST be Uncertain; never retry in adapter.
pub trait GridTransport {
    fn service(&self) -> ServiceId;
    fn catalogue(&mut self, task: &TaskRequest, grant: &SignedOwnerGrant) -> Result<Vec<Offer>>;
    fn propose(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        context: CredentialContext,
    ) -> Result<Admission>;
    fn entry(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<Option<JournalEntry>>;
    fn consume_existing(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<AdmissionOutcome>;
    fn admit(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        admission: &SignedAdmission,
    ) -> Result<AdmissionOutcome>;
    fn dispatch_once(&mut self, task: &TaskRequest, grant: &SignedOwnerGrant) -> Result<()>;
    fn cancel(&mut self, task: &TaskRequest, grant: &SignedOwnerGrant) -> Result<()>;
}
/// No credential or permit is returned to application code. Uncertain means
/// query status using the SAME request; never infer release or retry dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Submission {
    Dispatched(LeaseCorrelation),
    Existing,
    Conflict,
    CredentialReplay,
    Denied,
    Uncertain(Option<LeaseCorrelation>),
}
pub struct Architect<H, T> {
    host: H,
    transport: T,
    domain: Name,
    grid: ServiceId,
    authority: AuthorityId,
    generation: u64,
    policy_digest: Digest,
    last_now: u64,
    watermark: u64,
    blocked_until: Option<u64>,
}
impl<H: DomainAuthority, T: GridTransport> Architect<H, T> {
    pub fn new(mut host: H, transport: T) -> Result<Self> {
        let v = host.registry()?;
        v.validate()?;
        if v.grid != transport.service() {
            return Err(Error::Unauthorized);
        }
        let policy_digest = digest(&v.policy)?;
        Ok(Self {
            domain: v.policy.domain,
            grid: v.grid,
            authority: v.policy.authority,
            generation: v.policy.generation,
            policy_digest,
            last_now: v.now_ms,
            watermark: v.confirmed_through_ms,
            blocked_until: None,
            host,
            transport,
        })
    }
    fn close_view(&mut self, seen: u64) {
        self.last_now = self.last_now.max(seen);
        self.blocked_until = Some(
            self.last_now
                .max(self.watermark.saturating_add(1))
                .max(self.blocked_until.unwrap_or(0)),
        );
    }
    fn view(&mut self) -> Result<DomainRegistry> {
        let v = match self.host.registry() {
            Ok(v) => v,
            Err(e) => {
                self.close_view(self.last_now);
                return Err(e);
            }
        };
        if let Err(e) = v.validate() {
            self.close_view(v.now_ms);
            return Err(e);
        }
        if v.grid != self.grid
            || v.policy.domain != self.domain
            || v.policy.authority != self.authority
            || self.transport.service() != self.grid
        {
            self.close_view(v.now_ms);
            return Err(Error::Unauthorized);
        }
        let policy_digest = digest(&v.policy)?;
        if v.now_ms < self.last_now
            || v.confirmed_through_ms < self.watermark
            || v.policy.generation < self.generation
            || (v.policy.generation == self.generation && policy_digest != self.policy_digest)
            || self
                .blocked_until
                .is_some_and(|floor| v.confirmed_through_ms < floor)
        {
            self.close_view(v.now_ms);
            return Err(Error::Stale);
        }
        self.last_now = v.now_ms;
        self.watermark = v.confirmed_through_ms;
        self.generation = v.policy.generation;
        self.policy_digest = policy_digest;
        self.blocked_until = None;
        Ok(v)
    }
    fn identity(
        &mut self,
        credential: &H::Credential,
        v: &DomainRegistry,
    ) -> Result<OwnerIdentity> {
        let identity = self.host.authenticate(credential)?;
        identity.owner.validate()?;
        if identity.owner.authority != v.policy.authority || identity.expires_ms <= v.now_ms {
            return Err(Error::Unauthorized);
        }
        Ok(identity)
    }
    /// Caller selects exact profile, immutable requirement and stable request ID.
    /// No fallback, generated replacement IDs, or changes to the requirement.
    pub fn prepare(
        &mut self,
        credential: &H::Credential,
        request: RequestId,
        requirement: Requirement,
    ) -> Result<TaskRequest> {
        let v = self.view()?;
        let identity = self.identity(credential, &v)?;
        let task = TaskRequest {
            key: IdempotencyKey {
                domain: self.domain.clone(),
                owner: identity.owner,
                request,
            },
            requirement,
        };
        v.task(&task)?;
        Ok(task)
    }
    fn grant(
        &mut self,
        credential: &H::Credential,
        task: &TaskRequest,
        require_live_task: bool,
    ) -> Result<(DomainRegistry, OwnerIdentity, SignedOwnerGrant)> {
        let v = self.view()?;
        let identity = self.identity(credential, &v)?;
        task.validate()?;
        if task.key.domain != self.domain
            || task.key.owner != identity.owner
            || task.requirement.policy.payment != PaymentPolicy::FreeOnly
        {
            return Err(Error::Unauthorized);
        }
        if require_live_task {
            v.task(task)?
        }
        // Historical status/cancel/renewal need owner authentication, not a
        // currently eligible profile. Grid owns durable task state.
        let grant = self.host.issue_owner_grant(credential, &identity, task)?;
        Self::check_grant(&v, &identity, task, &grant)?;
        Ok((v, identity, grant))
    }
    fn check_grant(
        v: &DomainRegistry,
        identity: &OwnerIdentity,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<()> {
        grant.validate()?;
        let g = &grant.body;
        v.context(&g.context, Purpose::OwnerGrant, Audience::Grid, v.grid)?;
        // A session digest is not a substitute for the full authenticated
        // owner identity at each revalidation boundary.
        if identity.owner != task.key.owner
            || g.key != task.key
            || g.requirement_digest != task.semantic_digest()?
            || g.session != identity.session
            || g.context.validity.expires_ms > identity.expires_ms
        {
            return Err(Error::Correlation);
        }
        Ok(())
    }
    fn offers(
        &mut self,
        v: &DomainRegistry,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<Vec<Offer>> {
        let offers = self.transport.catalogue(task, grant)?;
        if offers.len() > 1 {
            return Err(Error::Correlation);
        }
        for offer in &offers {
            offer.validate()?;
            offer
                .validity
                .live(v.now_ms, v.policy.freshness.issuance_skew_ms)?;
            if offer.profile != task.requirement.profile
                || offer.capabilities != v.profile(&offer.profile)?.capabilities
                || !task.requirement.capability_match(&offer.capabilities)
                || offer.policy_generation != v.policy.generation
            {
                return Err(Error::Correlation);
            }
        }
        Ok(offers)
    }
    /// Exact AND query against trusted Grid. Read-only; no nonce consume,
    /// proposal, hold, dispatch or promise that resources will remain free.
    pub fn discover(
        &mut self,
        credential: &H::Credential,
        task: &TaskRequest,
    ) -> Result<Vec<Offer>> {
        let (v, _, g) = self.grant(credential, task, true)?;
        self.offers(&v, task, &g)
    }
    fn check_entry(task: &TaskRequest, e: &JournalEntry) -> Result<()> {
        if e.compare(task)? != IdempotencyDecision::Existing {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub fn status(
        &mut self,
        credential: &H::Credential,
        task: &TaskRequest,
    ) -> Result<Option<JournalEntry>> {
        let (_, _, g) = self.grant(credential, task, false)?;
        let e = self.transport.entry(task, &g)?;
        if let Some(e) = &e {
            Self::check_entry(task, e)?
        }
        Ok(e)
    }
    fn check_proposal(
        v: &DomainRegistry,
        identity: &OwnerIdentity,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        context: &CredentialContext,
        offer: &Offer,
        a: &Admission,
    ) -> Result<()> {
        a.validate()?;
        Self::check_grant(v, identity, task, grant)?;
        v.task(task)?;
        v.context(context, Purpose::Admission, Audience::Grid, v.grid)?;
        offer
            .validity
            .live(v.now_ms, v.policy.freshness.issuance_skew_ms)?;
        let latest = v.revocation.deadline(v.confirmed_through_ms, v.now_ms)?;
        if &a.context != context
            || a.key != task.key
            || a.grant != grant.body.grant
            || a.grant_digest != digest(&grant.body)?
            || a.requirement_digest != task.semantic_digest()?
            || a.profile != task.requirement.profile
            || a.capabilities != offer.capabilities
            || a.offer_digest != digest(offer)?
            || a.policy_digest != digest(&v.policy)?
            || !task.requirement.resources.satisfied_by(&a.resources)?
            || !offer.resources.satisfied_by(&a.resources)?
            || a.dispatch_deadline_ms <= v.now_ms
            || a.dispatch_deadline_ms
                > [
                    latest,
                    identity.expires_ms,
                    context.validity.expires_ms,
                    grant.body.context.validity.expires_ms,
                    offer.validity.expires_ms,
                    task.requirement.window.expires_ms,
                ]
                .into_iter()
                .min()
                .ok_or(Error::Invalid)?
        {
            return Err(Error::Correlation);
        }
        // Observation, inventory, slot and actual signatures are verified by
        // the authenticated Grid at admit/dispatch, not inferred by SDK.
        Ok(())
    }
    fn nonheld(o: AdmissionOutcome) -> Result<Submission> {
        match o {
            AdmissionOutcome::Existing => Ok(Submission::Existing),
            AdmissionOutcome::Conflict => Ok(Submission::Conflict),
            AdmissionOutcome::CredentialReplay => Ok(Submission::CredentialReplay),
            AdmissionOutcome::Denied => Ok(Submission::Denied),
            AdmissionOutcome::Held(_) => Err(Error::Uncertain),
        }
    }
    /// Explicit invocation only. Exactly one admission attempt and at most one
    /// dispatch after a NEW correlated Held. Never retries, changes profile/ID
    /// or dispatches Existing. Grid owns durable idempotency across SDK restart.
    pub fn submit(&mut self, credential: &H::Credential, task: &TaskRequest) -> Result<Submission> {
        let (v, identity, g) = self.grant(credential, task, false)?;
        match self.transport.entry(task, &g) {
            Ok(Some(e)) => {
                Self::check_entry(task, &e)?;
                return match self.transport.consume_existing(task, &g) {
                    Ok(o) => Self::nonheld(o),
                    Err(Error::Uncertain) => Ok(Submission::Uncertain(None)),
                    Err(e) => Err(e),
                };
            }
            Err(Error::Conflict) => {
                return match self.transport.consume_existing(task, &g) {
                    Ok(o) => Self::nonheld(o),
                    Err(Error::Uncertain) => Ok(Submission::Uncertain(None)),
                    Err(e) => Err(e),
                }
            }
            Ok(None) => {}
            Err(e) => return Err(e),
        }
        v.task(task)?;
        let offer = self
            .offers(&v, task, &g)?
            .into_iter()
            .next()
            .ok_or(Error::Unavailable)?;
        let context = self.host.admission_context(credential, task, &g)?;
        v.context(&context, Purpose::Admission, Audience::Grid, v.grid)?;
        let a = self.transport.propose(task, &g, context.clone())?;
        let current = self.view()?;
        let current_identity = self.identity(credential, &current)?;
        if current_identity.owner != identity.owner || current_identity.session != identity.session
        {
            return Err(Error::Unauthorized);
        }
        Self::check_proposal(&current, &current_identity, task, &g, &context, &offer, &a)?;
        let signed = self.host.sign_admission(credential, task, &g, &a)?;
        signed.validate()?;
        if signed.body != a {
            return Err(Error::Correlation);
        }
        let current = self.view()?;
        let current_identity = self.identity(credential, &current)?;
        Self::check_proposal(&current, &current_identity, task, &g, &context, &offer, &a)?;
        let hold = match self.transport.admit(task, &g, &signed) {
            Ok(AdmissionOutcome::Held(h)) => h,
            Ok(o) => return Self::nonheld(o),
            Err(Error::Uncertain) => return Ok(Submission::Uncertain(None)),
            Err(e) => return Err(e),
        };
        // Malformed success after a possible reservation is uncertainty, never
        // a reason to re-submit or release the resource.
        if hold.bind(&a).is_err() || hold.slot_state != SlotState::Held {
            return Ok(Submission::Uncertain(None));
        }
        let correlation = LeaseCorrelation::from_hold(&hold)?;
        // Gate again after the effect; never dispatch if authority changed.
        let live = self.view().and_then(|fresh| {
            let id = self.identity(credential, &fresh)?;
            Self::check_proposal(&fresh, &id, task, &g, &context, &offer, &a)
        });
        if live.is_err() {
            return Ok(Submission::Uncertain(Some(correlation)));
        }
        match self.transport.dispatch_once(task, &g) {
            Ok(()) => Ok(Submission::Dispatched(correlation)),
            Err(_) => Ok(Submission::Uncertain(Some(correlation))),
        }
    }
    /// Cancel is an authenticated request, NOT evidence of stop or settlement.
    pub fn cancel(&mut self, credential: &H::Credential, task: &TaskRequest) -> Result<()> {
        let (_, _, g) = self.grant(credential, task, false)?;
        self.transport.cancel(task, &g)
    }
    pub fn mission_status(
        &mut self,
        credential: &H::Credential,
        mission: &Mission,
    ) -> Result<Vec<Option<JournalEntry>>> {
        mission.validate()?;
        // No cross-owner or cross-domain mission aggregation.
        let v = self.view()?;
        let id = self.identity(credential, &v)?;
        if mission.owner != id.owner || mission.domain != self.domain {
            return Err(Error::Unauthorized);
        }
        mission
            .tasks
            .iter()
            .map(|task| self.status(credential, task))
            .collect()
    }
    /// Authenticated read of a settlement and result digest, if the transport
    /// implements an authoritative owner-scoped query. The approved Grid has
    /// no such query; do not synthesize this from JournalEntry.state.
    pub fn settlement(
        &mut self,
        credential: &H::Credential,
        task: &TaskRequest,
        expected: &LeaseCorrelation,
    ) -> Result<Option<SettlementView>>
    where
        T: SettlementTransport,
    {
        let (_, _, g) = self.grant(credential, task, false)?;
        expected.validate()?;
        if expected.key != task.key || expected.grid != self.grid {
            return Err(Error::Correlation);
        }
        let Some(e) = self.transport.entry(task, &g)? else {
            // A known correlation must not be treated as a nonexistent task.
            return Err(Error::Uncertain);
        };
        Self::check_entry(task, &e)?;
        if e.lease != Some(expected.lease) {
            return Err(Error::Correlation);
        }
        let Some(s) = self.transport.settlement(task, &g, expected)? else {
            if matches!(
                e.state,
                TaskState::Completed
                    | TaskState::Partial
                    | TaskState::Failed
                    | TaskState::Cancelled
            ) {
                return Err(Error::Uncertain);
            }
            return Ok(None);
        };
        s.receipt.matches_proof(&s.proof)?;
        if s.proof.correlation() != expected {
            return Err(Error::Correlation);
        }
        let (state, result_digest) = match &s.proof {
            ReleaseProof::Ack(a) => (
                match a.terminal {
                    TerminalState::Completed => TaskState::Completed,
                    TerminalState::Partial => TaskState::Partial,
                    TerminalState::Failed => TaskState::Failed,
                    TerminalState::Cancelled => TaskState::Cancelled,
                },
                a.result,
            ),
            ReleaseProof::Recovery(_) => (TaskState::Unknown, None),
            ReleaseProof::NeverDispatched(_) => (TaskState::Cancelled, None),
        };
        if e.state != state {
            return Err(Error::Correlation);
        }
        Ok(Some(SettlementView {
            receipt: s.receipt,
            result_digest,
        }))
    }
}
/// Host must query authenticated authoritative settlement evidence for this
/// owner, exact request and correlation; no caller-supplied proof as a read.
pub trait SettlementTransport: GridTransport {
    fn settlement(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        expected: &LeaseCorrelation,
    ) -> Result<Option<SettlementEvidence>>;
}
pub struct SettlementEvidence {
    pub proof: ReleaseProof,
    pub receipt: SettlementReceipt,
}
pub struct SettlementView {
    pub receipt: SettlementReceipt,
    /// Opaque Core result digest, not payload bytes or publication permission.
    pub result_digest: Option<Digest>,
}
/// Local grouping only, not an execution graph, free-text status, or wire DTO.
pub struct Mission {
    pub id: RequestId,
    domain: Name,
    owner: Owner,
    tasks: Vec<TaskRequest>,
}
impl Mission {
    pub fn new(id: RequestId, tasks: Vec<TaskRequest>) -> Result<Self> {
        let first = tasks.first().ok_or(Error::Invalid)?;
        let m = Self {
            id,
            domain: first.key.domain.clone(),
            owner: first.key.owner.clone(),
            tasks,
        };
        m.validate()?;
        Ok(m)
    }
    fn validate(&self) -> Result<()> {
        if self.id.0 == [0; 16] || self.tasks.is_empty() || self.tasks.len() > MAX_MISSION_TASKS {
            return Err(Error::Limit);
        }
        let mut seen = BTreeSet::new();
        for task in &self.tasks {
            task.validate()?;
            if task.key.domain != self.domain
                || task.key.owner != self.owner
                || !seen.insert(task.key.request)
            {
                return Err(Error::Correlation);
            }
        }
        Ok(())
    }
    pub fn tasks(&self) -> &[TaskRequest] {
        &self.tasks
    }
}
/// Recovery is independent of owner execution authorization. Trusted supervisor
/// supplies positive proof; host must authorize a fresh scoped recovery
/// credential even if original grant has expired. No recovery secret here.
pub trait RecoveryAuthority {
    fn recovery_registry(&mut self) -> Result<DomainRegistry>;
    fn authorize_recovery(&mut self, hold: &Hold) -> Result<SignedRecoveryBinding>;
}
/// Authenticated recovery channel owns custody of secret and supervisor proof;
/// implementation must validate actual evidence at Grid, never synthesize stop.
pub trait RecoveryTransport {
    fn service(&self) -> ServiceId;
    /// Obtain supervisor evidence tied to the newly authorized binding. A
    /// missing/unknown proof is an error, not permission to release.
    fn recovery_proof(
        &mut self,
        binding: &SignedRecoveryBinding,
        hold: &Hold,
    ) -> Result<Reconciliation>;
    fn reconcile(
        &mut self,
        binding: &SignedRecoveryBinding,
        proof: &Reconciliation,
    ) -> Result<SettlementReceipt>;
}
pub fn recover(
    host: &mut impl RecoveryAuthority,
    transport: &mut impl RecoveryTransport,
    hold: &Hold,
) -> Result<SettlementReceipt> {
    let v = host.recovery_registry()?;
    v.validate()?;
    if v.grid != hold.grid || transport.service() != v.grid || v.policy.domain != hold.key.domain {
        return Err(Error::Unauthorized);
    }
    let binding = host.authorize_recovery(hold)?;
    binding.validate()?;
    binding.body.bind(hold, &v.policy, v.now_ms)?;
    let proof = transport.recovery_proof(&binding, hold)?;
    proof.bind(&binding.body, hold, &v.policy, v.now_ms)?;
    let current = host.recovery_registry()?;
    current.validate()?;
    if current.grid != v.grid
        || transport.service() != v.grid
        || current.policy.domain != v.policy.domain
        || current.policy.authority != v.policy.authority
    {
        return Err(Error::Unauthorized);
    }
    if current.now_ms < v.now_ms
        || current.confirmed_through_ms < v.confirmed_through_ms
        || current.policy.generation < v.policy.generation
        || (current.policy.generation == v.policy.generation
            && digest(&current.policy)? != digest(&v.policy)?)
    {
        return Err(Error::Stale);
    }
    proof.bind(&binding.body, hold, &current.policy, current.now_ms)?;
    let receipt = transport.reconcile(&binding, &proof)?;
    receipt
        .matches_proof(&ReleaseProof::Recovery(proof))
        .map_err(|_| Error::Uncertain)?;
    Ok(receipt)
}
/// Structural validation of an authenticated Grid settlement response.
/// Does not authenticate a caller-supplied receipt or permit publication.
pub fn validate_terminal(
    hold: &Hold,
    ack: &TerminalAck,
    receipt: &SettlementReceipt,
) -> Result<Option<Digest>> {
    let proof = ReleaseProof::Ack(ack.clone());
    proof.matches_hold(hold)?;
    receipt.matches_proof(&proof)?;
    Ok(ack.result)
}
