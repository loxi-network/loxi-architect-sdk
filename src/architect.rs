use crate::{Error, Result};
use loxi_core::*;
use std::collections::BTreeSet;

#[path = "consumption.rs"]
mod consumption;
pub use consumption::*;

pub const MAX_PROFILES: usize = 1024;
pub const MAX_MISSION_TASKS: usize = 64;

/// Trusted host snapshot, never constructed from a client request. The host
/// authenticates provenance/completeness, applies revocations and guarantees
/// non-regressive time and policy generations. Core validates its structure.
#[derive(Clone)]
pub struct DomainProfile {
    pub profile: ProfileIdentity,
    pub manifest: Manifest,
}
#[derive(Clone)]
pub struct DomainRegistry {
    pub grid: ServiceId,
    pub authority_epoch: u64,
    pub registry_revision: u64,
    pub policy: DomainPolicy,
    pub profiles: Vec<DomainProfile>,
    pub now_ms: u64,
    pub confirmed_through_ms: u64,
    pub revocation: RevocationFreshness,
}
impl DomainRegistry {
    pub fn validate(&self) -> Result<()> {
        self.policy.validate()?;
        self.revocation
            .deadline(self.confirmed_through_ms, self.now_ms)?;
        if self.grid.0 == [0; 16]
            || self.authority_epoch == 0
            || self.registry_revision == 0
            || self.profiles.len() > MAX_PROFILES
        {
            return Err(Error::Limit);
        }
        let mut identities = BTreeSet::new();
        for registered in &self.profiles {
            let p = &registered.profile;
            p.bind_manifest(&registered.manifest)?;
            if !self.policy.profile_schemas.0.contains(&p.schema)
                || !self.policy.profiles.0.contains(&p.reference()?.identity)
                || !self.policy.operations.0.contains(&p.operation)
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
    fn profile(&self, reference: &ProfileRef) -> Result<&DomainProfile> {
        self.profiles
            .iter()
            .find(|p| p.profile.reference().is_ok_and(|r| r == *reference))
            .ok_or(Error::Unavailable)
    }
    fn task(&self, task: &TaskRequest) -> Result<()> {
        self.validate()?;
        let registered = self.profile(&task.requirement.profile)?;
        self.policy
            .permits_task(task, &registered.profile, &registered.manifest)?;
        if task.requirement.policy.payment != PaymentPolicy::FreeOnly {
            return Err(Error::Unsupported);
        }
        task.requirement.start_window.live(self.now_ms, 0)?;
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
/// Admission signing is ONLY for the authenticated Grid's exact proposal,
/// bound to the selected Offer preimage, not a new choice of placement.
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
        selected_offer: &Offer,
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
        selected_offer: &Offer,
    ) -> Result<Admission>;
    fn entry(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<Option<JournalEntry>>;
    fn admit(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        admission: &SignedAdmission,
    ) -> Result<AdmissionOutcome>;
    /// Exact one-shot confirmation using Grid's durable original role5.
    /// A positive outcome is not a start permit; Grid must validate a fresh
    /// physical snapshot before dispatch. No retry or synthetic confirmation.
    fn confirm_once(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<ConfirmationOutcome>;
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
    authority_epoch: u64,
    registry_revision: u64,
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
            authority_epoch: v.authority_epoch,
            registry_revision: v.registry_revision,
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
            || v.authority_epoch != self.authority_epoch
            || v.policy.domain != self.domain
            || v.policy.authority != self.authority
            || self.transport.service() != self.grid
        {
            self.close_view(v.now_ms);
            return Err(Error::Unauthorized);
        }
        let policy_digest = digest(&v.policy)?;
        if v.now_ms < self.last_now
            || v.registry_revision < self.registry_revision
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
        self.registry_revision = v.registry_revision;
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
        let v = self.view()?;
        if identity.expires_ms <= v.now_ms {
            return Err(Error::Unauthorized);
        }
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
        let (current, current_identity) =
            self.refresh_grant(credential, &identity, task, &grant, require_live_task)?;
        Ok((current, current_identity, grant))
    }
    fn refresh_grant(
        &mut self,
        credential: &H::Credential,
        expected: &OwnerIdentity,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        require_live_task: bool,
    ) -> Result<(DomainRegistry, OwnerIdentity)> {
        let v = self.view()?;
        let identity = self.identity(credential, &v)?;
        let v = self.view()?;
        if identity.owner != expected.owner || identity.session != expected.session {
            return Err(Error::Unauthorized);
        }
        Self::check_grant(&v, &identity, task, grant)?;
        if require_live_task {
            v.task(task)?;
        }
        Ok((v, identity))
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
        if identity.expires_ms <= v.now_ms
            || identity.owner != task.key.owner
            || g.key != task.key
            || g.requirement_digest != task.semantic_digest()?
            || g.session != identity.session
            || g.context.validity.expires_ms > identity.expires_ms
        {
            return Err(Error::Correlation);
        }
        Ok(())
    }
    fn check_offer(v: &DomainRegistry, task: &TaskRequest, offer: &Offer) -> Result<()> {
        offer.validate()?;
        offer.validity.live(v.now_ms, 0)?;
        let req = &task.requirement;
        let p = v.profile(&req.profile)?;
        let end = v.revocation.deadline(v.confirmed_through_ms, v.now_ms)?;
        if offer.profile != req.profile
            || offer.operation != req.operation
            || offer.duration != req.policy.duration
            || offer.continuation != req.policy.continuation
            || offer.capabilities != p.profile.capabilities
            || !req.capability_match(&offer.capabilities)
            || !offer.resources.within(&req.resources)?
            || offer.policy_generation != v.policy.generation
            || offer.placement.grid != v.grid
            || offer.placement.authority_epoch != v.authority_epoch
            || offer.placement.registry_rev != v.registry_revision
            || offer.placement.manifest_digest != p.profile.manifest_digest
            || offer.validity.expires_ms > req.start_window.expires_ms.min(end)
        {
            return Err(Error::Correlation);
        }
        Ok(())
    }
    /// Exact AND query against trusted Grid. Read-only; no nonce consume,
    /// proposal, hold, dispatch or promise that resources will remain free.
    pub fn discover(
        &mut self,
        credential: &H::Credential,
        task: &TaskRequest,
    ) -> Result<Vec<Offer>> {
        let (_, identity, g) = self.grant(credential, task, true)?;
        let offers = self.transport.catalogue(task, &g)?;
        let (v, id) = self.refresh_grant(credential, &identity, task, &g, true)?;
        let mut seen = BTreeSet::new();
        for offer in &offers {
            Self::check_offer(&v, task, offer)?;
            if !seen.insert(digest(offer)?)
                || offer.validity.expires_ms > id.expires_ms.min(g.body.context.validity.expires_ms)
            {
                return Err(Error::Correlation);
            }
        }
        Ok(offers)
    }
    fn check_entry(task: &TaskRequest, e: &JournalEntry) -> Result<()> {
        if e.compare(task)? != IdempotencyDecision::Existing {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    pub fn status(
        &mut self,
        credential: &H::Credential,
        task: &TaskRequest,
    ) -> Result<Option<JournalEntry>> {
        let (_, id, g) = self.grant(credential, task, false)?;
        let e = self.transport.entry(task, &g)?;
        self.refresh_grant(credential, &id, task, &g, false)?;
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
        Self::check_offer(v, task, offer)?;
        let latest = v.revocation.deadline(v.confirmed_through_ms, v.now_ms)?;
        if &a.context != context
            || a.key != task.key
            || a.grant != grant.body.grant
            || a.grant_digest != digest(&grant.body)?
            || a.requirement_digest != task.semantic_digest()?
            || a.profile != task.requirement.profile
            || a.operation != offer.operation
            || a.duration != offer.duration
            || a.continuation != offer.continuation
            || a.placement != offer.placement
            || a.capabilities != offer.capabilities
            || a.offer_digest != digest(offer)?
            || a.policy_digest != digest(&v.policy)?
            || !task.requirement.resources.satisfied_by(&a.resources)?
            || !offer.resources.satisfied_by(&a.resources)?
            || !v
                .profile(&a.profile)?
                .profile
                .bounds
                .satisfied_by(&a.resources)?
            || a.dispatch_deadline_ms <= v.now_ms
            || a.dispatch_deadline_ms
                > [
                    latest,
                    identity.expires_ms,
                    context.validity.expires_ms,
                    grant.body.context.validity.expires_ms,
                    offer.validity.expires_ms,
                    task.requirement.start_window.expires_ms,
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
            AdmissionOutcome::Pending(_) => Err(Error::Uncertain),
        }
    }
    /// Explicit invocation only. An exact historical read precedes any offer
    /// validation. No implicit reselection, nonce consumption or new effect
    /// on Existing; no retry after uncertain admit/confirm/dispatch.
    pub fn submit(
        &mut self,
        credential: &H::Credential,
        task: &TaskRequest,
        offer: &Offer,
    ) -> Result<Submission> {
        self.submit_checked(credential, task, offer, |_| Ok(()))
    }
    fn submit_checked(
        &mut self,
        credential: &H::Credential,
        task: &TaskRequest,
        offer: &Offer,
        mut check: impl FnMut(&mut Self) -> Result<()>,
    ) -> Result<Submission> {
        check(self)?;
        let (_, identity, g) = self.grant(credential, task, false)?;
        let entry = self.transport.entry(task, &g)?;
        let (v, _) = self.refresh_grant(credential, &identity, task, &g, false)?;
        if let Some(e) = entry {
            Self::check_entry(task, &e)?;
            return Ok(Submission::Existing);
        }
        v.task(task)?;
        Self::check_offer(&v, task, offer)?;
        let context = self.host.admission_context(credential, task, &g)?;
        let (v, _) = self.refresh_grant(credential, &identity, task, &g, true)?;
        Self::check_offer(&v, task, offer)?;
        v.context(&context, Purpose::Admission, Audience::Grid, v.grid)?;
        check(self)?;
        let a = self.transport.propose(task, &g, context.clone(), offer)?;
        let (current, current_identity) =
            self.refresh_grant(credential, &identity, task, &g, true)?;
        Self::check_proposal(&current, &current_identity, task, &g, &context, offer, &a)?;
        check(self)?;
        let signed = self.host.sign_admission(credential, task, &g, offer, &a)?;
        signed.validate()?;
        if signed.body != a {
            return Err(Error::Correlation);
        }
        let (current, current_identity) =
            self.refresh_grant(credential, &identity, task, &g, true)?;
        Self::check_proposal(&current, &current_identity, task, &g, &context, offer, &a)?;
        check(self)?;
        let hold = match self.transport.admit(task, &g, &signed) {
            Ok(AdmissionOutcome::Pending(h)) => h,
            Ok(o) => return Self::nonheld(o),
            Err(Error::Uncertain) => return Ok(Submission::Uncertain(None)),
            Err(e) => return Err(e),
        };
        // Malformed success after a possible reservation is uncertainty, never
        // a reason to re-submit or release the resource.
        if hold.bind(&a).is_err() {
            return Ok(Submission::Uncertain(None));
        }
        let correlation = LeaseCorrelation::from_hold(&hold)?;
        // Gate again after the effect; never dispatch if authority changed.
        let live = self
            .refresh_grant(credential, &identity, task, &g, true)
            .and_then(|(fresh, id)| {
                Self::check_proposal(&fresh, &id, task, &g, &context, offer, &a)
            });
        if live.is_err() {
            return Ok(Submission::Uncertain(Some(correlation)));
        }
        if check(self).is_err() {
            return Ok(Submission::Uncertain(Some(correlation)));
        }
        // NeverConfirmed is positive historical evidence, not permission to
        // release G; settlement still needs the exact authorized proof.
        if !matches!(
            self.transport.confirm_once(task, &g),
            Ok(ConfirmationOutcome::Confirmed)
        ) {
            return Ok(Submission::Uncertain(Some(correlation)));
        }
        let live = self
            .refresh_grant(credential, &identity, task, &g, true)
            .and_then(|(fresh, id)| {
                Self::check_proposal(&fresh, &id, task, &g, &context, offer, &a)
            });
        if live.is_err() {
            return Ok(Submission::Uncertain(Some(correlation)));
        }
        if check(self).is_err() {
            return Ok(Submission::Uncertain(Some(correlation)));
        }
        match self.transport.dispatch_once(task, &g) {
            Ok(()) if check(self).is_ok() => Ok(Submission::Dispatched(correlation)),
            Ok(()) => Ok(Submission::Uncertain(Some(correlation))),
            Err(_) => Ok(Submission::Uncertain(Some(correlation))),
        }
    }
    /// Cancel is an authenticated request, NOT evidence of stop or settlement.
    pub fn cancel(&mut self, credential: &H::Credential, task: &TaskRequest) -> Result<()> {
        self.cancel_checked(credential, task, |_| Ok(()))
    }
    fn cancel_checked(
        &mut self,
        credential: &H::Credential,
        task: &TaskRequest,
        mut check: impl FnMut(&mut Self) -> Result<()>,
    ) -> Result<()> {
        let (_, _, g) = self.grant(credential, task, false)?;
        check(self)?;
        let result = self.transport.cancel(task, &g);
        if check(self).is_err() {
            return Err(Error::Uncertain);
        }
        result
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
    /// Authenticated, atomic owner readback. A historical terminal state alone
    /// is never proof of release or permission to publish a result.
    pub fn settlement(
        &mut self,
        credential: &H::Credential,
        task: &TaskRequest,
        expected: &LeaseCorrelation,
    ) -> Result<Option<SettlementView>>
    where
        T: SettlementTransport,
    {
        let r = self
            .owner_readback(credential, task, Some(expected))?
            .ok_or(Error::Uncertain)?;
        Ok(r.settlement.map(|s| {
            let result_digest = match &s.proof.signed().message.body {
                ControlBody::TerminalAck(a) => a.result,
                _ => None,
            };
            SettlementView {
                receipt: s.receipt,
                result_digest,
            }
        }))
    }

    /// Single authenticated read/validation path, including lost admission ACK
    /// where the original correlation is obtained atomically from Grid.
    fn owner_readback(
        &mut self,
        credential: &H::Credential,
        task: &TaskRequest,
        expected: Option<&LeaseCorrelation>,
    ) -> Result<Option<OwnerReadback>>
    where
        T: SettlementTransport,
    {
        let (_, id, g) = self.grant(credential, task, false)?;
        let grid = self.grid;
        let authority_epoch = self.authority_epoch;
        let check = |c: &LeaseCorrelation| -> Result<()> {
            c.validate()?;
            if c.key != task.key
                || c.semantic_digest != task.semantic_digest()?
                || c.profile != task.requirement.profile
                || c.placement.grid != grid
                || c.placement.authority_epoch != authority_epoch
            {
                return Err(Error::Correlation);
            }
            Ok(())
        };
        if let Some(expected) = expected {
            check(expected)?;
        }
        let read = self.transport.read_owner(task, &g)?;
        self.refresh_grant(credential, &id, task, &g, false)?;
        let Some(r) = read else {
            return if expected.is_some() {
                Err(Error::Uncertain)
            } else {
                Ok(None)
            };
        };
        Self::check_entry(task, &r.entry)?;
        if expected.is_some_and(|c| r.correlation.as_ref() != Some(c))
            || r.entry.lease != r.correlation.as_ref().map(LeaseCorrelation::lease_key)
        {
            return Err(Error::Correlation);
        }
        if let Some(c) = &r.correlation {
            check(c)?;
        }
        let Some(s) = &r.settlement else {
            if r.correlation.is_some()
                && matches!(
                    r.entry.state,
                    TaskState::Completed
                        | TaskState::Partial
                        | TaskState::Failed
                        | TaskState::Cancelled
                )
            {
                return Err(Error::Uncertain);
            }
            return Ok(Some(r));
        };
        let expected = r.correlation.as_ref().ok_or(Error::Correlation)?;
        let receipt = checked_receipt(&s.receipt, &s.proof)?;
        if s.proof.correlation()? != expected {
            return Err(Error::Correlation);
        }
        let state = match &s.proof.signed().message.body {
            ControlBody::TerminalAck(a) => match a.terminal {
                TerminalState::Completed => TaskState::Completed,
                TerminalState::Partial => TaskState::Partial,
                TerminalState::Failed => TaskState::Failed,
                TerminalState::Cancelled => TaskState::Cancelled,
            },
            ControlBody::Reconciliation(_) => TaskState::Unknown,
            ControlBody::NoDispatchProof(_) => TaskState::Cancelled,
            _ => return Err(Error::Correlation),
        };
        if r.entry.state != state || receipt.correlation != *expected {
            return Err(Error::Correlation);
        }
        Ok(Some(r))
    }
}
/// Trusted channel to Grid's privileged, authenticated read_owner boundary.
/// Return its atomic original readback, never synthesize proof from entry.
pub trait SettlementTransport: GridTransport {
    fn read_owner(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<Option<OwnerReadback>>;
}
pub struct OwnerReadback {
    pub entry: JournalEntry,
    pub correlation: Option<LeaseCorrelation>,
    pub settlement: Option<SettlementEvidence>,
}
pub struct SettlementEvidence {
    pub proof: ReleaseProof,
    pub receipt: SignedControl,
}
pub struct SettlementView {
    pub receipt: SignedControl,
    /// Opaque Core result digest, not payload bytes or publication permission.
    pub result_digest: Option<Digest>,
}
fn checked_receipt<'a>(
    receipt: &'a SignedControl,
    proof: &ReleaseProof,
) -> Result<&'a SettlementReceipt> {
    receipt.validate()?;
    let ControlBody::SettlementReceipt(body) = &receipt.message.body else {
        return Err(Error::Correlation);
    };
    body.matches_proof(proof)?;
    Ok(body)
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
/// Exact historical confirmation; a rejection obtained via role13 must retain
/// its original signed fence request AND the binding that authorized it.
#[derive(Clone)]
pub struct HistoricalConfirmation {
    pub response: SignedControl,
    pub fence: Option<(SignedControl, SignedRecoveryBinding)>,
}
/// Original records from authenticated custody/journal/Node channels.
/// Structural checks below do not establish authenticity or physical stop.
#[derive(Clone)]
pub struct RecoveryHistory {
    pub task: TaskRequest,
    pub admission: SignedAdmission,
    pub hold: Hold,
    pub confirm_request: SignedControl,
    pub confirmation: Option<HistoricalConfirmation>,
    pub intent: Option<DispatchIntent>,
    pub start: Option<SignedControl>,
    pub barrier: Option<SignedControl>,
    /// Original signed binding used for a settlement attempt, retained as
    /// historical evidence across a lost receipt. Never a current permit.
    pub settlement_binding: Option<SignedRecoveryBinding>,
}
impl RecoveryHistory {
    fn confirmation_body(&self) -> Result<Option<&NodeConfirmation>> {
        self.confirmation
            .as_ref()
            .map(|h| {
                h.response.validate()?;
                let ControlBody::NodeConfirmation(c) = &h.response.message.body else {
                    return Err(Error::Correlation);
                };
                Ok(c)
            })
            .transpose()
    }
    fn positive(&self) -> Result<Option<&NodeConfirmation>> {
        Ok(self
            .confirmation_body()?
            .filter(|c| c.outcome == ConfirmationOutcomeKind::Confirmed))
    }
    fn start_records(&self) -> Result<Option<StartRecords<'_>>> {
        match (&self.intent, &self.start, &self.confirmation) {
            (Some(i), Some(s), Some(c)) => {
                let records = StartRecords {
                    hold: &self.hold,
                    admission: &self.admission.body,
                    task: &self.task,
                    confirm_request: &self.confirm_request,
                    confirmation: &c.response,
                    intent: i,
                    start_command: s,
                };
                records.bind()?;
                Ok(Some(records))
            }
            (None, None, _) if self.barrier.is_none() => Ok(None),
            _ => Err(Error::Correlation),
        }
    }
    fn validate(&self, now: u64) -> Result<()> {
        self.task.validate()?;
        self.admission.validate()?;
        self.hold.bind(&self.admission.body)?;
        if self.task.key != self.hold.key
            || self.task.semantic_digest()? != self.hold.semantic_digest
        {
            return Err(Error::Correlation);
        }
        self.confirm_request.validate()?;
        let ControlBody::ConfirmRequest(request) = &self.confirm_request.message.body else {
            return Err(Error::Correlation);
        };
        request.bind(&self.hold, &self.admission.body)?;
        if let Some(c) = self.confirmation_body()? {
            let history = self.confirmation.as_ref().ok_or(Error::Correlation)?;
            let fence = history
                .fence
                .as_ref()
                .map(|(fence, recovery)| RecoveryFenceEvidence { fence, recovery });
            c.bind(request, &self.hold, &self.admission.body, fence.as_ref())?;
            if history.response.message.context.validity.issued_ms > now
                || self.confirm_request.message.context.validity.issued_ms > c.committed_ms
            {
                return Err(Error::Correlation);
            }
            if c.recovery_fence_digest.is_none() {
                self.confirm_request
                    .message
                    .context
                    .validity
                    .live(c.committed_ms, 0)?;
            }
        }
        let original = self.start_records()?;
        if let Some(b) = &self.barrier {
            ExecutionBarrier::bind_signed(b, original.as_ref().ok_or(Error::Correlation)?, now)?;
        }
        Ok(())
    }
    fn bind(&self, binding: &SignedRecoveryBinding, v: &DomainRegistry) -> Result<()> {
        self.validate(v.now_ms)?;
        binding.validate()?;
        v.context(
            &binding.body.context,
            Purpose::Recovery,
            Audience::Grid,
            v.grid,
        )?;
        let original = self.start_records()?;
        binding.body.bind(
            &self.hold,
            self.positive()?,
            self.intent.as_ref(),
            self.barrier.as_ref(),
            original.as_ref(),
            &v.policy,
            v.now_ms,
        )?;
        if binding.body.context.validity.expires_ms
            > v.revocation.deadline(v.confirmed_through_ms, v.now_ms)?
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    fn release_records<'a>(
        &'a self,
        binding: Option<&'a SignedRecoveryBinding>,
    ) -> ReleaseRecords<'a> {
        let fence = self.confirmation.as_ref().and_then(|c| c.fence.as_ref());
        ReleaseRecords {
            task: &self.task,
            admission: &self.admission.body,
            confirm_request: &self.confirm_request,
            confirmation: self.confirmation.as_ref().map(|c| &c.response),
            intent: self.intent.as_ref(),
            start_command: self.start.as_ref(),
            start_evidence: self.barrier.as_ref(),
            recovery: fence.map(|(_, b)| b).or(binding),
            recovery_fence: fence.map(|(f, _)| f),
        }
    }
}
/// Independently authenticated recovery authority, not renewed execution
/// permission. May authorize after original owner/start expiry.
pub trait RecoveryAuthority {
    fn recovery_registry(&mut self) -> Result<DomainRegistry>;
    fn authorize_recovery(&mut self, history: &RecoveryHistory) -> Result<SignedRecoveryBinding>;
}
/// Trusted adapter to the original Node and Grid recovery boundaries.
/// It retrieves the ORIGINAL secret from external RecoveryCustody, never
/// from an assignment or this SDK. Each method is one logical operation.
/// Lost or contradictory evidence => uncertainty, never inferred absence.
pub trait RecoveryTransport {
    fn service(&self) -> ServiceId;
    /// Atomic original proof + receipt from Grid's authenticated settlement
    /// read boundary, under independently current read authority for the exact
    /// original correlation (e.g. the enrolled worker's WorkerSettlement
    /// scope). Neither RecoveryBinding nor owner identity grants that scope.
    /// None means authenticated absence of settlement, not denial or timeout.
    /// No signing, settlement, or other mutation in this operation.
    fn read_settlement(
        &mut self,
        correlation: &LeaseCorrelation,
    ) -> Result<Option<SettlementEvidence>>;
    /// Retrieve and record original role6 under the fresh binding, or use
    /// Grid's role13 fence and return its exact signed response/preimages.
    fn recover_confirmation(
        &mut self,
        binding: &SignedRecoveryBinding,
        history: &RecoveryHistory,
    ) -> Result<HistoricalConfirmation>;
    /// Retrieve the original role14 wrapper and record it using Grid's
    /// record_barrier under this binding. None is NOT positive no-effect proof.
    fn recover_barrier(
        &mut self,
        binding: &SignedRecoveryBinding,
        history: &RecoveryHistory,
    ) -> Result<Option<SignedControl>>;
    /// Fresh independent positive stop or no-effect proof. Never fabricate
    /// a receipt, role14, or proof using timeout or disappearance.
    fn recovery_proof(
        &mut self,
        binding: &SignedRecoveryBinding,
        history: &RecoveryHistory,
    ) -> Result<ReleaseProof>;
    /// Grid::settle with current role10/11 and original secret if positive
    /// confirmation; role13 rejection uses its recorded historical fence
    /// binding and no new recovery argument. Errors after effect uncertain.
    fn settle_recovery(
        &mut self,
        binding: Option<&SignedRecoveryBinding>,
        history: &RecoveryHistory,
        proof: &ReleaseProof,
    ) -> Result<SignedControl>;
}
fn historical_settlement(
    history: &RecoveryHistory,
    expected: &LeaseCorrelation,
    evidence: SettlementEvidence,
) -> Result<SignedControl> {
    let receipt = checked_receipt(&evidence.receipt, &evidence.proof)?;
    if &receipt.correlation != expected || evidence.proof.correlation()? != expected {
        return Err(Error::Correlation);
    }
    // The trusted read gate has already authenticated current authority and
    // durable history. Use the original receipt's signing time only to check
    // historical record relationships, not as a current authorization clock.
    history.validate(evidence.receipt.message.context.validity.issued_ms)?;
    let binding = match &evidence.proof {
        ReleaseProof::Ack(_) => None,
        ReleaseProof::Recovery(_) => Some(
            history
                .settlement_binding
                .as_ref()
                .ok_or(Error::Uncertain)?,
        ),
        ReleaseProof::NeverDispatched(_) => history.settlement_binding.as_ref(),
    };
    evidence
        .proof
        .matches_hold(&history.hold, &history.release_records(binding))?;
    Ok(evidence.receipt)
}
fn recovery_view(
    host: &mut impl RecoveryAuthority,
    transport: &impl RecoveryTransport,
    history: &RecoveryHistory,
    prior: Option<&DomainRegistry>,
) -> Result<DomainRegistry> {
    let v = host.recovery_registry()?;
    v.validate()?;
    let placement = &history.hold.placement;
    if v.grid != placement.grid
        || v.authority_epoch != placement.authority_epoch
        || transport.service() != v.grid
        || v.policy.domain != history.hold.key.domain
        || v.policy.authority != history.hold.key.owner.authority
        || v.registry_revision < placement.registry_rev
    {
        return Err(Error::Unauthorized);
    }
    if let Some(p) = prior {
        if v.now_ms < p.now_ms
            || v.confirmed_through_ms < p.confirmed_through_ms
            || v.registry_revision < p.registry_revision
            || v.policy.generation < p.policy.generation
            || (v.policy.generation == p.policy.generation
                && digest(&v.policy)? != digest(&p.policy)?)
        {
            return Err(Error::Stale);
        }
    }
    history.validate(v.now_ms)?;
    Ok(v)
}
fn fresh_recovery(
    host: &mut impl RecoveryAuthority,
    transport: &impl RecoveryTransport,
    history: &RecoveryHistory,
    prior: &DomainRegistry,
) -> Result<(DomainRegistry, SignedRecoveryBinding)> {
    let binding = host.authorize_recovery(history)?;
    let v = recovery_view(host, transport, history, Some(prior))?;
    history.bind(&binding, &v)?;
    Ok((v, binding))
}
/// Explicit recovery of exact history, never a new execution. A lost ACK
/// of role6/14 may require a new binding to the newly recovered exact digest.
/// No SDK retry of mutation, no replacement secret, no release on absence.
pub fn recover(
    host: &mut impl RecoveryAuthority,
    transport: &mut impl RecoveryTransport,
    history: &mut RecoveryHistory,
) -> Result<SignedControl> {
    // Read first, even when the original owner/recovery credential is no
    // longer current. An existing settlement is immutable and must never
    // enter the fresh recovery/sign/settle path.
    let expected = LeaseCorrelation::from_hold(&history.hold)?;
    if transport.service() != expected.placement.grid {
        return Err(Error::Unauthorized);
    }
    if let Some(evidence) = transport
        .read_settlement(&expected)
        .map_err(|_| Error::Uncertain)?
    {
        return historical_settlement(history, &expected, evidence).map_err(|_| Error::Uncertain);
    }
    let mut view = recovery_view(host, transport, history, None)?;
    let (v, mut binding) = fresh_recovery(host, transport, history, &view)?;
    view = v;
    if history.confirmation.is_none() {
        let recovered = transport.recover_confirmation(&binding, history)?;
        let mut next = history.clone();
        next.confirmation = Some(recovered);
        view = recovery_view(host, transport, &next, Some(&view))?;
        *history = next;
        (view, binding) = fresh_recovery(host, transport, history, &view)?;
    }
    if history.intent.is_some() && history.barrier.is_none() {
        if let Some(original) = transport.recover_barrier(&binding, history)? {
            let mut next = history.clone();
            next.barrier = Some(original);
            view = recovery_view(host, transport, &next, Some(&view))?;
            *history = next;
            // The old None binding is not a wildcard for the recovered Some.
            (view, binding) = fresh_recovery(host, transport, history, &view)?;
        }
    }
    view = recovery_view(host, transport, history, Some(&view))?;
    history.bind(&binding, &view)?;
    let proof = transport.recovery_proof(&binding, history)?;
    view = recovery_view(host, transport, history, Some(&view))?;
    history.bind(&binding, &view)?;
    let current_binding = if history.positive()?.is_some() {
        Some(&binding)
    } else {
        None
    };
    if !matches!(
        proof,
        ReleaseProof::Recovery(_) | ReleaseProof::NeverDispatched(_)
    ) {
        return Err(Error::Correlation);
    }
    proof.matches_hold(&history.hold, &history.release_records(current_binding))?;
    proof
        .signed()
        .message
        .context
        .validity
        .live(view.now_ms, 0)?;
    // Keep the exact historical preimage before the mutation: a role10
    // proof's binding digest cannot be validated using a newly signed binding.
    history.settlement_binding = current_binding.cloned();
    let receipt = transport
        .settle_recovery(current_binding, history, &proof)
        .map_err(|_| Error::Uncertain)?;
    checked_receipt(&receipt, &proof).map_err(|_| Error::Uncertain)?;
    Ok(receipt)
}
/// Structural validation of already authenticated original records and receipt.
/// No caller-supplied signature shape alone proves release.
pub fn validate_terminal(
    hold: &Hold,
    records: &ReleaseRecords<'_>,
    ack: &SignedControl,
    receipt: &SignedControl,
) -> Result<Option<Digest>> {
    let proof = ReleaseProof::Ack(ack.clone());
    proof.matches_hold(hold, records)?;
    checked_receipt(receipt, &proof)?;
    let ControlBody::TerminalAck(a) = &ack.message.body else {
        return Err(Error::Correlation);
    };
    Ok(a.result)
}
