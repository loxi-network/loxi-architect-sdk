use crate::{Error, Result};
use loxi_core::*;
use sha2::{Digest as _, Sha256};

/// SDK buffering limit, not a new wire limit or a physical quota.
pub const MAX_BUFFERED_BYTES: usize = 16 * 1024 * 1024;

/// Exact original signed assignment and selected target. All values are
/// untrusted as authority, including the optional original role14 wrapper.
pub struct DataRequest<'a> {
    pub task: &'a TaskRequest,
    pub owner: &'a SignedOwnerGrant,
    pub admission: &'a SignedAdmission,
    pub hold: &'a Hold,
    pub confirm_request: &'a SignedControl,
    pub confirmation: &'a SignedControl,
    pub intent: &'a DispatchIntent,
    pub start: &'a SignedControl,
    pub barrier: Option<&'a SignedControl>,
    pub target: &'a DataTarget,
}
impl DataRequest<'_> {
    fn original(&self) -> StartRecords<'_> {
        StartRecords {
            hold: self.hold,
            admission: &self.admission.body,
            task: self.task,
            confirm_request: self.confirm_request,
            confirmation: self.confirmation,
            intent: self.intent,
            start_command: self.start,
        }
    }
    fn historical(&self, issued_ms: u64) -> Result<()> {
        self.admission.validate()?;
        self.owner.validate()?;
        self.original().bind()?;
        self.intent.bind_grant(&self.admission.body, self.owner)?;
        self.target.validate()?;
        if let Some(barrier) = self.barrier {
            ExecutionBarrier::bind_signed(barrier, &self.original(), issued_ms)?;
        }
        Ok(())
    }
}

/// Mandatory trusted adapter to the actual serialized Grid/Node data gate.
/// Each method is the complete effect operation, not a separate permit
/// check. The approved Grid's issue_local_ticket/read_local/stage_local/
/// publish_local require EffectAuthority, exact EffectRecords and privileged
/// EffectAccess::mediate. The integrator must bind every original wrapper,
/// signed phase, target and actual peer to that boundary. Its provider must
/// enforce bounded entry, current authorization, independent Node custody,
/// one-shot first effect, cumulative quotas, replay, continuity, both
/// clocks and private staging; publication requires its own ResultCommit.
/// No callback exposing a bare view, boolean, reusable permit, provider
/// bypass or default implementation. Missing real authority => deny.
/// All post-effect uncertainty must be reported as Uncertain, never retried.
pub trait LiveDataGate {
    fn issue(
        &mut self,
        request: &DataRequest<'_>,
        candidate: &SignedDataTicket,
    ) -> Result<SignedDataTicket>;
    /// Respect max_bytes before allocating or disclosing bytes.
    fn read(
        &mut self,
        request: &DataRequest<'_>,
        ticket: &SignedDataTicket,
        max_bytes: usize,
    ) -> Result<Vec<u8>>;
    fn stage(
        &mut self,
        request: &DataRequest<'_>,
        ticket: &SignedDataTicket,
        bytes: &[u8],
    ) -> Result<()>;
    fn publish(&mut self, request: &DataRequest<'_>, commit: &SignedResultCommit) -> Result<()>;
}

/// Bounded local SDK facade. It never calls a provider outside the actual
/// privileged operation, nor accepts a caller-supplied phase/time as proof.
pub struct DataPlane<G> {
    audience: ServiceId,
    max_bytes: usize,
    gate: G,
}
impl<G: LiveDataGate> DataPlane<G> {
    pub fn new(audience: ServiceId, max_bytes: usize, gate: G) -> Result<Self> {
        if audience.0 == [0; 16] || max_bytes == 0 || max_bytes > MAX_BUFFERED_BYTES {
            return Err(Error::Limit);
        }
        Ok(Self {
            audience,
            max_bytes,
            gate,
        })
    }
    fn bound_ref(&self, payload: &PayloadRef) -> Result<()> {
        payload.validate()?;
        if payload.bytes > self.max_bytes as u64 {
            return Err(Error::Limit);
        }
        Ok(())
    }
    fn ticket(
        &self,
        request: &DataRequest<'_>,
        ticket: &SignedDataTicket,
        direction: DataAccess,
    ) -> Result<()> {
        ticket.validate()?;
        let t = &ticket.body;
        request.historical(t.context.validity.issued_ms)?;
        self.bound_ref(&t.payload)?;
        let expected_purpose = match direction {
            DataAccess::Read => Purpose::DataAccess,
            DataAccess::StageWrite => Purpose::StageWrite,
            DataAccess::PublishResult => return Err(Error::Unauthorized),
        };
        if t.context.audience != Audience::DataPlane
            || t.context.audience_id != self.audience
            || t.context.purpose != expected_purpose
            || t.access != direction
            || request.target.service != self.audience
            || request.target.access != direction
            || request.target.schema != t.payload.schema
            || request.target.schema_digest != t.payload.schema_digest
            || t.target != digest(request.target)?
            || t.correlation != LeaseCorrelation::from_hold(request.hold)?
            || t.confirmation_digest != request.intent.confirmation_digest
            || t.intent_digest != digest(request.intent)?
            || t.start_evidence_digest != request.barrier.map(digest).transpose()?
            || t.max_execution_ms != request.admission.body.duration.max_execution_ms
        {
            return Err(Error::Correlation);
        }
        if direction == DataAccess::Read
            && !request.task.requirement.inputs.0.contains(&t.payload)
            && request.task.requirement.parameters.as_ref() != Some(&t.payload)
        {
            return Err(Error::Correlation);
        }
        // No universal Dd on Active: original/phase/current bounds are
        // checked by the real Grid gate via Core DataTicketInputs and the
        // unique Node authority. Historical wrapper presence is not proof
        // of first effect. PreBarrier/FirstEffect cannot stage by Core shape.
        if t.phase != DataPhase::Active
            && t.context.validity.expires_ms
                > request
                    .intent
                    .dispatch_deadline_ms
                    .min(request.start.message.context.validity.expires_ms)
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    fn content(&self, payload: &PayloadRef, bytes: &[u8]) -> Result<()> {
        if bytes.len() > self.max_bytes || bytes.len() as u64 != payload.bytes {
            return Err(Error::Limit);
        }
        if Digest(Sha256::digest(bytes).into()) != payload.content {
            return Err(Error::Correlation);
        }
        Ok(())
    }
    /// Candidate comes from independent issuer; Grid mediates exact issuance.
    pub fn issue(
        &mut self,
        request: &DataRequest<'_>,
        candidate: &SignedDataTicket,
    ) -> Result<SignedDataTicket> {
        self.ticket(request, candidate, candidate.body.access)?;
        let accepted = self.gate.issue(request, candidate)?;
        if accepted != *candidate {
            return Err(Error::Uncertain);
        }
        Ok(accepted)
    }
    pub fn read(
        &mut self,
        request: &DataRequest<'_>,
        ticket: &SignedDataTicket,
    ) -> Result<Vec<u8>> {
        self.ticket(request, ticket, DataAccess::Read)?;
        let bytes = self.gate.read(request, ticket, self.max_bytes)?;
        self.content(&ticket.body.payload, &bytes)?;
        Ok(bytes)
    }
    pub fn stage(
        &mut self,
        request: &DataRequest<'_>,
        ticket: &SignedDataTicket,
        bytes: &[u8],
    ) -> Result<()> {
        self.ticket(request, ticket, DataAccess::StageWrite)?;
        self.content(&ticket.body.payload, bytes)?;
        self.gate.stage(request, ticket, bytes)
    }
    /// Separate authorization and effect. A staged object or terminal
    /// digest alone cannot authorize publication or release of a hold.
    pub fn publish(
        &mut self,
        request: &DataRequest<'_>,
        commit: &SignedResultCommit,
    ) -> Result<()> {
        commit.validate()?;
        let c = &commit.body;
        request.historical(c.context.validity.issued_ms)?;
        self.bound_ref(&c.payload)?;
        if c.context.purpose != Purpose::ResultPublication
            || c.context.audience != Audience::DataPlane
            || c.context.audience_id != self.audience
            || request.target.service != self.audience
            || request.target.access != DataAccess::PublishResult
            || request.task.requirement.result_target.as_ref() != Some(request.target)
            || c.target != digest(request.target)?
            || c.correlation != LeaseCorrelation::from_hold(request.hold)?
            || c.confirmation_digest != request.intent.confirmation_digest
            || c.intent_digest != digest(request.intent)?
            || Some(c.start_evidence_digest) != request.barrier.map(digest).transpose()?
            || c.payload.schema != request.target.schema
            || c.payload.schema_digest != request.target.schema_digest
        {
            return Err(Error::Correlation);
        }
        self.gate.publish(request, commit)
    }
}
