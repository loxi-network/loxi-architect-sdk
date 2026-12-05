use crate::{Error, Result};
use loxi_core::*;
use sha2::{Digest as _, Sha256};

/// This implementation buffers bytes, not streaming; choose a lower
/// deployment limit as appropriate. Core's reference limit is much larger.
pub const MAX_BUFFERED_BYTES: usize = 16 * 1024 * 1024;

/// A bounded opaque-byte provider. Its implementer is trusted infrastructure;
/// it must enforce max_bytes before allocating/reading, use the exact lease
/// and reference, honor the exclusive UTC deadline at the effect boundary,
/// and never publish staged bytes or return an execution ACK.
pub trait DataProvider {
    fn read(
        &mut self,
        correlation: &LeaseCorrelation,
        payload: &PayloadRef,
        max_bytes: usize,
        deadline_ms: u64,
    ) -> Result<Vec<u8>>;
    /// Stage only. Implementer must be idempotent by ticket/lease/ref, enforce
    /// storage bounds and retain bytes privately until a separate authorized
    /// publication process. There is deliberately no publish API here.
    fn stage(
        &mut self,
        correlation: &LeaseCorrelation,
        ticket: TicketId,
        payload: &PayloadRef,
        bytes: &[u8],
        deadline_ms: u64,
    ) -> Result<()>;
}
/// Untrusted request fields; none of these values conveys authority by itself.
pub struct DataRequest<'a> {
    pub task: &'a TaskRequest,
    pub owner: &'a SignedOwnerGrant,
    pub admission: &'a SignedAdmission,
    pub hold: &'a Hold,
    pub ticket: &'a SignedDataTicket,
}
/// Supplied only inside the trusted host's serialized live authorization
/// boundary. Never construct from a worker claim or previously returned hold.
pub struct LiveDataView<'a> {
    pub policy: &'a DomainPolicy,
    pub hold: &'a Hold,
    pub authenticated_peer: &'a LeaseCorrelation,
    pub now_ms: u64,
    pub confirmed_through_ms: u64,
    pub revocation: RevocationFreshness,
}
/// Mandatory host integration; no permissive implementation. Before invoking
/// the operation, authenticate the real peer, all three signatures and exact
/// issuer/key/scope/audience; check live owner/session, membership, policy,
/// current revocation, report, epoch, connection, inventory and exact active
/// hold/fence (not a cached copy), and StageWrite descriptor authorization,
/// cumulative quota and ticket idempotency. Serialize the whole operation
/// with cancellation/revocation/settlement and revalidate at the data effect
/// boundary; no stale or caller-supplied timestamps, no cached permit.
/// If any source is missing or ambiguous, do NOT invoke the operation.
/// An error after possible staging MUST be Uncertain. No automatic retry.
/// These obligations require a real host; Core.bind alone is not auth.
pub trait LiveDataGate {
    fn with_access<T>(
        &mut self,
        request: &DataRequest<'_>,
        audience: ServiceId,
        direction: DataAccess,
        operation: impl FnOnce(LiveDataView<'_>) -> Result<T>,
    ) -> Result<T>;
}
/// Explicitly unavailable until a trusted live hold/data authorization API is
/// implemented. The approved Grid does not expose that API. No provider call.
pub struct UnavailableDataGate;
impl LiveDataGate for UnavailableDataGate {
    fn with_access<T>(
        &mut self,
        _: &DataRequest<'_>,
        _: ServiceId,
        _: DataAccess,
        _: impl FnOnce(LiveDataView<'_>) -> Result<T>,
    ) -> Result<T> {
        Err(Error::Unsupported)
    }
}
/// Local data-plane API, not a network server. Fixed exact audience and
/// bounded byte size; no URL/path/bearer, legacy ticket or open discovery.
pub struct DataPlane<G, P> {
    audience: ServiceId,
    max_bytes: usize,
    gate: G,
    provider: P,
}
impl<G: LiveDataGate, P: DataProvider> DataPlane<G, P> {
    pub fn new(audience: ServiceId, max_bytes: usize, gate: G, provider: P) -> Result<Self> {
        if audience.0 == [0; 16] || max_bytes == 0 || max_bytes > MAX_BUFFERED_BYTES {
            return Err(Error::Limit);
        }
        Ok(Self {
            audience,
            max_bytes,
            gate,
            provider,
        })
    }
    fn envelope(
        request: &DataRequest<'_>,
        audience: ServiceId,
        direction: DataAccess,
        max_bytes: usize,
    ) -> Result<()> {
        request.task.validate()?;
        request.owner.validate()?;
        request.admission.validate()?;
        request.hold.validate()?;
        request.ticket.validate()?;
        let t = &request.ticket.body;
        if t.context.audience != Audience::DataPlane
            || t.context.audience_id != audience
            || t.context.purpose != Purpose::DataAccess
            || t.access != direction
        {
            return Err(Error::Unauthorized);
        }
        if t.payload.bytes as u128 > max_bytes as u128 {
            return Err(Error::Limit);
        }
        Ok(())
    }
    fn live(request: &DataRequest<'_>, view: LiveDataView<'_>) -> Result<LeaseCorrelation> {
        let t = &request.ticket.body;
        let deadline = view
            .revocation
            .deadline(view.confirmed_through_ms, view.now_ms)?;
        // Every data effect requires the actual current hold, not the
        // snapshot returned at admission. Core checks direction-specific refs.
        if view.hold != request.hold
            || LeaseCorrelation::from_hold(view.hold)? != *view.authenticated_peer
            || t.context.validity.expires_ms > deadline
            || t.context.validity.expires_ms > request.admission.body.dispatch_deadline_ms
            || view.now_ms >= request.admission.body.dispatch_deadline_ms
        {
            return Err(Error::Unauthorized);
        }
        t.bind(
            &request.admission.body,
            request.task,
            &request.owner.body,
            view.hold,
            view.policy,
            view.now_ms,
        )?;
        Ok(view.authenticated_peer.clone())
    }
    fn content(payload: &PayloadRef, bytes: &[u8], max_bytes: usize) -> Result<()> {
        if bytes.len() > max_bytes || bytes.len() as u128 != payload.bytes as u128 {
            return Err(Error::Limit);
        }
        if Digest(Sha256::digest(bytes).into()) != payload.content {
            return Err(Error::Correlation);
        }
        Ok(())
    }
    pub fn read(&mut self, request: &DataRequest<'_>) -> Result<Vec<u8>> {
        Self::envelope(request, self.audience, DataAccess::Read, self.max_bytes)?;
        let p = &mut self.provider;
        let max = self.max_bytes;
        self.gate
            .with_access(request, self.audience, DataAccess::Read, |v| {
                let correlation = Self::live(request, v)?;
                let payload = &request.ticket.body.payload;
                let bytes = p.read(
                    &correlation,
                    payload,
                    max,
                    request.ticket.body.context.validity.expires_ms,
                )?;
                Self::content(payload, &bytes, max)?;
                Ok(bytes)
            })
    }
    pub fn stage(&mut self, request: &DataRequest<'_>, bytes: &[u8]) -> Result<()> {
        Self::envelope(
            request,
            self.audience,
            DataAccess::StageWrite,
            self.max_bytes,
        )?;
        let payload = &request.ticket.body.payload;
        Self::content(payload, bytes, self.max_bytes)?;
        let p = &mut self.provider;
        self.gate
            .with_access(request, self.audience, DataAccess::StageWrite, |v| {
                let correlation = Self::live(request, v)?;
                p.stage(
                    &correlation,
                    request.ticket.body.ticket,
                    payload,
                    bytes,
                    request.ticket.body.context.validity.expires_ms,
                )
                .map_err(|_| Error::Uncertain)
            })
    }
}
