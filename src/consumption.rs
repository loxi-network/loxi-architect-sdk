//! Privileged generic consumer seam. A session addresses exactly one
//! registered Architect/Grid/domain. Multidomain callers compose explicit
//! sessions; there is no semantic routing or authority in a handle.
use super::*;
use crate::projection::hash;
use crate::{ArgsProjection, BoundedJsonObject};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

#[cfg(test)]
#[allow(dead_code)]
#[path = "../tests/support/mod.rs"]
mod paging_fixture;

pub const MAX_PAGE_ENTRIES: usize = 16;
pub const MAX_SNAPSHOT_ENTRIES: usize = 1024;
pub const MAX_CONSUMER_HANDLES: usize = 128;
pub const MAX_PAGE_DEFINITION_BYTES: usize = 1024 * 1024;
pub const MAX_DEFINITION_BYTES: usize = 65536;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Handle([u8; 16]);
impl fmt::Display for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}
impl FromStr for Handle {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        if s.len() != 32
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err(Error::Invalid);
        }
        let mut v = [0; 16];
        for (i, b) in v.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| Error::Invalid)?;
        }
        if v == [0; 16] {
            return Err(Error::Invalid);
        }
        Ok(Self(v))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumerRoute {
    pub architect: ServiceId,
    pub grid: ServiceId,
    pub authority_epoch: u64,
    pub domain: Name,
    pub audience: ServiceId,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationRef {
    pub architect: ServiceId,
    pub operation: QualifiedId,
    pub profile: ProfileRef,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredDefinition {
    pub schema: QualifiedId,
    pub bytes: Vec<u8>,
    pub digest: Digest,
}
pub type PublicDefinition = RegisteredDefinition;
impl RegisteredDefinition {
    pub fn validate(&self) -> Result<()> {
        if self.bytes.is_empty() || self.bytes.len() > MAX_DEFINITION_BYTES {
            return Err(Error::Limit);
        }
        if self.bytes.starts_with(&[0xef, 0xbb, 0xbf])
            || self.bytes.contains(&0)
            || self.bytes.contains(&b'\r')
            || self.bytes.last() != Some(&b'\n')
            || std::str::from_utf8(&self.bytes).is_err()
        {
            return Err(Error::Invalid);
        }
        if hash(&self.bytes) != self.digest {
            return Err(Error::Correlation);
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredOperation {
    pub key: OperationRef,
    pub profile: ProfileIdentity,
    pub manifest: Manifest,
    pub definitions: Vec<RegisteredDefinition>,
    pub projection: Option<ArgsProjection>,
    pub validity: Validity,
}
impl RegisteredOperation {
    fn specs(&self) -> impl Iterator<Item = &SchemaSpec> {
        self.manifest
            .inputs
            .0
            .iter()
            .chain(self.manifest.parameters.iter())
            .chain(std::iter::once(&self.manifest.output))
    }
    fn validate(&self, route: &ConsumerRoute) -> Result<()> {
        self.profile.bind_manifest(&self.manifest)?;
        self.validity.validate()?;
        if self.key.architect != route.architect
            || self.key.operation != self.manifest.operation
            || self.key.operation.domain != route.domain
            || self.key.profile != self.profile.reference()?
        {
            return Err(Error::Correlation);
        }
        let mut required = BTreeMap::new();
        for s in self.specs() {
            if required
                .insert(s.schema.clone(), s.definition)
                .is_some_and(|old| old != s.definition)
            {
                return Err(Error::Correlation);
            }
        }
        if self.definitions.len() != required.len()
            || self.definitions.len() > 34
            || self
                .definitions
                .windows(2)
                .any(|w| w[0].schema >= w[1].schema)
        {
            return Err(Error::Correlation);
        }
        for def in &self.definitions {
            def.validate()?;
            if required.get(&def.schema) != Some(&def.digest) {
                return Err(Error::Correlation);
            }
        }
        if let Some(projection) = &self.projection {
            let spec = self
                .manifest
                .parameters
                .as_ref()
                .ok_or(Error::Correlation)?;
            if projection.schema != spec.schema || projection.definition != spec.definition {
                return Err(Error::Correlation);
            }
            projection.validate()?;
        }
        Ok(())
    }
    fn bytes(&self) -> Result<usize> {
        self.definitions
            .iter()
            .map(|d| d.bytes.len())
            .chain(self.projection.iter().map(|p| p.bytes.len()))
            .try_fold(0usize, |a, b| a.checked_add(b).ok_or(Error::Limit))
    }
    fn registered(&self, v: &DomainRegistry, route: &ConsumerRoute, now: u64) -> Result<()> {
        self.validate(route)?;
        self.validity.live(now, 0)?;
        let p = v.profile(&self.key.profile)?;
        if p.profile != self.profile
            || p.manifest != self.manifest
            || self
                .specs()
                .any(|s| !v.policy.payload_schemas.0.contains(&s.schema))
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    Unknown,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationView {
    pub handle: Handle,
    pub key: OperationRef,
    pub manifest_digest: Digest,
    pub inputs: List<SchemaSpec, 32>,
    pub parameters: Option<SchemaSpec>,
    pub output: SchemaSpec,
    pub capabilities: List<QualifiedId, 64>,
    pub bounds: ResourceBounds,
    pub definitions: Vec<PublicDefinition>,
    pub projection: Option<ArgsProjection>,
    pub availability: Availability,
    pub validity: Validity,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationFilter {
    pub domains: List<Name, 32>,
    pub operation: Option<QualifiedId>,
    pub profile: Option<ProfileRef>,
    pub required: List<QualifiedId, 64>,
}
fn id_valid(id: &QualifiedId) -> bool {
    id.version != 0 && Name::new(&id.domain.0 .0).is_ok() && Name::new(&id.name.0 .0).is_ok()
}
impl OperationFilter {
    fn validate(&self) -> Result<()> {
        if self.domains.0.len() > 32 || self.required.0.len() > 64 {
            return Err(Error::Limit);
        }
        if self.domains.0.iter().any(|n| Name::new(&n.0 .0).is_err())
            || self.domains.0.windows(2).any(|w| w[0] >= w[1])
            || self.required.0.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(Error::Invalid);
        }
        let ids = self
            .operation
            .iter()
            .chain(self.profile.iter().map(|p| &p.schema))
            .chain(&self.required.0)
            .collect::<Vec<_>>();
        if ids
            .iter()
            .any(|id| !id_valid(id) || !self.domains.0.contains(&id.domain))
            || ids.windows(2).any(|w| w[0].domain != w[1].domain)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    fn matches(&self, r: &RegisteredOperation) -> bool {
        self.domains.0.contains(&r.key.operation.domain)
            && self
                .operation
                .as_ref()
                .is_none_or(|id| id == &r.key.operation)
            && self.profile.as_ref().is_none_or(|p| p == &r.key.profile)
            && self
                .required
                .0
                .iter()
                .all(|c| r.profile.capabilities.0.contains(c))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageRequest {
    First(OperationFilter),
    Next(Handle),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationPage {
    pub snapshot: Handle,
    pub entries: Vec<OperationView>,
    pub next: Option<Handle>,
    pub validity: Validity,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParameterSource {
    Absent,
    Reference(PayloadRef),
    Fields(BoundedJsonObject),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrepareArgs {
    pub request: RequestId,
    pub operation_handle: Handle,
    pub inputs: List<PayloadRef, 32>,
    pub parameters: ParameterSource,
    pub required: List<QualifiedId, 64>,
    pub resources: ResourceBounds,
    pub start_window: Validity,
    pub policy: ExecutionPolicy,
    pub result_target: Option<DataTarget>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedView {
    pub handle: Handle,
    pub task: TaskRequest,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferView {
    pub handle: Handle,
    pub operation: OperationRef,
    pub duration: DurationTerms,
    pub continuation: ContinuationMode,
    pub resources: ResourceBounds,
    pub validity: Validity,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsumerPurpose {
    Catalogue,
    Prepare,
    Offers,
    Submit,
    Status,
    Cancel,
    Result,
}

/// Returned ONLY by the existing privileged host. This must authenticate the
/// exact registry/projection generation, original route, full current identity
/// and consent for the requested purpose. Both clocks sampled at the final
/// edge; the host must reject clock discontinuity/rollback across restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumerAccess {
    pub registry_digest: Digest,
    pub consent_digest: Digest,
    pub now_ms: u64,
    pub monotonic_ms: u64,
    pub expires_ms: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationHistory {
    pub registered: RegisteredOperation,
    pub registry_revision: u64,
    pub registry_digest: Digest,
    pub policy_digest: Digest,
}
/// Existing caller request record, never a second Grid reservation journal.
/// Missing registration history may prevent result verification, not stop
/// an otherwise authorized historical status/cancellation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestHistory {
    pub route: ConsumerRoute,
    pub original_session: Digest,
    pub task: TaskRequest,
    pub registration: Option<OperationHistory>,
}
pub struct Preparation<'a> {
    pub route: &'a ConsumerRoute,
    pub identity: &'a OwnerIdentity,
    pub operation: &'a RegisteredOperation,
    pub args: &'a PrepareArgs,
}
/// Extension of the existing DomainAuthority host boundary, not a second
/// registry, signer or service. No default effect implementation. Implementors
/// must authenticate every callback independently and fail closed without
/// real registered codecs, permissions, durable intent or data custody.
pub trait ConsumerAuthority: DomainAuthority {
    fn consumer_access(
        &mut self,
        credential: &Self::Credential,
        route: &ConsumerRoute,
        registry: &DomainRegistry,
        identity: &OwnerIdentity,
        purpose: ConsumerPurpose,
    ) -> Result<ConsumerAccess>;
    /// Exact authorized subset of the given domain registry. Authenticate
    /// definitions, validators/codecs and projection binding, freeze one
    /// immutable generation, respect page/snapshot bounds BEFORE allocation.
    /// No rows/counts outside the authorized scope.
    fn registered_operations(
        &mut self,
        credential: &Self::Credential,
        route: &ConsumerRoute,
        registry: &DomainRegistry,
        filter: &OperationFilter,
    ) -> Result<Vec<RegisteredOperation>>;
    /// Independently verify inputs and parameter bytes/ownership/scope,
    /// exact registered codec, quotas and (where applicable) BOTH sides of
    /// cross-domain conversion before any effect. Store durable exact intent
    /// keyed by domain/full owner/request before materializing Fields once.
    /// On exact duplicate read existing record only; changed args Conflict;
    /// uncertainty never permits retry. Ignore ephemeral operation_handle
    /// for durable intent identity. No Node/module delivery here.
    fn prepare_data_once(
        &mut self,
        credential: &Self::Credential,
        preparation: &Preparation<'_>,
    ) -> Result<Option<PayloadRef>>;
    /// Commit original request preimages to the same durable request record,
    /// before any possible submission. Idempotent exact record only.
    fn remember_prepared(
        &mut self,
        credential: &Self::Credential,
        history: &RequestHistory,
    ) -> Result<()>;
    /// Authenticated exact historical request lookup. Cancel is an independent
    /// explicit control scope, not historical result permission; new session
    /// may cancel if authorized for the original owner/request.
    fn request_history(
        &mut self,
        credential: &Self::Credential,
        route: &ConsumerRoute,
        task: &TaskRequest,
        purpose: ConsumerPurpose,
    ) -> Result<RequestHistory>;
    /// Persist original selected offer/intent and authorize only one possible
    /// submission. Uncertain or prior possible mutation => no new submission.
    /// Never reserve here; Grid remains sole reservation authority.
    fn begin_submit(
        &mut self,
        credential: &Self::Credential,
        history: &RequestHistory,
        offer: &Offer,
    ) -> Result<()>;
    /// Durably authorize the explicit cancellation attempt in the caller's
    /// existing control record before the SDK issues it. Fresh authorized
    /// current session may differ from the original read session. A possible
    /// previous cancel effect is not retryable; no stop/release proof here.
    fn begin_cancel(
        &mut self,
        credential: &Self::Credential,
        history: &RequestHistory,
    ) -> Result<()>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScopeKey {
    owner: Owner,
    session: Digest,
    revision: u64,
    generation: u64,
    policy: Digest,
    registry: Digest,
    consent: Digest,
}
struct Access {
    registry: DomainRegistry,
    identity: OwnerIdentity,
    key: ScopeKey,
    now: u64,
    mono: u64,
    end: u64,
}
#[derive(Default)]
struct ClockTracker {
    last: Option<(u64, u64)>,
    blocked: bool,
}
impl ClockTracker {
    fn access<H: ConsumerAuthority, T: GridTransport>(
        &mut self,
        a: &mut Architect<H, T>,
        credential: &H::Credential,
        route: &ConsumerRoute,
        purpose: ConsumerPurpose,
    ) -> Result<Access> {
        if self.blocked {
            return Err(Error::Stale);
        }
        let v = a.view()?;
        let id = a.identity(credential, &v)?;
        let v = a.view()?;
        let s = a
            .host
            .consumer_access(credential, route, &v, &id, purpose)?;
        if s.now_ms < v.now_ms
            || self
                .last
                .is_some_and(|(u, m)| s.now_ms < u || s.monotonic_ms < m)
        {
            self.blocked = true;
            return Err(Error::Stale);
        }
        self.last = Some((s.now_ms, s.monotonic_ms));
        if s.registry_digest.0 == [0; 32]
            || s.consent_digest.0 == [0; 32]
            || id.session.0 == [0; 32]
            || id.owner.authority != v.policy.authority
            || v.grid != route.grid
            || v.authority_epoch != route.authority_epoch
            || v.policy.domain != route.domain
        {
            return Err(Error::Unauthorized);
        }
        let end = s
            .expires_ms
            .min(id.expires_ms)
            .min(v.revocation.deadline(v.confirmed_through_ms, s.now_ms)?)
            .min(s.now_ms.checked_add(MAX_TTL_MS).ok_or(Error::Limit)?);
        if s.now_ms == 0 || end <= s.now_ms {
            return Err(Error::Stale);
        }
        let key = ScopeKey {
            owner: id.owner.clone(),
            session: id.session,
            revision: v.registry_revision,
            generation: v.policy.generation,
            policy: digest(&v.policy)?,
            registry: s.registry_digest,
            consent: s.consent_digest,
        };
        Ok(Access {
            registry: v,
            identity: id,
            key,
            now: s.now_ms,
            mono: s.monotonic_ms,
            end,
        })
    }
}
#[derive(Clone)]
struct Bound {
    key: ScopeKey,
    validity: Validity,
    mono_end: u64,
}
impl Bound {
    fn new(a: &Access, end: u64) -> Result<Self> {
        let end = end.min(a.end);
        let duration = end
            .checked_sub(a.now)
            .filter(|d| *d > 0)
            .ok_or(Error::Stale)?;
        let validity = Validity {
            issued_ms: a.now,
            expires_ms: end,
        };
        validity.validate()?;
        Ok(Self {
            key: a.key.clone(),
            validity,
            mono_end: a.mono.checked_add(duration).ok_or(Error::Limit)?,
        })
    }
    fn check(&self, a: &Access) -> Result<()> {
        if self.key != a.key {
            return Err(Error::Unauthorized);
        }
        let end = self.validity.expires_ms.min(a.end);
        let mono_end = self
            .mono_end
            .checked_sub(self.validity.expires_ms - end)
            .ok_or(Error::Stale)?;
        if a.now >= end || a.mono >= mono_end || a.now < self.validity.issued_ms {
            return Err(Error::Stale);
        }
        Ok(())
    }
    // A child handle cannot extend either of its parent's original clocks.
    fn child(&self, a: &Access, end: u64) -> Result<Self> {
        self.check(a)?;
        let mut next = Self::new(a, end.min(self.validity.expires_ms))?;
        let delta = self.validity.expires_ms - next.validity.expires_ms;
        next.mono_end = next
            .mono_end
            .min(self.mono_end.checked_sub(delta).ok_or(Error::Stale)?);
        next.check(a)?;
        Ok(next)
    }
}
#[derive(Clone)]
enum EntryKind {
    Snapshot(Arc<Vec<Arc<RegisteredOperation>>>),
    Page { snapshot: Handle, offset: usize },
    Operation(Arc<RegisteredOperation>),
    Prepared(Arc<RequestHistory>),
    Offer { prepared: Handle, offer: Offer },
}
#[derive(Clone)]
struct Entry {
    bound: Bound,
    kind: EntryKind,
}
fn discard_operation_handles(
    live: &mut BTreeMap<Handle, Entry>,
    handles: &[Handle],
    a: &Access,
) -> Result<()> {
    if handles.len() > MAX_CONSUMER_HANDLES {
        return Err(Error::Limit);
    }
    let unique: BTreeSet<_> = handles.iter().copied().collect();
    if unique.is_empty() || unique.len() != handles.len() {
        return Err(Error::Invalid);
    }
    // Missing, wrong kind, expired and foreign handles are indistinguishable
    // at this boundary. Do not prune or remove a valid prefix on failure.
    if !unique.iter().all(|h| {
        live.get(h).is_some_and(|entry| {
            matches!(entry.kind, EntryKind::Operation(_)) && entry.bound.check(a).is_ok()
        })
    }) {
        return Err(Error::Unauthorized);
    }
    for h in unique {
        live.remove(&h);
    }
    Ok(())
}
// Stage a complete page before publishing any handle or consuming its cursor.
// Tokens are freshly random, never taken from a discarded/consumed slot.
fn stage_handle(
    live: &BTreeMap<Handle, Entry>,
    staged: &mut BTreeMap<Handle, Entry>,
    entry: Entry,
) -> Result<Handle> {
    let mut bytes = [0; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Unavailable)?;
    let h = Handle(bytes);
    if bytes == [0; 16] || live.contains_key(&h) || staged.contains_key(&h) {
        return Err(Error::Unavailable);
    }
    staged.insert(h, entry);
    Ok(h)
}

fn emit_page(
    live: &mut BTreeMap<Handle, Entry>,
    mut staged: BTreeMap<Handle, Entry>,
    snapshot: Handle,
    offset: usize,
    consumed: Option<Handle>,
    a: &Access,
) -> Result<OperationPage> {
    let e = staged
        .get(&snapshot)
        .or_else(|| live.get(&snapshot))
        .ok_or(Error::Unavailable)?
        .clone();
    e.bound.check(a)?;
    let EntryKind::Snapshot(rows) = e.kind else {
        return Err(Error::Correlation);
    };
    if offset > rows.len() {
        return Err(Error::Correlation);
    }
    if let Some(cursor) = consumed {
        let entry = live.get(&cursor).ok_or(Error::Unavailable)?;
        entry.bound.check(a)?;
        if !matches!(entry.kind, EntryKind::Page { snapshot: s, offset: o } if s == snapshot && o == offset)
        {
            return Err(Error::Correlation);
        }
    }
    let end = offset
        .checked_add(MAX_PAGE_ENTRIES)
        .ok_or(Error::Limit)?
        .min(rows.len());
    let has_next = end < rows.len();
    // Credit the consumed cursor, but do not remove it until every fallible
    // operation succeeds. No live handle is displaced to make room.
    let count = live
        .len()
        .checked_sub(usize::from(consumed.is_some()))
        .and_then(|n| n.checked_add(staged.len()))
        .and_then(|n| n.checked_add(end - offset))
        .and_then(|n| n.checked_add(usize::from(has_next)))
        .ok_or(Error::Limit)?;
    if count > MAX_CONSUMER_HANDLES {
        return Err(Error::Limit);
    }
    let mut entries = Vec::with_capacity(end - offset);
    for op in &rows[offset..end] {
        let b = e.bound.child(a, op.validity.expires_ms)?;
        let handle = stage_handle(
            live,
            &mut staged,
            Entry {
                bound: b.clone(),
                kind: EntryKind::Operation(op.clone()),
            },
        )?;
        entries.push(OperationView {
            handle,
            key: op.key.clone(),
            manifest_digest: op.profile.manifest_digest,
            inputs: op.manifest.inputs.clone(),
            parameters: op.manifest.parameters.clone(),
            output: op.manifest.output.clone(),
            capabilities: op.profile.capabilities.clone(),
            bounds: op.profile.bounds.clone(),
            definitions: op.definitions.clone(),
            projection: op.projection.clone(),
            availability: Availability::Unknown,
            validity: b.validity,
        });
    }
    let next = if has_next {
        Some(stage_handle(
            live,
            &mut staged,
            Entry {
                bound: e.bound.clone(),
                kind: EntryKind::Page {
                    snapshot,
                    offset: end,
                },
            },
        )?)
    } else {
        None
    };
    if let Some(cursor) = consumed {
        live.remove(&cursor);
    }
    live.append(&mut staged);
    Ok(OperationPage {
        snapshot,
        entries,
        next,
        validity: e.bound.validity,
    })
}

#[cfg(test)]
mod paging_tests {
    use super::*;

    #[test]
    fn frozen_snapshot_1024_with_explicit_discard_and_atomic_page() {
        // Core's live DomainPolicy permits at most 64 profile identities per
        // domain. Exercise the generic paging mechanism at its own bound,
        // after the trusted snapshot boundary, without relaxing Core.
        let f = paging_fixture::fixture("domain-a", "execute");
        let now = paging_fixture::NOW;
        let owner = f.task.key.owner.clone();
        let a = Access {
            registry: DomainRegistry {
                grid: paging_fixture::GRID,
                authority_epoch: 1,
                registry_revision: 1,
                policy: f.policy.clone(),
                profiles: vec![],
                now_ms: now,
                confirmed_through_ms: now,
                revocation: RevocationFreshness {
                    max_staleness_ms: 10000,
                },
            },
            identity: OwnerIdentity {
                owner: owner.clone(),
                session: Digest([18; 32]),
                expires_ms: now + 1000,
            },
            key: ScopeKey {
                owner,
                session: Digest([18; 32]),
                revision: 1,
                generation: 1,
                policy: digest(&f.policy).unwrap(),
                registry: Digest([74; 32]),
                consent: Digest([75; 32]),
            },
            now,
            mono: 0,
            end: now + 1000,
        };
        let mut rows = Vec::new();
        for i in 0..MAX_SNAPSHOT_ENTRIES {
            let mut manifest = f.manifest.clone();
            manifest.entrypoint = Name::new(&format!("run-{i}")).unwrap();
            let mut profile = f.profile.clone();
            profile.manifest_digest = digest(&manifest).unwrap();
            rows.push(Arc::new(RegisteredOperation {
                key: OperationRef {
                    architect: ServiceId([50; 16]),
                    operation: manifest.operation.clone(),
                    profile: profile.reference().unwrap(),
                },
                profile,
                manifest,
                definitions: vec![],
                projection: None,
                validity: Validity {
                    issued_ms: now,
                    expires_ms: now + 1000,
                },
            }));
        }
        rows.sort_by_key(|r| r.key.profile.identity);
        let expected: Vec<_> = rows.iter().map(|r| r.key.profile.identity).collect();
        let mut live = BTreeMap::new();
        let mut staged = BTreeMap::new();
        let bound = Bound::new(&a, a.end).unwrap();
        let snapshot = stage_handle(
            &live,
            &mut staged,
            Entry {
                bound: bound.clone(),
                kind: EntryKind::Snapshot(Arc::new(rows.clone())),
            },
        )
        .unwrap();
        let mut page = emit_page(&mut live, staged, snapshot, 0, None, &a).unwrap();
        let retained = page.entries[0].handle;
        let mut seen = Vec::new();
        let mut all_handles = BTreeSet::from([snapshot]);
        let mut pending_discard = Vec::new();
        loop {
            assert_eq!(page.snapshot, snapshot);
            assert!(live.len() <= MAX_CONSUMER_HANDLES);
            for op in &page.entries {
                seen.push(op.key.profile.identity);
                assert!(all_handles.insert(op.handle));
                if op.handle != retained {
                    pending_discard.push(op.handle);
                }
            }
            let Some(cursor) = page.next else {
                break;
            };
            assert!(all_handles.insert(cursor));
            let offset = seen.len();
            if offset == 112 {
                let keys = live.keys().copied().collect::<Vec<_>>();
                assert!(matches!(
                    emit_page(
                        &mut live,
                        BTreeMap::new(),
                        snapshot,
                        offset,
                        Some(cursor),
                        &a
                    ),
                    Err(Error::Limit)
                ));
                assert_eq!(keys, live.keys().copied().collect::<Vec<_>>());
                // Net credit of the old cursor permits exactly 128 active.
                discard_operation_handles(&mut live, &pending_discard[..2], &a).unwrap();
                pending_discard.drain(..2);
            } else if offset >= 128 {
                discard_operation_handles(&mut live, &pending_discard, &a).unwrap();
                pending_discard.clear();
            }
            page = emit_page(
                &mut live,
                BTreeMap::new(),
                snapshot,
                offset,
                Some(cursor),
                &a,
            )
            .unwrap();
            if offset == 112 {
                assert_eq!(live.len(), MAX_CONSUMER_HANDLES);
            }
            assert!(!live.contains_key(&cursor));
            assert!(matches!(
                emit_page(
                    &mut live,
                    BTreeMap::new(),
                    snapshot,
                    offset,
                    Some(cursor),
                    &a
                ),
                Err(Error::Unavailable)
            ));
            assert!(live.contains_key(&retained));
        }
        assert_eq!(seen, expected);
        discard_operation_handles(&mut live, &pending_discard, &a).unwrap();
        assert_eq!(live.len(), 2);
        assert!(matches!(
            discard_operation_handles(&mut live, &[retained, snapshot], &a),
            Err(Error::Unauthorized)
        ));
        assert!(live.contains_key(&retained));

        // A failure on the second row after staging a valid first row must
        // publish neither a partial operation handle nor an orphan snapshot.
        let mut broken = (*rows[1]).clone();
        broken.validity.expires_ms = now;
        let mut staged = BTreeMap::new();
        let failed = stage_handle(
            &live,
            &mut staged,
            Entry {
                bound: bound.clone(),
                kind: EntryKind::Snapshot(Arc::new(vec![
                    rows[0].clone(),
                    Arc::new(broken.clone()),
                ])),
            },
        )
        .unwrap();
        let before = live.keys().copied().collect::<Vec<_>>();
        assert!(emit_page(&mut live, staged, failed, 0, None, &a).is_err());
        assert_eq!(before, live.keys().copied().collect::<Vec<_>>());

        let mut next_rows = rows[..17].to_vec();
        next_rows.push(Arc::new(broken));
        let mut staged = BTreeMap::new();
        let partial = stage_handle(
            &live,
            &mut staged,
            Entry {
                bound,
                kind: EntryKind::Snapshot(Arc::new(next_rows)),
            },
        )
        .unwrap();
        let first = emit_page(&mut live, staged, partial, 0, None, &a).unwrap();
        let cursor = first.next.unwrap();
        let before = live.keys().copied().collect::<Vec<_>>();
        assert!(emit_page(&mut live, BTreeMap::new(), partial, 16, Some(cursor), &a).is_err());
        assert_eq!(before, live.keys().copied().collect::<Vec<_>>());
        assert!(live.contains_key(&cursor));
    }
}

pub struct ConsumerSession<H, T> {
    architect: Architect<H, T>,
    route: ConsumerRoute,
    clock: ClockTracker,
    handles: BTreeMap<Handle, Entry>,
}
impl<H: ConsumerAuthority, T: GridTransport> ConsumerSession<H, T> {
    pub fn new(
        architect: Architect<H, T>,
        service: ServiceId,
        audience: ServiceId,
    ) -> Result<Self> {
        if service.0 == [0; 16] || audience.0 == [0; 16] {
            return Err(Error::Invalid);
        }
        let route = ConsumerRoute {
            architect: service,
            grid: architect.grid,
            authority_epoch: architect.authority_epoch,
            domain: architect.domain.clone(),
            audience,
        };
        Ok(Self {
            architect,
            route,
            clock: ClockTracker::default(),
            handles: BTreeMap::new(),
        })
    }
    pub fn route(&self) -> &ConsumerRoute {
        &self.route
    }
    fn access(&mut self, c: &H::Credential, purpose: ConsumerPurpose) -> Result<Access> {
        self.clock
            .access(&mut self.architect, c, &self.route, purpose)
    }
    fn prune(&mut self, a: &Access) {
        self.handles.retain(|_, e| e.bound.check(a).is_ok());
    }
    fn capacity(&self, n: usize) -> Result<()> {
        if self.handles.len().checked_add(n).ok_or(Error::Limit)? > MAX_CONSUMER_HANDLES {
            Err(Error::Limit)
        } else {
            Ok(())
        }
    }
    fn issue(&mut self, bound: Bound, kind: EntryKind) -> Result<Handle> {
        self.capacity(1)?;
        // Never replace a previous handle. A collision fails closed.
        let mut bytes = [0; 16];
        getrandom::getrandom(&mut bytes).map_err(|_| Error::Unavailable)?;
        let h = Handle(bytes);
        if bytes == [0; 16] || self.handles.contains_key(&h) {
            return Err(Error::Unavailable);
        }
        self.handles.insert(h, Entry { bound, kind });
        Ok(h)
    }
    fn entry(&self, h: Handle, a: &Access) -> Result<Entry> {
        let e = self.handles.get(&h).ok_or(Error::Unavailable)?;
        e.bound.check(a)?;
        Ok(e.clone())
    }
    /// Explicitly discard only operation handles under current catalogue
    /// authority. Validate the complete bounded batch before removing any.
    /// No task, offer, snapshot, cursor or execution state is changed.
    pub fn discard_operations(&mut self, c: &H::Credential, handles: &[Handle]) -> Result<()> {
        let a = self.access(c, ConsumerPurpose::Catalogue)?;
        discard_operation_handles(&mut self.handles, handles, &a)
    }
    pub fn operations(&mut self, c: &H::Credential, request: PageRequest) -> Result<OperationPage> {
        let a = self.access(c, ConsumerPurpose::Catalogue)?;
        self.prune(&a);
        match request {
            PageRequest::First(filter) => {
                filter.validate()?;
                let mut rows = if filter.domains.0.contains(&self.route.domain) {
                    self.architect.host.registered_operations(
                        c,
                        &self.route,
                        &a.registry,
                        &filter,
                    )?
                } else {
                    Vec::new()
                };
                if rows.len() > MAX_SNAPSHOT_ENTRIES {
                    return Err(Error::Limit);
                }
                let fresh = self.access(c, ConsumerPurpose::Catalogue)?;
                let bound = Bound::new(&a, a.end)?;
                bound.check(&fresh)?;
                // Source returns only authorized matching rows. Do not silently
                // filter an inconsistent response or disclose partial counts.
                let mut keys = BTreeSet::new();
                let mut definitions = BTreeMap::new();
                let mut end = bound.validity.expires_ms;
                for r in &rows {
                    r.registered(&fresh.registry, &self.route, fresh.now)?;
                    if !filter.matches(r)
                        || !keys.insert((
                            r.key.operation.clone(),
                            r.key.profile.schema.clone(),
                            r.key.profile.identity,
                            r.key.architect,
                        ))
                    {
                        return Err(Error::Correlation);
                    }
                    for def in &r.definitions {
                        if definitions
                            .insert(def.schema.clone(), def.digest)
                            .is_some_and(|d| d != def.digest)
                        {
                            return Err(Error::Correlation);
                        }
                    }
                    end = end.min(r.validity.expires_ms);
                }
                rows.sort_by_key(|r| {
                    (
                        r.key.operation.clone(),
                        r.key.profile.schema.clone(),
                        r.key.profile.identity,
                        r.key.architect,
                    )
                });
                for page in rows.chunks(MAX_PAGE_ENTRIES) {
                    let size = page
                        .iter()
                        .try_fold(0usize, |n, r| n.checked_add(r.bytes()?).ok_or(Error::Limit))?;
                    if size > MAX_PAGE_DEFINITION_BYTES {
                        return Err(Error::Limit);
                    }
                }
                // Anchor expiry to original sample, not the callback return.
                let bound = bound.child(&a, end)?;
                let fresh = self.access(c, ConsumerPurpose::Catalogue)?;
                bound.check(&fresh)?;
                self.capacity(
                    1 + rows.len().min(MAX_PAGE_ENTRIES)
                        + usize::from(rows.len() > MAX_PAGE_ENTRIES),
                )?;
                let mut staged = BTreeMap::new();
                let h = stage_handle(
                    &self.handles,
                    &mut staged,
                    Entry {
                        bound,
                        kind: EntryKind::Snapshot(Arc::new(
                            rows.into_iter().map(Arc::new).collect(),
                        )),
                    },
                )?;
                emit_page(&mut self.handles, staged, h, 0, None, &fresh)
            }
            PageRequest::Next(h) => {
                let e = self.entry(h, &a)?;
                let EntryKind::Page { snapshot, offset } = e.kind else {
                    return Err(Error::Correlation);
                };
                emit_page(
                    &mut self.handles,
                    BTreeMap::new(),
                    snapshot,
                    offset,
                    Some(h),
                    &a,
                )
            }
        }
    }
    fn prepared(&self, h: Handle, a: &Access) -> Result<(Bound, Arc<RequestHistory>)> {
        let e = self.entry(h, a)?;
        let EntryKind::Prepared(history) = e.kind else {
            return Err(Error::Correlation);
        };
        Ok((e.bound, history))
    }
    pub fn prepare(&mut self, c: &H::Credential, args: PrepareArgs) -> Result<PreparedView> {
        let a = self.access(c, ConsumerPurpose::Prepare)?;
        self.prune(&a);
        self.capacity(1)?;
        let entry = self.entry(args.operation_handle, &a)?;
        let EntryKind::Operation(op) = entry.kind else {
            return Err(Error::Correlation);
        };
        op.registered(&a.registry, &self.route, a.now)?;
        validate_prepare(&args, &op, &a)?;
        let start_bound = entry.bound.child(&a, args.start_window.expires_ms)?;
        // Host durably fences the data attempt before any materialization.
        let parameters = self.architect.host.prepare_data_once(
            c,
            &Preparation {
                route: &self.route,
                identity: &a.identity,
                operation: &op,
                args: &args,
            },
        )?;
        let fresh = self
            .access(c, ConsumerPurpose::Prepare)
            .map_err(|_| Error::Uncertain)?;
        start_bound.check(&fresh).map_err(|_| Error::Uncertain)?;
        match (&args.parameters, &parameters, &op.manifest.parameters) {
            (ParameterSource::Absent, None, None) => {}
            (ParameterSource::Reference(expected), Some(actual), Some(spec))
                if expected == actual && spec.permits(actual).unwrap_or(false) => {}
            (ParameterSource::Fields(_), Some(actual), Some(spec))
                if spec.permits(actual).unwrap_or(false) => {}
            _ => return Err(Error::Uncertain),
        }
        let req = Requirement {
            operation: op.key.operation.clone(),
            profile: op.key.profile.clone(),
            required: args.required,
            resources: args.resources,
            inputs: args.inputs,
            parameters,
            result_target: args.result_target,
            start_window: args.start_window,
            policy: args.policy,
        };
        let task = self
            .architect
            .prepare(c, args.request, req)
            .map_err(|_| Error::Uncertain)?;
        let after = self
            .access(c, ConsumerPurpose::Prepare)
            .map_err(|_| Error::Uncertain)?;
        start_bound.check(&after).map_err(|_| Error::Uncertain)?;
        if task.key.owner != a.key.owner || task.key.domain != self.route.domain {
            return Err(Error::Uncertain);
        }
        let history = RequestHistory {
            route: self.route.clone(),
            original_session: a.key.session,
            task: task.clone(),
            registration: Some(OperationHistory {
                registered: (*op).clone(),
                registry_revision: a.key.revision,
                registry_digest: a.key.registry,
                policy_digest: a.key.policy,
            }),
        };
        self.architect
            .host
            .remember_prepared(c, &history)
            .map_err(|_| Error::Uncertain)?;
        let after = self
            .access(c, ConsumerPurpose::Prepare)
            .map_err(|_| Error::Uncertain)?;
        let bound = start_bound
            .child(&after, task.requirement.start_window.expires_ms)
            .map_err(|_| Error::Uncertain)?;
        let handle = self
            .issue(bound, EntryKind::Prepared(Arc::new(history)))
            .map_err(|_| Error::Uncertain)?;
        Ok(PreparedView { handle, task })
    }
    pub fn offers(&mut self, c: &H::Credential, prepared: Handle) -> Result<Vec<OfferView>> {
        let a = self.access(c, ConsumerPurpose::Offers)?;
        self.prune(&a);
        let (bound, history) = self.prepared(prepared, &a)?;
        let offers = self.architect.discover(c, &history.task)?;
        let fresh = self.access(c, ConsumerPurpose::Offers)?;
        bound.check(&fresh)?;
        self.capacity(offers.len())?;
        let op = &history
            .registration
            .as_ref()
            .ok_or(Error::Correlation)?
            .registered
            .key;
        let mut out = Vec::with_capacity(offers.len());
        for offer in offers {
            Architect::<H, T>::check_offer(&fresh.registry, &history.task, &offer)?;
            let b = bound.child(&fresh, offer.validity.expires_ms)?;
            let view = OfferView {
                handle: self.issue(
                    b.clone(),
                    EntryKind::Offer {
                        prepared,
                        offer: offer.clone(),
                    },
                )?,
                operation: op.clone(),
                duration: offer.duration.clone(),
                continuation: offer.continuation,
                resources: offer.resources.clone(),
                validity: b.validity,
            };
            out.push(view);
        }
        Ok(out)
    }
    pub fn submit(
        &mut self,
        c: &H::Credential,
        prepared: Handle,
        selected: Handle,
    ) -> Result<Submission> {
        let a = self.access(c, ConsumerPurpose::Submit)?;
        let (task_bound, history) = self.prepared(prepared, &a)?;
        let e = self.entry(selected, &a)?;
        let EntryKind::Offer { prepared: p, offer } = e.kind else {
            return Err(Error::Correlation);
        };
        if p != prepared {
            return Err(Error::Correlation);
        }
        Architect::<H, T>::check_offer(&a.registry, &history.task, &offer)?;
        // Persist one original attempt before invoking the existing SDK.
        let intent = self.architect.host.begin_submit(c, &history, &offer);
        if matches!(intent,Err(e) if e!=Error::Uncertain) {
            return intent.map(|_| Submission::Denied);
        }
        // No further local offer/submit for this prepared attempt. Durable
        // replay guard belongs to host across restart; Grid keeps the hold.
        self.handles.remove(&prepared);
        self.handles
            .retain(|_, e| !matches!(&e.kind,EntryKind::Offer{prepared:p,..} if *p==prepared));
        intent?;
        let route = &self.route;
        let clock = &mut self.clock;
        let b = e.bound;
        let check = |a: &mut Architect<H, T>| {
            let fresh = clock.access(a, c, route, ConsumerPurpose::Submit)?;
            task_bound.check(&fresh)?;
            b.check(&fresh)
        };
        let result = self
            .architect
            .submit_checked(c, &history.task, &offer, check);
        // Any possible mutation after a lost response must retain uncertainty.
        // Never expose private correlation under a revoked current scope.
        let fresh = self.access(c, ConsumerPurpose::Submit);
        if fresh.as_ref().is_err() || fresh.as_ref().is_ok_and(|a| b.check(a).is_err()) {
            return Ok(Submission::Uncertain(None));
        }
        result
    }
    fn history(
        &mut self,
        c: &H::Credential,
        original: &TaskRequest,
        purpose: ConsumerPurpose,
    ) -> Result<(RequestHistory, Access)> {
        original.validate()?;
        let a = self.access(c, purpose)?;
        if original.key.domain != self.route.domain || original.key.owner != a.key.owner {
            return Err(Error::Unauthorized);
        }
        let h = self
            .architect
            .host
            .request_history(c, &self.route, original, purpose)?;
        let fresh = self.access(c, purpose)?;
        if a.key.owner != fresh.key.owner
            || a.key.session != fresh.key.session
            || a.key.consent != fresh.key.consent
            || h.route != self.route
            || h.task != *original
            || h.original_session.0 == [0; 32]
            || (purpose != ConsumerPurpose::Cancel && h.original_session != fresh.key.session)
        {
            return Err(Error::Unauthorized);
        }
        Ok((h, fresh))
    }
    pub fn cancel(&mut self, c: &H::Credential, original: &TaskRequest) -> Result<()> {
        let (history, a) = self.history(c, original, ConsumerPurpose::Cancel)?;
        self.architect.host.begin_cancel(c, &history)?;
        let route = &self.route;
        let clock = &mut self.clock;
        self.architect.cancel_checked(c, original, |arch| {
            let fresh = clock.access(arch, c, route, ConsumerPurpose::Cancel)?;
            if fresh.key.owner != a.key.owner
                || fresh.key.session != a.key.session
                || fresh.key.consent != a.key.consent
            {
                return Err(Error::Unauthorized);
            }
            Ok(())
        })
    }
}
fn validate_prepare(args: &PrepareArgs, op: &RegisteredOperation, a: &Access) -> Result<()> {
    if args.request.0 == [0; 16] || args.policy.payment != PaymentPolicy::FreeOnly {
        return Err(Error::Unauthorized);
    }
    args.start_window.live(a.now, 0)?;
    args.policy.validate()?;
    if !a.registry.policy.execution.permits(&args.policy)
        || !args.resources.within(&op.profile.bounds)?
    {
        return Err(Error::Unauthorized);
    }
    let requirement = Requirement {
        operation: op.key.operation.clone(),
        profile: op.key.profile.clone(),
        required: args.required.clone(),
        resources: args.resources.clone(),
        inputs: args.inputs.clone(),
        parameters: match &args.parameters {
            ParameterSource::Reference(p) => Some(p.clone()),
            _ => None,
        },
        result_target: args.result_target.clone(),
        start_window: args.start_window.clone(),
        policy: args.policy.clone(),
    };
    requirement.validate()?;
    if !requirement.capability_match(&op.profile.capabilities) {
        return Err(Error::Invalid);
    }
    for r in &args.inputs.0 {
        let spec = op
            .manifest
            .inputs
            .0
            .iter()
            .find(|s| s.schema == r.schema)
            .ok_or(Error::Correlation)?;
        if !spec.permits(r)? {
            return Err(Error::Correlation);
        }
    }
    if op
        .manifest
        .inputs
        .0
        .iter()
        .any(|s| !args.inputs.0.iter().any(|r| r.schema == s.schema))
    {
        return Err(Error::Invalid);
    }
    if let Some(target) = &args.result_target {
        if target.access != DataAccess::PublishResult
            || target.schema != op.manifest.output.schema
            || target.schema_digest != op.manifest.output.definition
        {
            return Err(Error::Correlation);
        }
    }
    match (&args.parameters, &op.manifest.parameters) {
        (ParameterSource::Absent, None) => Ok(()),
        (ParameterSource::Reference(r), Some(s)) if s.permits(r)? => Ok(()),
        (ParameterSource::Fields(fields), Some(_)) => op
            .projection
            .as_ref()
            .ok_or(Error::Unsupported)?
            .validate_fields(fields),
        _ => Err(Error::Invalid),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalStatus {
    pub entry: JournalEntry,
    pub correlation: Option<LeaseCorrelation>,
    /// Present only for the original authenticated, validated settlement.
    /// Absence does not establish stop or release.
    pub settlement: Option<HistoricalSettlement>,
}
/// Minimal settlement projection under the existing historical Status scope.
/// No receipt, proof, digest, result reference or content is disclosed here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalSettlement {
    pub evidence: EvidenceKind,
    pub settled_ms: u64,
    /// The original TerminalAck contains a result digest. This does not
    /// establish publication, content validity or permission to read it.
    pub has_result_digest: bool,
}
/// Authenticated durable publication attestation supplied by the original
/// storage boundary. The SDK does not manufacture or verify storage's
/// cryptographic proof format: LOXI52 must implement that trusted boundary.
/// A digest/boolean from a caller is never sufficient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DurablePublication {
    pub evidence_digest: Digest,
    /// Authenticated original UTC of the committed publication, not read time.
    pub published_ms: u64,
    pub replay_key: DataReplayKey,
    pub commit_digest: Digest,
    pub target: Digest,
    pub reference: PayloadRef,
    pub correlation: LeaseCorrelation,
}
#[derive(Clone)]
pub struct PublicationReadback {
    pub history: RecoveryHistory,
    pub owner_grant: SignedOwnerGrant,
    pub commit: SignedResultCommit,
    pub reference: PayloadRef,
    pub bytes: Vec<u8>,
    pub durable: DurablePublication,
}
/// Privileged historical storage read only. Must authenticate original
/// signature/provenance, exact original scope, consumption and effective
/// durable publication of these bytes, and current independent owner read
/// permission. Must sample fresh time before/after the effect and respect
/// max_bytes BEFORE allocating/disclosing. No default or publish/retry path.
/// Missing implementation: explicit Unavailable, never a manufactured proof.
pub trait PublicationAuthority: ConsumerAuthority {
    fn read_published(
        &mut self,
        credential: &Self::Credential,
        history: &RequestHistory,
        expected: &LeaseCorrelation,
        max_bytes: usize,
    ) -> Result<Option<PublicationReadback>>;
}
pub struct PublishedResult {
    pub reference: PayloadRef,
    pub commit: SignedResultCommit,
    pub bytes: Vec<u8>,
}
pub struct ResultReadback {
    pub entry: JournalEntry,
    pub correlation: Option<LeaseCorrelation>,
    pub settlement: Option<SettlementEvidence>,
    pub publication: Option<PublishedResult>,
    /// A valid terminal/settlement state does not establish publication.
    /// A missing or unverified publication is separately reported.
    pub publication_error: Option<Error>,
}
impl<H: ConsumerAuthority, T: SettlementTransport> ConsumerSession<H, T> {
    pub fn status(
        &mut self,
        c: &H::Credential,
        original: &TaskRequest,
    ) -> Result<Option<HistoricalStatus>> {
        let (_, a) = self.history(c, original, ConsumerPurpose::Status)?;
        let result = self.architect.owner_readback(c, original, None)?;
        let fresh = self.access(c, ConsumerPurpose::Status)?;
        if fresh.key.owner != a.key.owner
            || fresh.key.session != a.key.session
            || fresh.key.consent != a.key.consent
        {
            return Err(Error::Unauthorized);
        }
        result
            .map(|r| {
                // owner_readback already authenticated and checked the exact
                // proof/receipt and their correlation with the original entry.
                // Project only after the fresh Status authorization above.
                let settlement = r
                    .settlement
                    .map(|s| {
                        let ControlBody::SettlementReceipt(receipt) = &s.receipt.message.body
                        else {
                            return Err(Error::Correlation);
                        };
                        Ok(HistoricalSettlement {
                            evidence: receipt.evidence,
                            settled_ms: receipt.settled_ms,
                            has_result_digest: matches!(
                                &s.proof.signed().message.body,
                                ControlBody::TerminalAck(ack) if ack.result.is_some()
                            ),
                        })
                    })
                    .transpose()?;
                Ok(HistoricalStatus {
                    entry: r.entry,
                    correlation: r.correlation,
                    settlement,
                })
            })
            .transpose()
    }
}
impl<H: PublicationAuthority, T: SettlementTransport> ConsumerSession<H, T> {
    pub fn result(
        &mut self,
        c: &H::Credential,
        original: &TaskRequest,
        expected: &LeaseCorrelation,
    ) -> Result<ResultReadback> {
        let (history, a) = self.history(c, original, ConsumerPurpose::Result)?;
        let r = self
            .architect
            .owner_readback(c, original, Some(expected))?
            .ok_or(Error::Uncertain)?;
        let fresh = self.access(c, ConsumerPurpose::Result)?;
        if fresh.key.owner != a.key.owner
            || fresh.key.session != a.key.session
            || fresh.key.consent != a.key.consent
        {
            return Err(Error::Unauthorized);
        }
        let mut out = ResultReadback {
            entry: r.entry,
            correlation: r.correlation,
            settlement: r.settlement,
            publication: None,
            publication_error: None,
        };
        // No publication claimed for a non-terminal or non-successful
        // invocation, nor for tasks which never had a publication target.
        if !matches!(out.entry.state, TaskState::Completed | TaskState::Partial)
            || original.requirement.result_target.is_none()
        {
            return Ok(out);
        }
        let verification = (|| -> Result<PublishedResult> {
            let reg = history.registration.as_ref().ok_or(Error::Unavailable)?;
            check_history_registration(&history, reg, expected)?;
            let settlement = out.settlement.as_ref().ok_or(Error::Uncertain)?;
            let max = usize::try_from(
                reg.registered
                    .manifest
                    .output
                    .max_bytes
                    .min(crate::MAX_BUFFERED_BYTES as u64),
            )
            .map_err(|_| Error::Limit)?;
            let read = self
                .architect
                .host
                .read_published(c, &history, expected, max)?
                .ok_or(Error::Unavailable)?;
            verify_publication(&history, reg, expected, settlement, read, fresh.now, max)
        })();
        // No disclosure if authorization changed during the storage read.
        let final_access = self.access(c, ConsumerPurpose::Result)?;
        if final_access.key.owner != a.key.owner
            || final_access.key.session != a.key.session
            || final_access.key.consent != a.key.consent
        {
            return Err(Error::Unauthorized);
        }
        match verification {
            Ok(p) => out.publication = Some(p),
            Err(e) => out.publication_error = Some(e),
        }
        Ok(out)
    }
}
fn check_history_registration(
    h: &RequestHistory,
    r: &OperationHistory,
    expected: &LeaseCorrelation,
) -> Result<()> {
    r.registered.validate(&h.route)?;
    if r.registry_revision == 0
        || r.registry_digest.0 == [0; 32]
        || r.policy_digest.0 == [0; 32]
        || r.registered.key.profile != h.task.requirement.profile
        || r.registered.key.operation != h.task.requirement.operation
        || expected.profile != h.task.requirement.profile
        || expected.placement.manifest_digest != r.registered.profile.manifest_digest
        || expected.placement.registry_rev != r.registry_revision
    {
        return Err(Error::Correlation);
    }
    Ok(())
}
fn verify_publication(
    h: &RequestHistory,
    r: &OperationHistory,
    expected: &LeaseCorrelation,
    s: &SettlementEvidence,
    read: PublicationReadback,
    now: u64,
    max: usize,
) -> Result<PublishedResult> {
    let PublicationReadback {
        history,
        owner_grant,
        commit,
        reference,
        bytes,
        durable,
    } = read;
    if bytes.len() > max {
        return Err(Error::Limit);
    }
    history.validate(now)?;
    let original = history.start_records()?.ok_or(Error::Correlation)?;
    let barrier = history.barrier.as_ref().ok_or(Error::Correlation)?;
    let intent = history.intent.as_ref().ok_or(Error::Correlation)?;
    intent.bind_grant(&history.admission.body, &owner_grant)?;
    let target = h
        .task
        .requirement
        .result_target
        .as_ref()
        .ok_or(Error::Correlation)?;
    let ControlBody::TerminalAck(ack) = &s.proof.signed().message.body else {
        return Err(Error::Correlation);
    };
    let ack_result = validate_terminal(
        &history.hold,
        &history.release_records(None),
        s.proof.signed(),
        &s.receipt,
    )?;
    let receipt = checked_receipt(&s.receipt, &s.proof)?;
    commit.validate()?;
    let b = &commit.body;
    b.context.validity.live(durable.published_ms, 0)?;
    let barrier_body =
        ExecutionBarrier::bind_signed(barrier, &original, b.context.validity.issued_ms)?;
    if history.task != h.task
        || owner_grant.body.session != h.original_session
        || LeaseCorrelation::from_hold(&history.hold)? != *expected
        || ack.correlation != *expected
        || !matches!(
            ack.terminal,
            TerminalState::Completed | TerminalState::Partial
        )
        || b.payload != reference
        || b.correlation != *expected
        || b.confirmation_digest != ack.confirmation_digest
        || b.intent_digest != ack.intent_digest
        || Some(b.start_evidence_digest) != ack.start_evidence_digest
        || b.confirmation_digest != intent.confirmation_digest
        || b.intent_digest != digest(intent)?
        || b.start_evidence_digest != digest(barrier)?
        || b.target != digest(target)?
        || b.context.domain != h.route.domain
        || b.context.issuer != h.task.key.owner.authority
        || b.context.purpose != Purpose::ResultPublication
        || b.context.audience != Audience::DataPlane
        || b.context.audience_id != target.service
        || target.access != DataAccess::PublishResult
        || target.schema != r.registered.manifest.output.schema
        || target.schema_digest != r.registered.manifest.output.definition
        || !r.registered.manifest.output.permits(&reference)?
        || durable.published_ms > receipt.settled_ms
        || durable.published_ms > now
        || barrier_body
            .runtime_deadline_ms
            .is_some_and(|d| durable.published_ms >= d)
        || ack_result != Some(reference.content)
        || reference.bytes != bytes.len() as u64
        || hash(&bytes) != reference.content
        || durable.evidence_digest.0 == [0; 32]
        || durable.replay_key != b.replay_key()?
        || durable.commit_digest != digest(&commit)?
        || durable.target != b.target
        || durable.reference != reference
        || durable.correlation != *expected
    {
        return Err(Error::Correlation);
    }
    Ok(PublishedResult {
        reference,
        commit,
        bytes,
    })
}
