//! Contract-only sources: the test host provides registered definition bytes,
//! exact request history and synthetic durable publication attestations.
//! Grid is the pinned real implementation. No physical effect is claimed.
use super::*;
const ARCH: ServiceId = ServiceId([50; 16]);
const AUD: ServiceId = ServiceId([51; 16]);
const PROJECTION:&[u8]=br#"{"type":"object","properties":{"n":{"type":"integer","minimum":0,"maximum":9}},"required":["n"],"additionalProperties":false}"#;
fn definition(schema: &QualifiedId) -> RegisteredDefinition {
    let bytes = format!(
        "schema {}:{}:{}\ncodec exact-test-bytes\nlayout bounded byte string\n",
        schema.domain.0 .0, schema.name.0 .0, schema.version
    )
    .into_bytes();
    RegisteredDefinition {
        schema: schema.clone(),
        digest: sha(&bytes),
        bytes,
    }
}
pub(super) fn bind_definitions(f: &mut Fixture, extra: bool) {
    if extra {
        let domain = &f.task.key.domain.0 .0;
        let schema = support::q(domain, "second");
        f.manifest.inputs.0.push(SchemaSpec {
            schema: schema.clone(),
            definition: sha(b"unused"),
            max_bytes: 1024,
        });
        f.task.requirement.inputs.0.push(PayloadRef {
            id: d(38),
            content: sha(b"second"),
            schema,
            schema_digest: sha(b"unused"),
            bytes: 6,
        });
        let schema = support::q(domain, "params");
        f.manifest.parameters = Some(SchemaSpec {
            schema: schema.clone(),
            definition: sha(b"unused"),
            max_bytes: 1024,
        });
        f.task.requirement.parameters = Some(PayloadRef {
            id: d(39),
            content: sha(br#"{"n":2}"#),
            schema,
            schema_digest: sha(b"unused"),
            bytes: 7,
        });
    }
    f.manifest.inputs.0.sort_by_key(|s| s.schema.clone());
    for spec in f
        .manifest
        .inputs
        .0
        .iter_mut()
        .chain(f.manifest.parameters.iter_mut())
        .chain(std::iter::once(&mut f.manifest.output))
    {
        spec.definition = definition(&spec.schema).digest;
    }
    for r in f
        .task
        .requirement
        .inputs
        .0
        .iter_mut()
        .chain(f.task.requirement.parameters.iter_mut())
    {
        r.schema_digest = definition(&r.schema).digest;
    }
    f.task.requirement.inputs.0[0].content = sha(INPUT);
    f.task.requirement.inputs.0[0].bytes = INPUT.len() as u64;
    f.read_target.schema_digest = definition(&f.read_target.schema).digest;
    f.stage_target.schema_digest = definition(&f.stage_target.schema).digest;
    f.profile.manifest_digest = digest(&f.manifest).unwrap();
    let p = f.profile.reference().unwrap();
    f.task.requirement.profile = p.clone();
    f.policy.profiles = List(vec![p.identity]);
    let mut schemas = f
        .manifest
        .inputs
        .0
        .iter()
        .chain(f.manifest.parameters.iter())
        .chain(std::iter::once(&f.manifest.output))
        .map(|s| s.schema.clone())
        .collect::<Vec<_>>();
    schemas.sort();
    schemas.dedup();
    f.policy.payload_schemas = List(schemas);
    f.provider_policy.rules.0[0].profile = p.clone();
    f.snapshot.node_policy_digest = digest(&f.provider_policy).unwrap();
    f.executor.policy_digest = f.snapshot.node_policy_digest;
    f.provision.profile = p.clone();
    f.provision.manifest_digest = f.profile.manifest_digest;
    f.provision.descriptor_digest = digest(&f.executor).unwrap();
    f.authorization.profile = p;
    f.authorization.manifest_digest = f.profile.manifest_digest;
    f.authorization.descriptor_digest = f.provision.descriptor_digest;
    f.authorization.provision_digest = digest(&f.provision).unwrap();
    f.authorization.node_policy_digest = f.snapshot.node_policy_digest;
    f.authorization.domain_policy_digest = digest(&f.policy).unwrap();
}
fn operation(f: &Fixture) -> RegisteredOperation {
    let mut definitions = f
        .manifest
        .inputs
        .0
        .iter()
        .chain(f.manifest.parameters.iter())
        .chain(std::iter::once(&f.manifest.output))
        .map(|s| definition(&s.schema))
        .collect::<Vec<_>>();
    definitions.sort_by_key(|d| d.schema.clone());
    definitions.dedup_by(|a, b| a.schema == b.schema);
    let projection = f.manifest.parameters.as_ref().map(|p| ArgsProjection {
        schema: p.schema.clone(),
        definition: p.definition,
        bytes: PROJECTION.to_vec(),
        digest: sha(PROJECTION),
    });
    RegisteredOperation {
        key: OperationRef {
            architect: ARCH,
            operation: f.manifest.operation.clone(),
            profile: f.profile.reference().unwrap(),
        },
        profile: f.profile.clone(),
        manifest: f.manifest.clone(),
        definitions,
        projection,
        validity: Validity {
            issued_ms: NOW,
            expires_ms: NOW + 1000,
        },
    }
}
fn filter(domain: &Name) -> OperationFilter {
    OperationFilter {
        domains: List(vec![domain.clone()]),
        operation: None,
        profile: None,
        required: List(vec![]),
    }
}
fn prepare_args(f: &Fixture, handle: Handle, id: u8) -> PrepareArgs {
    let r = &f.task.requirement;
    PrepareArgs {
        request: RequestId([id; 16]),
        operation_handle: handle,
        inputs: r.inputs.clone(),
        parameters: r
            .parameters
            .clone()
            .map(ParameterSource::Reference)
            .unwrap_or(ParameterSource::Absent),
        required: r.required.clone(),
        resources: r.resources.clone(),
        start_window: r.start_window.clone(),
        policy: r.policy.clone(),
        result_target: r.result_target.clone(),
    }
}
#[derive(Default)]
struct State {
    rows: Vec<RegisteredOperation>,
    expected_inputs: Vec<PayloadRef>,
    expected_parameter: Option<PayloadRef>,
    intents: BTreeMap<RequestId, (RegisteredOperation, PrepareArgs, Option<PayloadRef>)>,
    history: BTreeMap<RequestId, RequestHistory>,
    submitted: BTreeMap<RequestId, Offer>,
    cancelled: std::collections::BTreeSet<RequestId>,
    reads: usize,
    data_calls: usize,
    publication: Option<PublicationReadback>,
    extra_profiles: bool,
    retired: bool,
    deny_data: bool,
    deny_result: bool,
    deny_status_after_read: Option<usize>,
    duplicate: bool,
    bad_definition: bool,
    scope_change: bool,
    expire_catalogue: bool,
    expire_submit: bool,
    consent: Option<Digest>,
    session: Option<Digest>,
}
#[derive(Clone)]
struct Host {
    inner: OwnerAuthority,
    state: Rc<RefCell<State>>,
}
impl Host {
    fn new(h: &Harness, f: &Fixture) -> Self {
        Self {
            inner: h.host(f),
            state: Rc::new(RefCell::new(State {
                rows: vec![operation(f)],
                expected_inputs: f.task.requirement.inputs.0.clone(),
                expected_parameter: f.task.requirement.parameters.clone(),
                ..Default::default()
            })),
        }
    }
    fn session(&self) -> ConsumerSession<Self, LocalGrid> {
        ConsumerSession::new(
            Architect::new(self.clone(), self.inner.local.clone()).unwrap(),
            ARCH,
            AUD,
        )
        .unwrap()
    }
}
impl DomainAuthority for Host {
    type Credential = Name;
    fn registry(&mut self) -> Result<DomainRegistry> {
        let mut r = self.inner.registry()?;
        let s = self.state.borrow();
        if s.retired {
            r.profiles.clear();
        } else if s.extra_profiles {
            r.profiles = s
                .rows
                .iter()
                .map(|p| DomainProfile {
                    profile: p.profile.clone(),
                    manifest: p.manifest.clone(),
                })
                .collect();
            r.policy.profiles = List(
                r.profiles
                    .iter()
                    .map(|p| p.profile.reference().unwrap().identity)
                    .collect(),
            );
            r.policy.profiles.0.sort();
            r.policy.profiles.0.dedup();
        }
        Ok(r)
    }
    fn authenticate(&mut self, c: &Name) -> Result<OwnerIdentity> {
        let mut id = self.inner.authenticate(c)?;
        if let Some(session) = self.state.borrow().session {
            let r = self.inner.local.registry.borrow();
            let s = r
                .owners
                .iter()
                .find(|s| s.owner == id.owner && s.session == session)
                .ok_or(Error::Unauthorized)?;
            id.session = s.session;
            id.expires_ms = s.expires_ms;
        }
        Ok(id)
    }
    fn issue_owner_grant(
        &mut self,
        c: &Name,
        id: &OwnerIdentity,
        t: &TaskRequest,
    ) -> Result<SignedOwnerGrant> {
        self.inner.issue_owner_grant(c, id, t)
    }
    fn admission_context(
        &mut self,
        c: &Name,
        t: &TaskRequest,
        g: &SignedOwnerGrant,
    ) -> Result<CredentialContext> {
        self.inner.admission_context(c, t, g)
    }
    fn sign_admission(
        &mut self,
        c: &Name,
        t: &TaskRequest,
        g: &SignedOwnerGrant,
        o: &Offer,
        a: &Admission,
    ) -> Result<SignedAdmission> {
        self.inner.sign_admission(c, t, g, o, a)
    }
}
impl ConsumerAuthority for Host {
    fn consumer_access(
        &mut self,
        c: &Name,
        route: &ConsumerRoute,
        r: &DomainRegistry,
        id: &OwnerIdentity,
        purpose: ConsumerPurpose,
    ) -> Result<ConsumerAccess> {
        let now = self.inner.local.clock.0.get();
        let current = self.authenticate(c)?;
        if route.architect != ARCH
            || route.audience != AUD
            || route.domain != *c
            || route.grid != r.grid
            || route.authority_epoch != r.authority_epoch
            || current.owner != id.owner
            || current.session != id.session
        {
            return Err(Error::Unauthorized);
        }
        let s = self.state.borrow();
        if (purpose == ConsumerPurpose::Result && s.deny_result)
            || (purpose == ConsumerPurpose::Status
                && s.deny_status_after_read
                    .is_some_and(|n| self.inner.local.counts.read.get() >= n))
        {
            return Err(Error::Unauthorized);
        }
        Ok(ConsumerAccess {
            registry_digest: d(74),
            consent_digest: s.consent.unwrap_or(d(75)),
            now_ms: now,
            monotonic_ms: self.inner.local.clock.1.get(),
            expires_ms: now + 5000,
        })
    }
    fn registered_operations(
        &mut self,
        c: &Name,
        _: &ConsumerRoute,
        _: &DomainRegistry,
        f: &OperationFilter,
    ) -> Result<Vec<RegisteredOperation>> {
        if c != &self.inner.domain {
            return Err(Error::Unauthorized);
        }
        let mut s = self.state.borrow_mut();
        if s.retired {
            return Ok(vec![]);
        }
        let mut rows = s
            .rows
            .iter()
            .filter(|r| {
                f.domains.0.contains(&r.key.operation.domain)
                    && f.operation.as_ref().is_none_or(|op| op == &r.key.operation)
                    && f.profile.as_ref().is_none_or(|p| p == &r.key.profile)
                    && f.required
                        .0
                        .iter()
                        .all(|cap| r.profile.capabilities.0.contains(cap))
            })
            .cloned()
            .collect::<Vec<_>>();
        if s.duplicate && !rows.is_empty() {
            rows.push(rows[0].clone());
        }
        if s.bad_definition && !rows.is_empty() {
            rows[0].definitions[0].bytes.push(b'x');
        }
        if s.scope_change {
            s.consent = Some(d(76));
        }
        if s.expire_catalogue {
            self.inner.local.clock.1.set(1000);
        }
        Ok(rows)
    }
    fn prepare_data_once(&mut self, c: &Name, p: &Preparation<'_>) -> Result<Option<PayloadRef>> {
        if c != &self.inner.domain || p.route.domain != *c {
            return Err(Error::Unauthorized);
        }
        let mut s = self.state.borrow_mut();
        s.data_calls += 1;
        if s.deny_data || p.args.inputs.0 != s.expected_inputs {
            return Err(Error::Unauthorized);
        }
        if let Some((op, args, result)) = s.intents.get(&p.args.request) {
            let mut compare = p.args.clone();
            compare.operation_handle = args.operation_handle;
            if *op != *p.operation || compare != *args {
                return Err(Error::Conflict);
            }
            return Ok(result.clone());
        }
        let result = match &p.args.parameters {
            ParameterSource::Absent => None,
            ParameterSource::Reference(r) if s.expected_parameter.as_ref() == Some(r) => {
                Some(r.clone())
            }
            ParameterSource::Reference(_) => return Err(Error::Unauthorized),
            ParameterSource::Fields(v) => {
                let spec = p
                    .operation
                    .manifest
                    .parameters
                    .as_ref()
                    .ok_or(Error::Invalid)?;
                // This is a fixture for the domain's exact bytes; never a product adapter.
                Some(PayloadRef {
                    id: d(53),
                    content: sha(v.bytes()),
                    schema: spec.schema.clone(),
                    schema_digest: spec.definition,
                    bytes: v.bytes().len() as u64,
                })
            }
        };
        s.intents.insert(
            p.args.request,
            (p.operation.clone(), p.args.clone(), result.clone()),
        );
        Ok(result)
    }
    fn remember_prepared(&mut self, c: &Name, h: &RequestHistory) -> Result<()> {
        if c != &self.inner.domain || h.task.key.domain != *c {
            return Err(Error::Unauthorized);
        }
        let mut s = self.state.borrow_mut();
        if !s.intents.contains_key(&h.task.key.request) {
            return Err(Error::Unavailable);
        }
        if s.history
            .get(&h.task.key.request)
            .is_some_and(|old| old != h)
        {
            return Err(Error::Conflict);
        }
        s.history.insert(h.task.key.request, h.clone());
        Ok(())
    }
    fn request_history(
        &mut self,
        c: &Name,
        route: &ConsumerRoute,
        t: &TaskRequest,
        _: ConsumerPurpose,
    ) -> Result<RequestHistory> {
        if c != &self.inner.domain || route.domain != *c {
            return Err(Error::Unauthorized);
        }
        let s = self.state.borrow();
        let h = s.history.get(&t.key.request).ok_or(Error::Unavailable)?;
        if h.task != *t || h.route != *route {
            return Err(Error::Unauthorized);
        }
        Ok(h.clone())
    }
    fn begin_submit(&mut self, c: &Name, h: &RequestHistory, o: &Offer) -> Result<()> {
        if c != &self.inner.domain {
            return Err(Error::Unauthorized);
        }
        let mut s = self.state.borrow_mut();
        if s.history.get(&h.task.key.request) != Some(h)
            || s.submitted.contains_key(&h.task.key.request)
        {
            return Err(Error::Replay);
        }
        s.submitted.insert(h.task.key.request, o.clone());
        if s.expire_submit {
            self.inner
                .local
                .clock
                .1
                .set(self.inner.local.clock.1.get() + 1000);
        }
        Ok(())
    }
    fn begin_cancel(&mut self, c: &Name, h: &RequestHistory) -> Result<()> {
        if c != &self.inner.domain {
            return Err(Error::Unauthorized);
        }
        let mut s = self.state.borrow_mut();
        if s.history.get(&h.task.key.request) != Some(h) || !s.cancelled.insert(h.task.key.request)
        {
            return Err(Error::Replay);
        }
        Ok(())
    }
}
impl PublicationAuthority for Host {
    fn read_published(
        &mut self,
        c: &Name,
        h: &RequestHistory,
        expected: &LeaseCorrelation,
        max: usize,
    ) -> Result<Option<PublicationReadback>> {
        if c != &self.inner.domain || h.task.key != expected.key {
            return Err(Error::Unauthorized);
        }
        let mut s = self.state.borrow_mut();
        s.reads += 1;
        if s.publication.as_ref().is_some_and(|p| p.bytes.len() > max) {
            return Err(Error::Limit);
        }
        Ok(s.publication.clone())
    }
}
fn operation_handle(a: &mut ConsumerSession<Host, LocalGrid>, c: &Name) -> Handle {
    let page = a.operations(c, PageRequest::First(filter(c))).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].availability, Availability::Unknown);
    page.entries[0].handle
}
#[test]
fn generic_two_domains_fields_inputs_scope_and_exact_offer() {
    let h = Harness::build(Some(2000), true, true, false, false, true);
    let b = h.b.as_ref().unwrap();
    let ah = Host::new(&h, &h.a);
    let bh = Host::new(&h, b);
    let mut a = ah.session();
    let mut second = bh.session();
    let ac = &h.a.task.key.domain;
    let bc = &b.task.key.domain;
    let before = h.local.bytes();
    let ha = operation_handle(&mut a, ac);
    let hb = operation_handle(&mut second, bc);
    assert!(second.prepare(bc, prepare_args(b, ha, 8)).is_err());
    let mut missing = prepare_args(b, hb, 8);
    missing.inputs.0.pop();
    assert!(second.prepare(bc, missing).is_err());
    assert_eq!(bh.state.borrow().data_calls, 0);
    let mut absent = prepare_args(b, hb, 9);
    absent.parameters = ParameterSource::Absent;
    assert!(second.prepare(bc, absent).is_err());
    assert_eq!(bh.state.borrow().data_calls, 0);
    let mut cross = prepare_args(b, hb, 8);
    cross.inputs.0[0] = h.a.task.requirement.inputs.0[0].clone();
    assert!(second.prepare(bc, cross).is_err());
    assert_eq!(bh.state.borrow().data_calls, 0);
    let mut invalid = prepare_args(b, hb, 8);
    invalid.parameters = ParameterSource::Fields(BoundedJsonObject::new(br#"{"n":10}"#).unwrap());
    assert!(second.prepare(bc, invalid).is_err());
    assert_eq!(bh.state.borrow().data_calls, 0);
    let mut field = prepare_args(b, hb, 8);
    field.parameters = ParameterSource::Fields(BoundedJsonObject::new(br#"{"n":3}"#).unwrap());
    bh.state.borrow_mut().deny_data = true;
    assert!(second.prepare(bc, field.clone()).is_err());
    bh.state.borrow_mut().deny_data = false;
    let pb = second.prepare(bc, field).unwrap();
    assert_eq!(
        pb.task.requirement.parameters.unwrap().content,
        sha(br#"{"n":3}"#)
    );
    let reference = second.prepare(bc, prepare_args(b, hb, 9)).unwrap();
    assert_eq!(
        reference.task.requirement.parameters,
        b.task.requirement.parameters
    );
    let pa = a.prepare(ac, prepare_args(&h.a, ha, 1)).unwrap();
    let pa2 = a.prepare(ac, prepare_args(&h.a, ha, 2)).unwrap();
    let offers = a.offers(ac, pa.handle).unwrap();
    assert_eq!(offers.len(), 2);
    assert_eq!(h.local.bytes(), before);
    assert!(a.submit(ac, pa2.handle, offers[1].handle).is_err());
    assert!(ah.state.borrow().submitted.is_empty());
    let corr = dispatched(a.submit(ac, pa.handle, offers[1].handle).unwrap());
    let selected = ah.state.borrow().submitted[&pa.task.key.request].clone();
    assert_eq!(
        h.local.capture().history.admission.body.offer_digest,
        digest(&selected).unwrap()
    );
    assert_eq!(corr.key, pa.task.key);
    assert!(a.submit(ac, pa.handle, offers[1].handle).is_err());
    assert_eq!(h.local.counts.dispatch.get(), 1);
}
#[test]
fn catalogue_paging_duplicate_definition_and_frozen_clock() {
    let h = Harness::build(Some(2000), false, false, false, false, true);
    let host = Host::new(&h, &h.a);
    let c = &h.a.task.key.domain;
    {
        let mut s = host.state.borrow_mut();
        let base = s.rows[0].clone();
        for i in 0..17 {
            let mut row = base.clone();
            row.manifest.entrypoint = support::n(&format!("run-{i}"));
            row.profile.manifest_digest = digest(&row.manifest).unwrap();
            row.key.profile = row.profile.reference().unwrap();
            s.rows.push(row);
        }
        s.extra_profiles = true;
    }
    let mut a = host.session();
    let first = a.operations(c, PageRequest::First(filter(c))).unwrap();
    assert_eq!(first.entries.len(), 16);
    let next = first.next.unwrap();
    let mut other = host.session();
    assert!(other.operations(c, PageRequest::Next(next)).is_err());
    let second = a.operations(c, PageRequest::Next(next)).unwrap();
    assert_eq!(second.snapshot, first.snapshot);
    assert_eq!(second.entries.len(), 2);
    assert!(second.next.is_none());
    assert!(a.operations(c, PageRequest::Next(next)).is_err());
    assert!(first
        .entries
        .iter()
        .chain(&second.entries)
        .map(|v| v.key.profile.identity)
        .collect::<Vec<_>>()
        .windows(2)
        .all(|w| w[0] < w[1]));
    host.state.borrow_mut().duplicate = true;
    assert!(a.operations(c, PageRequest::First(filter(c))).is_err());
    host.state.borrow_mut().duplicate = false;
    host.state.borrow_mut().bad_definition = true;
    assert!(a.operations(c, PageRequest::First(filter(c))).is_err());
    host.state.borrow_mut().bad_definition = false;
    host.state.borrow_mut().scope_change = true;
    assert!(a.operations(c, PageRequest::First(filter(c))).is_err());
    host.state.borrow_mut().scope_change = false;
    host.state.borrow_mut().expire_catalogue = true;
    assert!(a.operations(c, PageRequest::First(filter(c))).is_err());
}
#[test]
fn explicit_discard_public_paging_scope_and_retained_handles() {
    let h = Harness::build(Some(2000), false, false, false, false, true);
    let host = Host::new(&h, &h.a);
    let c = &h.a.task.key.domain;
    {
        let mut s = host.state.borrow_mut();
        let base = s.rows[0].clone();
        for i in 0..63 {
            let mut row = base.clone();
            row.manifest.entrypoint = support::n(&format!("run-{i}"));
            row.profile.manifest_digest = digest(&row.manifest).unwrap();
            row.key.profile = row.profile.reference().unwrap();
            s.rows.push(row);
        }
        s.extra_profiles = true;
    }
    let mut expected: Vec<_> = host
        .state
        .borrow()
        .rows
        .iter()
        .map(|r| r.key.profile.identity)
        .collect();
    expected.sort();
    let mut a = host.session();
    let before = h.local.bytes();
    let first = a.operations(c, PageRequest::First(filter(c))).unwrap();
    let retained = first.entries[0].handle;
    let cursor = first.next.unwrap();
    let mut other = host.session();
    let foreign = other
        .operations(c, PageRequest::First(filter(c)))
        .unwrap()
        .entries[0]
        .handle;
    for invalid in [foreign, cursor, first.snapshot] {
        assert_eq!(
            a.discard_operations(c, &[retained, invalid]),
            Err(Error::Unauthorized)
        );
    }
    assert_eq!(
        a.discard_operations(c, &[retained, retained]),
        Err(Error::Invalid)
    );
    assert_eq!(a.discard_operations(c, &[]), Err(Error::Invalid));
    assert_eq!(a.discard_operations(c, &[retained; 129]), Err(Error::Limit));
    let mut seen = Vec::new();
    let snapshot = first.snapshot;
    let mut page = first;
    loop {
        assert_eq!(page.snapshot, snapshot);
        seen.extend(page.entries.iter().map(|r| r.key.profile.identity));
        let discard: Vec<_> = page
            .entries
            .iter()
            .map(|r| r.handle)
            .filter(|h| *h != retained)
            .collect();
        a.discard_operations(c, &discard).unwrap();
        assert_eq!(a.discard_operations(c, &discard), Err(Error::Unauthorized));
        if let Some(next) = page.next {
            page = a.operations(c, PageRequest::Next(next)).unwrap();
            assert!(a.operations(c, PageRequest::Next(next)).is_err());
        } else {
            break;
        }
    }
    assert_eq!(seen, expected);
    // New explicit query is independent; the original retained token is
    // neither silently evicted nor remapped. No cross-session discard.
    let second = a.operations(c, PageRequest::First(filter(c))).unwrap();
    assert_ne!(second.snapshot, snapshot);
    assert_eq!(
        other.discard_operations(c, &[retained]),
        Err(Error::Unauthorized)
    );
    a.discard_operations(c, &[retained]).unwrap();
    assert_eq!(
        a.discard_operations(c, &[retained]),
        Err(Error::Unauthorized)
    );
    let op = second.entries[0].handle;
    host.state.borrow_mut().consent = Some(d(76));
    assert_eq!(a.discard_operations(c, &[op]), Err(Error::Unauthorized));
    assert!(a
        .operations(c, PageRequest::Next(second.next.unwrap()))
        .is_err());
    // A separate fresh session verifies expiry, without rolling back time.
    let mut fresh = host.session();
    let page = fresh.operations(c, PageRequest::First(filter(c))).unwrap();
    h.local.clock.1.set(1000);
    assert_eq!(
        fresh.discard_operations(c, &[page.entries[0].handle]),
        Err(Error::Unauthorized)
    );
    assert!(fresh
        .operations(c, PageRequest::Next(page.next.unwrap()))
        .is_err());
    assert_eq!(h.local.bytes(), before);
}

#[test]
fn discard_operation_does_not_affect_prepared_offer_or_execution() {
    let h = Harness::build(Some(2000), false, false, false, false, true);
    let host = Host::new(&h, &h.a);
    let c = &h.a.task.key.domain;
    let mut a = host.session();
    let op = operation_handle(&mut a, c);
    let retained = operation_handle(&mut a, c);
    let p = a.prepare(c, prepare_args(&h.a, op, 1)).unwrap();
    let offer = a.offers(c, p.handle).unwrap()[0].handle;
    let before = h.local.bytes();
    for wrong in [p.handle, offer] {
        assert_eq!(
            a.discard_operations(c, &[op, wrong]),
            Err(Error::Unauthorized)
        );
    }
    a.discard_operations(c, &[op]).unwrap();
    let calls = host.state.borrow().data_calls;
    assert!(a.prepare(c, prepare_args(&h.a, op, 2)).is_err());
    assert_eq!(host.state.borrow().data_calls, calls);
    assert_eq!(h.local.bytes(), before);
    dispatched(a.submit(c, p.handle, offer).unwrap());
    let running = h.local.bytes();
    a.discard_operations(c, &[retained]).unwrap();
    assert!(a.discard_operations(c, &[op]).is_err());
    assert_eq!(h.local.bytes(), running);
    assert_eq!(h.local.counts.dispatch.get(), 1);
    assert_eq!(h.local.counts.cancel.get(), 0);
}
#[test]
fn lost_ack_original_session_historical_cancel_distinct() {
    let h = Harness::build(Some(2000), false, false, false, false, true);
    let host = Host::new(&h, &h.a);
    let c = &h.a.task.key.domain;
    let mut a = host.session();
    let handle = operation_handle(&mut a, c);
    let p = a.prepare(c, prepare_args(&h.a, handle, 1)).unwrap();
    let offer = a.offers(c, p.handle).unwrap()[0].handle;
    h.local.fault.set(Fault::AdmitLost);
    assert_eq!(
        a.submit(c, p.handle, offer).unwrap(),
        Submission::Uncertain(None)
    );
    h.local.fault.set(Fault::None);
    let before = h.local.bytes();
    drop(a);
    let mut restored = host.session();
    let st = restored.status(c, &p.task).unwrap().unwrap();
    assert_eq!(st.entry.state, TaskState::Pending);
    assert!(st.correlation.is_some());
    assert!(st.settlement.is_none());
    assert_eq!(h.local.bytes(), before);
    let mut wrong = p.task.clone();
    wrong.requirement.inputs.0[0].content = d(99);
    assert!(restored.status(c, &wrong).is_err());
    host.state.borrow_mut().retired = true;
    assert_eq!(restored.status(c, &p.task).unwrap().unwrap(), st);
    h.renew_registry(NOW + 1, |r| {
        r.owners.push(grid::OwnerSession {
            owner: p.task.key.owner.clone(),
            session: d(20),
            expires_ms: NOW + 10000,
        })
    });
    host.state.borrow_mut().session = Some(d(20));
    let mut fresh = host.session();
    assert!(fresh.status(c, &p.task).is_err());
    assert!(fresh
        .result(c, &p.task, st.correlation.as_ref().unwrap())
        .is_err());
    assert!(fresh.cancel(c, &p.task).is_ok());
    assert!(fresh.cancel(c, &p.task).is_err());
    assert_eq!(h.local.counts.cancel.get(), 1);
    assert_eq!(h.local.counts.admit.get(), 1);
}

#[test]
fn exact_child_expiry_and_callback_fence_no_admission() {
    let h = Harness::build(Some(2000), false, false, false, false, true);
    let host = Host::new(&h, &h.a);
    let c = &h.a.task.key.domain;
    let mut a = host.session();
    let handle = operation_handle(&mut a, c);
    let mut args = prepare_args(&h.a, handle, 1);
    args.start_window.expires_ms = NOW + 100;
    let p = a.prepare(c, args).unwrap();
    let offer = a.offers(c, p.handle).unwrap()[0].handle;
    let before = h.local.bytes();
    h.local.clock.1.set(100);
    assert!(a.submit(c, p.handle, offer).is_err());
    assert!(host.state.borrow().submitted.is_empty());
    assert_eq!(h.local.bytes(), before);
    h.local.clock.1.set(99);
    assert!(a.operations(c, PageRequest::First(filter(c))).is_err());
    h.local.clock.1.set(100);
    let mut fresh = host.session();
    let handle = operation_handle(&mut fresh, c);
    let p = fresh.prepare(c, prepare_args(&h.a, handle, 2)).unwrap();
    let offer = fresh.offers(c, p.handle).unwrap()[0].handle;
    host.state.borrow_mut().expire_submit = true;
    // Persisting the intent crosses the original snapshot's mono deadline.
    assert_eq!(
        fresh.submit(c, p.handle, offer).unwrap(),
        Submission::Uncertain(None)
    );
    assert!(fresh.submit(c, p.handle, offer).is_err());
    assert_eq!(h.local.counts.admit.get(), 0);
    assert_eq!(h.local.bytes(), before);
}
#[test]
fn historical_publication_requires_exact_durable_evidence_and_retired_profile() {
    let h = Harness::build(Some(2000), false, false, false, false, true);
    let host = Host::new(&h, &h.a);
    let c = &h.a.task.key.domain;
    let mut a = host.session();
    let handle = operation_handle(&mut a, c);
    let p = a.prepare(c, prepare_args(&h.a, handle, 1)).unwrap();
    let offer = a.offers(c, p.handle).unwrap()[0].handle;
    let corr = dispatched(a.submit(c, p.handle, offer).unwrap());
    let barrier = h.local.record_barrier(true);
    let capture = h.local.capture();
    let intent = capture.history.intent.as_ref().unwrap();
    let r = payload(&h.a, true, OUTPUT);
    let target = p.task.requirement.result_target.as_ref().unwrap();
    let commit = publication(&data_request(&capture, target), 92, r.clone(), NOW);
    let ack = control(
        ControlBody::TerminalAck(TerminalAck {
            correlation: corr.clone(),
            confirmation_digest: intent.confirmation_digest,
            intent_digest: digest(intent).unwrap(),
            start_evidence_digest: Some(digest(&barrier).unwrap()),
            terminal: TerminalState::Completed,
            evidence: EvidenceKind::OriginalProcessStopped,
            evidence_digest: d(82),
            result: Some(r.content),
            stopped_custody_rev: intent.confirmed_custody_rev + 2,
            stopped_ms: NOW,
        }),
        corr.placement.host,
        NOW,
        NOW + 200,
    );
    let receipt = h
        .local
        .g
        .borrow_mut()
        .settle(ReleaseProof::Ack(ack), None)
        .unwrap();
    host.state.borrow_mut().retired = true;
    let mut restored = host.session();
    let no = restored.result(c, &p.task, &corr).unwrap();
    assert!(no.publication.is_none());
    assert_eq!(no.publication_error, Some(Error::Unavailable));
    assert_eq!(no.settlement.unwrap().receipt, receipt);
    let durable = DurablePublication {
        evidence_digest: d(77),
        published_ms: NOW,
        replay_key: commit.body.replay_key().unwrap(),
        commit_digest: digest(&commit).unwrap(),
        target: commit.body.target,
        reference: r.clone(),
        correlation: corr.clone(),
    };
    let proof = PublicationReadback {
        history: capture.history,
        owner_grant: capture.grant,
        commit,
        reference: r,
        bytes: OUTPUT.to_vec(),
        durable,
    };
    host.state.borrow_mut().publication = Some(proof.clone());
    let good = restored.result(c, &p.task, &corr).unwrap();
    assert_eq!(good.publication.unwrap().bytes, OUTPUT);
    let before = h.local.bytes();
    for mutation in 0..7 {
        let mut bad = proof.clone();
        match mutation {
            0 => bad.durable.evidence_digest = d(0),
            1 => bad.durable.commit_digest = d(8),
            2 => bad.reference.id = d(8),
            3 => bad.bytes[0] ^= 1,
            4 => bad.commit.body.start_evidence_digest = d(8),
            5 => bad.durable.published_ms = NOW + 1,
            _ => bad.durable.target = d(8),
        }
        host.state.borrow_mut().publication = Some(bad);
        let read = restored.result(c, &p.task, &corr).unwrap();
        assert!(read.publication.is_none());
        assert!(read.publication_error.is_some());
        assert_eq!(read.settlement.unwrap().receipt, receipt);
    }
    host.state.borrow_mut().publication = Some(proof);
    host.state
        .borrow_mut()
        .history
        .get_mut(&p.task.key.request)
        .unwrap()
        .registration = None;
    let missing = restored.result(c, &p.task, &corr).unwrap();
    assert!(missing.publication.is_none());
    assert_eq!(missing.settlement.unwrap().receipt, receipt);
    assert_eq!(h.local.bytes(), before);
    assert_eq!(h.local.counts.dispatch.get(), 1);
}

// This generic consumer compiles without a PublicationAuthority bound.
fn status_only<H: ConsumerAuthority, T: SettlementTransport>(
    session: &mut ConsumerSession<H, T>,
    credential: &H::Credential,
    task: &TaskRequest,
) -> Result<Option<HistoricalStatus>> {
    session.status(credential, task)
}

#[test]
fn historical_settlement_status_without_result_permission() {
    for terminal in [TerminalState::Completed, TerminalState::Failed] {
        let h = Harness::build(Some(2000), false, false, false, false, true);
        let host = Host::new(&h, &h.a);
        host.state.borrow_mut().deny_result = true;
        let c = &h.a.task.key.domain;
        let mut a = host.session();
        let handle = operation_handle(&mut a, c);
        let p = a.prepare(c, prepare_args(&h.a, handle, 1)).unwrap();
        // Authenticated Grid absence is distinct from missing request history.
        let absent = h.local.bytes();
        assert_eq!(status_only(&mut a, c, &p.task).unwrap(), None);
        let mut unknown = p.task.clone();
        unknown.key.request = RequestId([99; 16]);
        assert_eq!(status_only(&mut a, c, &unknown), Err(Error::Unavailable));
        assert_eq!(h.local.bytes(), absent);

        let offer = a.offers(c, p.handle).unwrap()[0].handle;
        let corr = dispatched(a.submit(c, p.handle, offer).unwrap());
        let pending = status_only(&mut a, c, &p.task).unwrap().unwrap();
        assert_eq!(pending.correlation.as_ref(), Some(&corr));
        assert!(pending.settlement.is_none());
        let barrier = h.local.record_barrier(true);
        let capture = h.local.capture();
        let intent = capture.history.intent.as_ref().unwrap();
        let has_result_digest = terminal == TerminalState::Completed;
        let ack = control(
            ControlBody::TerminalAck(TerminalAck {
                correlation: corr.clone(),
                confirmation_digest: intent.confirmation_digest,
                intent_digest: digest(intent).unwrap(),
                start_evidence_digest: Some(digest(&barrier).unwrap()),
                terminal,
                evidence: EvidenceKind::OriginalProcessStopped,
                evidence_digest: d(82),
                result: has_result_digest.then(|| sha(OUTPUT)),
                stopped_custody_rev: intent.confirmed_custody_rev + 2,
                stopped_ms: NOW,
            }),
            corr.placement.host,
            NOW,
            NOW + 200,
        );
        let receipt = h
            .local
            .g
            .borrow_mut()
            .settle(ReleaseProof::Ack(ack), None)
            .unwrap();
        let original_receipt = terminal_receipt(&receipt);
        host.state.borrow_mut().retired = true;
        // Missing registration history does not invalidate an independently
        // authorized settlement. Read after the original receipt time.
        host.state
            .borrow_mut()
            .history
            .get_mut(&p.task.key.request)
            .unwrap()
            .registration = None;
        advance(&h.local.clock, NOW + 1);
        drop(a);
        let mut restored = host.session();
        let before = h.local.bytes();
        let counts = &h.local.counts;
        let effects = (
            counts.sign.get(),
            counts.propose.get(),
            counts.admit.get(),
            counts.confirm.get(),
            counts.dispatch.get(),
            counts.cancel.get(),
            counts.settle.get(),
            counts.recovery_read.get(),
        );
        let reads = counts.read.get();
        let status = status_only(&mut restored, c, &p.task).unwrap().unwrap();
        assert_eq!(counts.read.get(), reads + 1);
        assert_eq!(status.correlation.as_ref(), Some(&corr));
        assert_eq!(
            status.entry.state,
            if has_result_digest {
                TaskState::Completed
            } else {
                TaskState::Failed
            }
        );
        assert_eq!(
            status.settlement,
            Some(HistoricalSettlement {
                evidence: original_receipt.evidence,
                settled_ms: original_receipt.settled_ms,
                has_result_digest,
            })
        );
        assert_eq!(
            original_receipt.evidence,
            EvidenceKind::OriginalProcessStopped
        );
        assert_eq!(original_receipt.settled_ms, NOW);
        // The independent Result scope is actually denied; no storage call.
        assert!(matches!(
            restored.result(c, &p.task, &corr),
            Err(Error::Unauthorized)
        ));
        assert_eq!(host.state.borrow().reads, 0);

        // A contradictory receipt cannot produce a projected settlement.
        h.local.fault.set(Fault::WrongReceipt);
        assert!(status_only(&mut restored, c, &p.task).is_err());
        h.local.fault.set(Fault::MissingOwnerReceipt);
        assert_eq!(
            status_only(&mut restored, c, &p.task),
            Err(Error::Uncertain)
        );
        h.local.fault.set(Fault::None);
        // Revoke Status consent at the read boundary, after the atomic read
        // but before the final ConsumerSession authorization.
        host.state.borrow_mut().deny_status_after_read = Some(counts.read.get() + 1);
        assert_eq!(
            status_only(&mut restored, c, &p.task),
            Err(Error::Unauthorized)
        );
        host.state.borrow_mut().deny_status_after_read = None;
        assert_eq!(h.local.bytes(), before);
        assert_eq!(
            (
                counts.sign.get(),
                counts.propose.get(),
                counts.admit.get(),
                counts.confirm.get(),
                counts.dispatch.get(),
                counts.cancel.get(),
                counts.settle.get(),
                counts.recovery_read.get()
            ),
            effects
        );

        // A registered but different logical session cannot read the original.
        h.renew_registry(NOW + 2, |r| {
            r.owners.push(grid::OwnerSession {
                owner: p.task.key.owner.clone(),
                session: d(20),
                expires_ms: NOW + 10000,
            })
        });
        let before = h.local.bytes();
        host.state.borrow_mut().session = Some(d(20));
        let mut foreign = host.session();
        let reads = counts.read.get();
        assert_eq!(
            status_only(&mut foreign, c, &p.task),
            Err(Error::Unauthorized)
        );
        assert_eq!(counts.read.get(), reads);
        assert_eq!(host.state.borrow().reads, 0);
        assert_eq!(h.local.bytes(), before);
    }
}
#[test]
fn projection_strict_json_and_bounded_disjoint_union() {
    let spec = support::q("domain-a", "params");
    let projection = |bytes: &[u8]| ArgsProjection {
        schema: spec.clone(),
        definition: d(1),
        bytes: bytes.to_vec(),
        digest: sha(bytes),
    };
    let p = projection(PROJECTION);
    assert!(p.validate().is_ok());
    for bytes in [
        br#"{"n":1,"n":2}"#.as_slice(),
        br#"{"n":-0}"#,
        br#"{"n":1e0}"#,
        br#"{"n":1.0}"#,
        br#"{"n":9007199254740992}"#,
        br#"{"n":{"x":1,"x":2}}"#,
        br#"{"n":1} null"#,
    ] {
        assert!(BoundedJsonObject::new(bytes).is_err(), "{:?}", bytes);
    }
    for bytes in [
        br#"{"n":10}"#.as_slice(),
        br#"{"n":1,"x":0}"#,
        br#"{}"#,
        br#"{"n":"1"}"#,
    ] {
        assert!(p
            .validate_fields(&BoundedJsonObject::new(bytes).unwrap())
            .is_err());
    }
    assert!(p
        .validate_fields(&BoundedJsonObject::new(br#"{"n":9}"#).unwrap())
        .is_ok());
    let union=br#"{"oneOf":[{"type":"object","properties":{"kind":{"type":"string","maxLength":10,"enum":["a"]}},"required":["kind"],"additionalProperties":false},{"type":"object","properties":{"kind":{"type":"string","maxLength":10,"enum":["b"]}},"required":["kind"],"additionalProperties":false}]}"#;
    assert!(projection(union).validate().is_ok());
    let overlapping = String::from_utf8(union.to_vec())
        .unwrap()
        .replace("\"b\"", "\"a\"");
    assert!(projection(overlapping.as_bytes()).validate().is_err());
    assert!(projection(br#"{"type":"object","properties":{},"required":[],"additionalProperties":false,"$ref":"x"}"#).validate().is_err());
    let mut bad = p;
    bad.digest = d(99);
    assert!(bad.validate().is_err());
    assert!(BoundedJsonObject::new(&vec![b' '; 32769]).is_err());
    assert!("00000000000000000000000000000000"
        .parse::<Handle>()
        .is_err());
    assert!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        .parse::<Handle>()
        .is_err());
}
