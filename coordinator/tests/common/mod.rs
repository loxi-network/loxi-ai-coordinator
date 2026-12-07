#![allow(dead_code)]
use loxi_ai_coordinator::{ai, core as c, *};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const NOW: u64 = 10_000;
pub fn d(n: u8) -> c::Digest {
    c::Digest([n; 32])
}
pub fn id(n: u8) -> String {
    hex(&d(n).0)
}
pub fn owner(n: u8) -> c::Owner {
    c::Owner {
        authority: c::AuthorityId([1; 16]),
        kind: c::OwnerKind::Client,
        subject: c::OwnerId([n; 16]),
    }
}
pub fn profile(n: u8) -> ai::ProfileDescriptor {
    let label = |f, s: &str| Some(ai::LabelField::commitment(f, s).unwrap());
    ai::ProfileDescriptor {
        declaration: ai::ModelDeclaration {
            selector: label(ai::LabelField::Selector, &format!("fixture-{n}")),
            artifact: Some(d(n)),
            version: label(ai::LabelField::Version, "v1"),
            quantization: label(ai::LabelField::Quantization, "q4"),
            runtime: label(ai::LabelField::Runtime, "llama.cpp"),
            runtime_version: label(ai::LabelField::RuntimeVersion, "v1"),
            context_tokens: Some(4096),
            input_modalities: Some(ai::List(vec![ai::Modality::Text])),
            output_modalities: Some(ai::List(vec![ai::Modality::Text])),
            operations: Some(ai::List(vec![ai::Operation::Llm])),
            ..Default::default()
        },
    }
}
pub fn profile_id(n: u8) -> String {
    hex(&profile(n).reference().unwrap().identity.0)
}
pub fn payload(n: u8, text: &str) -> c::PayloadRef {
    ai::PayloadFormat::TextPlain
        .reference(d(n), ai::content_digest(text.as_bytes()), text.len() as u64)
        .unwrap()
}
fn cpu() -> c::ResourceAmount {
    c::ResourceAmount {
        kind: c::ResourceKind::Cpu,
        unit: c::Unit::Millicores,
        amount: 1000,
    }
}
pub fn spec(protocol: Protocol) -> MissionSpec {
    MissionSpec {
        scope: Scope {
            mission: "mission-1".into(),
            owner: CoreFrame(owner(2)),
            session: id(3),
        },
        principal: PrincipalSelection {
            registration: "selected-principal".into(),
            location: Location::Remote,
            protocol,
        },
        allow_network: true,
        allow_delegation: true,
        allow_async: true,
        allow_mailbox: true,
        allow_result_inputs: false,
        preferences: "prefer local, never widen consent".into(),
        allowed_profiles: None,
        allowed_selectors: None,
        network_filter: AiFrame(ai::ProfileFilter::default()),
        local_choices: vec![],
        resources: CoreFrame(c::ResourceBounds {
            minimum: c::List(vec![cpu()]),
        }),
        principal_context: vec![CoreFrame(payload(5, "private history"))],
        allowed_inputs: vec![CoreFrame(payload(6, "explicit context"))],
        deadline_ms: NOW + 60_000,
    }
}
pub fn local_spec(protocol: Protocol) -> MissionSpec {
    let mut s = spec(protocol);
    s.allow_network = false;
    s.principal.location = Location::Local;
    s.local_choices = vec![LocalChoice {
        alias: "local-1".into(),
        descriptor: AiFrame(profile(10)),
    }];
    s
}
pub fn page(profiles: &[u8], offset: u32, total: u32, snapshot: u8, now: u64) -> Outcome {
    let mut rows: Vec<_> = profiles
        .iter()
        .map(|n| {
            let descriptor = profile(*n);
            (
                ai::CatalogueEntry {
                    profile: descriptor.public_projection().unwrap(),
                    validity: c::Validity {
                        issued_ms: now,
                        expires_ms: now + 10_000,
                    },
                    oldest_announced_ms: now - 100,
                    oldest_observed_ms: now - 50,
                    providers: ai::ProviderObservation {
                        providers: 1,
                        idle: 1,
                        held: 0,
                        unavailable: 0,
                        unknown: 0,
                        slots_total: Some(1),
                        slots_available: Some(1),
                    },
                    cohort_evidence: ai::CohortEvidenceStatus::Unknown,
                    cohorts: ai::List(vec![]),
                },
                AiFrame(descriptor),
            )
        })
        .collect();
    rows.sort_by_key(|(e, _)| e.profile.reference.identity);
    let (entries, descriptors): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
    Outcome::Discovered {
        page: AiFrame(ai::CataloguePage {
            snapshot: d(snapshot),
            validity: c::Validity {
                issued_ms: now,
                expires_ms: now + 10_000,
            },
            coverage: ai::CatalogueCoverage {
                accepted_workers: total,
                rejected_workers: 0,
                expired_or_unknown_workers: 0,
                active_offers: total,
                grouped_offers: total,
                unresolved_offers: 0,
            },
            offset,
            total_matches: total,
            entries: ai::List(entries),
        }),
        descriptors,
    }
}
pub fn task(task_id: &str, n: u8, local: bool) -> TaskArgs {
    TaskArgs {
        task_id: task_id.into(),
        target: if local {
            Target::Local {
                alias: "local-1".into(),
                profile: profile_id(n),
            }
        } else {
            Target::Network {
                profile: profile_id(n),
            }
        },
        objective: format!("objective {task_id}"),
        expected_result: Some("text answer".into()),
        parameters: OperationArgs::Llm {
            max_output_tokens: 32,
        },
        inputs: vec![InputArgs {
            id: id(6),
            role: InputRole::Context,
        }],
        outputs: vec![OutputArgs {
            kind: OutputKind::Text,
            media_type: "text/plain".into(),
            max_bytes: 128,
        }],
        required_capabilities: vec![],
        runtime_ms: 8_000,
        retry_of: None,
    }
}
pub fn call(id: &str, action: Action) -> Call {
    Call {
        id: id.into(),
        action,
    }
}
pub fn reply(protocol: Protocol, calls: Vec<Call>) -> Outcome {
    let mut native = Vec::new();
    let mut js = Vec::new();
    for c in calls {
        let v = serde_json::to_value(c.action).unwrap();
        let name = v["name"].as_str().unwrap();
        native.push(NativeCall {
            id: c.id.clone(),
            name: name.into(),
            arguments: v["args"].to_string(),
        });
        js.push(json!({"id":c.id,"name":name,"arguments":v["args"]}));
    }
    Outcome::Decision {
        reply: match protocol {
            Protocol::NativeTools => PrincipalReply::NativeTools {
                finish: Finish::ToolCalls,
                content: None,
                calls: native,
            },
            Protocol::Json => PrincipalReply::Json {
                finish: Finish::Stop,
                content: json!({"calls":js,"answer":null}).to_string(),
            },
        },
    }
}
pub fn answer(protocol: Protocol, text: &str) -> Outcome {
    Outcome::Decision {
        reply: match protocol {
            Protocol::NativeTools => PrincipalReply::NativeTools {
                finish: Finish::Stop,
                content: Some(text.into()),
                calls: vec![],
            },
            Protocol::Json => PrincipalReply::Json {
                finish: Finish::Stop,
                content: json!({"calls":[],"answer":text}).to_string(),
            },
        },
    }
}
pub fn hold(task: &TaskBinding, n: u8) -> c::Hold {
    let r = &task.request.0;
    c::Hold {
        key: r.key.clone(),
        semantic_digest: r.semantic_digest().unwrap(),
        lease: c::LeaseId([n; 16]),
        admission_digest: d(n),
        worker: c::WorkerId([1; 16]),
        epoch: c::EpochId([2; 16]),
        report: c::ReportId([3; 16]),
        connection: c::ConnectionId([4; 16]),
        grid: c::ServiceId([5; 16]),
        resources: c::ResourceClaim {
            slices: c::List(vec![c::ResourceSlice {
                host: c::HostId([n; 16]),
                resource: c::ResourceId([n; 16]),
                quantity: cpu(),
                atoms: c::List(vec![c::ResourceId([n; 16])]),
            }]),
        },
        recovery_commitment: d(9),
        fence: u64::from(n),
        slot_state: c::SlotState::Held,
    }
}
pub fn report(task: &TaskBinding, n: u8, status: ai::ResultStatus) -> ai::ResultReport {
    ai::ResultReport {
        key: task.request.0.key.clone(),
        request_digest: task.request.0.semantic_digest().unwrap(),
        profile: task.request.0.requirement.profile.clone(),
        operation: ai::Operation::Llm,
        status,
        outputs: ai::List(vec![ai::ResultOutput {
            kind: ai::OutputKind::Text,
            payload: payload(n, "verified output"),
        }]),
        error: None,
    }
}
pub fn update(task: &TaskBinding, progress: TaskProgress) -> Outcome {
    Outcome::Task {
        update: TaskUpdate {
            task_id: task.args.task_id.clone(),
            request: task.request.clone(),
            progress,
        },
    }
}
pub fn running(task: &TaskBinding, n: u8) -> Outcome {
    update(
        task,
        TaskProgress::Running {
            binding: if task.args.target.local() {
                Binding::Local { invocation: id(n) }
            } else {
                Binding::Network {
                    hold: CoreFrame(hold(task, n)),
                }
            },
        },
    )
}
pub fn completed(task: &TaskBinding, n: u8, now: u64) -> Outcome {
    let r = report(task, n + 1, ai::ResultStatus::Completed);
    if task.args.target.local() {
        return update(
            task,
            TaskProgress::LocalStopped {
                invocation: id(n),
                evidence: id(n + 2),
                report: AiFrame(r),
            },
        );
    }
    let h = hold(task, n);
    let ack = c::TerminalAck {
        correlation: c::LeaseCorrelation::from_hold(&h).unwrap(),
        terminal: c::TerminalState::Completed,
        evidence: c::EvidenceKind::OriginalProcessStopped,
        evidence_digest: d(n + 2),
        result: Some(ai::digest(&r).unwrap()),
    };
    let receipt = c::SettlementReceipt {
        correlation: ack.correlation.clone(),
        receipt: c::ReceiptId([n; 16]),
        proof_digest: c::digest(&ack).unwrap(),
        evidence_digest: ack.evidence_digest,
        evidence: ack.evidence,
        settled_ms: now,
    };
    update(
        task,
        TaskProgress::NetworkAck {
            hold: CoreFrame(h),
            ack: CoreFrame(ack),
            receipt: CoreFrame(receipt),
            report: Some(AiFrame(r)),
        },
    )
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Allow,
    Deny,
    AfterErr,
    PanicAfter,
    PersistAfter,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PersistFault {
    None,
    Before,
    After,
}
pub struct FixtureHost {
    pub clock: Clock,
    pub scope: Scope,
    pub journal: Option<(u64, Vec<u8>)>,
    pub gate: Gate,
    pub persist_fault: PersistFault,
    pub access: bool,
    pub dispatch_access: bool,
    pub control_access: bool,
    pub clock_at_gate: Option<Clock>,
    pub result_access: bool,
    pub view_access: bool,
    pub executions: usize,
    pub next: Option<Dispatch>,
    pub tasks: BTreeMap<String, TaskBinding>,
    pub principal_views: BTreeMap<u32, (usize, Vec<TaskView>)>,
    pub verified_principal_views: Vec<(u32, usize, Vec<TaskView>)>,
}
impl FixtureHost {
    pub fn new(s: &MissionSpec) -> Self {
        Self {
            clock: Clock {
                utc_ms: NOW,
                monotonic_ms: 100,
            },
            scope: s.scope.clone(),
            journal: None,
            gate: Gate::Allow,
            persist_fault: PersistFault::None,
            access: true,
            dispatch_access: true,
            control_access: true,
            clock_at_gate: None,
            result_access: true,
            view_access: true,
            executions: 0,
            next: None,
            tasks: BTreeMap::new(),
            principal_views: BTreeMap::new(),
            verified_principal_views: vec![],
        }
    }
    pub fn immediate(&mut self, outcome: Outcome) {
        self.next = Some(Dispatch::Immediate(outcome));
    }
    pub fn pending(&mut self) {
        self.next = Some(Dispatch::Pending);
    }
    pub fn task(&self, id: &str) -> TaskBinding {
        self.tasks[id].clone()
    }
    pub fn bytes(&self) -> Vec<u8> {
        self.journal.as_ref().unwrap().1.clone()
    }
    fn snapshot(&self) -> Value {
        serde_json::from_slice(&self.journal.as_ref().unwrap().1).unwrap()
    }
    pub fn state(&self, effect: u32) -> String {
        self.snapshot()["effects"][(effect - 1) as usize]["state"]
            .as_str()
            .unwrap()
            .into()
    }
}
impl Host for FixtureHost {
    fn authorize(&mut self, spec: &MissionSpec, access: Access) -> Result<Clock> {
        if !self.access
            || spec.scope != self.scope
            || (access == Access::Dispatch && !self.dispatch_access)
            || (access == Access::Cancel && !self.control_access)
        {
            return Err(Error::Unauthorized);
        }
        Ok(self.clock)
    }
    fn persist(
        &mut self,
        scope: &Scope,
        expected: Option<u64>,
        revision: u64,
        bytes: &[u8],
    ) -> Result<()> {
        if scope != &self.scope || self.journal.as_ref().map(|r| r.0) != expected {
            return Err(Error::Conflict);
        }
        let fault = std::mem::replace(&mut self.persist_fault, PersistFault::None);
        if fault == PersistFault::Before {
            return Err(Error::Persistence);
        }
        self.journal = Some((revision, bytes.to_vec()));
        if fault == PersistFault::After {
            return Err(Error::Persistence);
        }
        Ok(())
    }
    fn load(&mut self, scope: &Scope, max: usize) -> Result<Vec<u8>> {
        if !self.access || scope != &self.scope {
            return Err(Error::Unauthorized);
        }
        let bytes = self.journal.as_ref().ok_or(Error::Correlation)?.1.clone();
        if bytes.len() > max {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
    fn with_effect(
        &mut self,
        effect: &EffectView<'_>,
        op: impl FnOnce(&mut dyn Executor) -> Result<()>,
    ) -> Result<()> {
        if !self.access || effect.key.scope != self.scope || self.gate == Gate::Deny {
            return Err(Error::Unauthorized);
        }
        let control = matches!(
            effect.effect,
            Effect::Stop { .. }
                | Effect::Action {
                    call: Call {
                        action: Action::CancelTask(_),
                        ..
                    }
                }
        );
        if (control && !self.control_access) || (!control && !self.dispatch_access) {
            return Err(Error::Unauthorized);
        }
        if let Some(clock) = self.clock_at_gate.take() {
            self.clock = clock;
        }
        assert_eq!(self.state(effect.key.sequence), "issued");
        if effect.deadline_ms.is_some_and(|d| self.clock.utc_ms >= d)
            || effect
                .monotonic_deadline_ms
                .is_some_and(|d| self.clock.monotonic_ms >= d)
        {
            return Err(Error::Stale);
        }
        op(self)?;
        match self.gate {
            Gate::AfterErr => Err(Error::Uncertain),
            Gate::PanicAfter => panic!("synthetic gate unwind after effect"),
            Gate::PersistAfter => {
                self.persist_fault = PersistFault::After;
                Ok(())
            }
            _ => Ok(()),
        }
    }
    fn verify_result(&mut self, effect: &EffectView<'_>, _: &Outcome) -> Result<Clock> {
        if !self.result_access || effect.key.scope != self.scope {
            return Err(Error::Unauthorized);
        }
        if let Some(p) = &effect.principal {
            self.verified_principal_views.push((
                effect.key.sequence,
                p.tools.len(),
                p.tasks.clone(),
            ));
        }
        Ok(self.clock)
    }
    fn authorize_view(&mut self, spec: &MissionSpec, _: &MissionView) -> Result<()> {
        if !self.view_access || spec.scope != self.scope {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
impl Executor for FixtureHost {
    fn execute(&mut self, effect: Execution<'_>) -> Result<Dispatch> {
        assert_eq!(self.state(effect.key.sequence), "issued");
        self.executions += 1;
        if let Some(t) = effect.task {
            assert!(effect.principal.is_none());
            self.tasks.insert(t.args.task_id.clone(), t.clone());
        }
        if let Some(p) = effect.principal {
            assert!(effect.task.is_none() && effect.search.is_none());
            assert_eq!(p.selection.registration, "selected-principal");
            self.principal_views
                .insert(effect.key.sequence, (p.tools.len(), p.tasks.clone()));
            let _ = p.contract();
        }
        self.next.take().ok_or(Error::Unsupported)
    }
}
pub fn turn(engine: &mut Engine, host: &mut FixtureHost, outcome: Outcome) -> Result<EffectKey> {
    let key = engine.advance(host)?;
    host.immediate(outcome);
    engine.dispatch(&key, host)?;
    Ok(key)
}
pub fn one(engine: &Engine, host: &mut FixtureHost) -> EffectKey {
    let ready = engine.ready(host).unwrap();
    assert_eq!(ready.len(), 1);
    ready[0].clone()
}
pub fn discover(engine: &mut Engine, host: &mut FixtureHost, protocol: Protocol, n: u8) {
    turn(
        engine,
        host,
        reply(
            protocol,
            vec![call(
                "discover",
                Action::DiscoverOffers(SearchArgs {
                    available: Some(true),
                    ..Default::default()
                }),
            )],
        ),
    )
    .unwrap();
    let key = one(engine, host);
    host.immediate(page(&[n], 0, 1, 90, host.clock.utc_ms));
    assert_eq!(engine.dispatch(&key, host), Ok(EffectState::Resolved));
}
pub fn state(engine: &Engine, host: &mut FixtureHost, id: &str) -> TaskState {
    engine
        .inspect(host)
        .unwrap()
        .tasks
        .iter()
        .find(|t| t.task_id == id)
        .unwrap()
        .state
}

// Used by both native tests and the actual WASM runtime fixture.
pub fn portable_smoke(protocol: Protocol) {
    let s = local_spec(protocol);
    let mut host = FixtureHost::new(&s);
    let mut e = Engine::create(s, &mut host).unwrap();
    let chosen = task("local-task", 10, true);
    turn(
        &mut e,
        &mut host,
        reply(protocol, vec![call("spawn", Action::SpawnAgent(chosen))]),
    )
    .unwrap();
    let k = one(&e, &mut host);
    host.pending();
    assert_eq!(e.dispatch(&k, &mut host), Ok(EffectState::Waiting));
    let t = host.task("local-task");
    let running = running(&t, 30);
    assert_eq!(e.receive(&k, &running, &mut host), Ok(EffectState::Waiting));
    let complete = completed(&t, 30, host.clock.utc_ms);
    assert_eq!(
        e.receive(&k, &complete, &mut host),
        Ok(EffectState::Resolved)
    );
    assert_eq!(state(&e, &mut host, "local-task"), TaskState::Completed);
    turn(
        &mut e,
        &mut host,
        answer(protocol, "final by selected Principal"),
    )
    .unwrap();
    assert_eq!(e.inspect(&mut host).unwrap().phase, Phase::Answered);
    assert_eq!(host.executions, 3);
    let scope = host.scope.clone();
    let mut restored = Engine::restore(&scope, &mut host).unwrap();
    assert_eq!(
        restored.inspect(&mut host).unwrap().phase,
        Phase::RecoveryOnly
    );
    assert_eq!(
        state(&restored, &mut host, "local-task"),
        TaskState::Completed
    );
    assert_eq!(restored.dispatch(&k, &mut host), Err(Error::RecoveryOnly));
}
