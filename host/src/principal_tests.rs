//! B1 synthetic transport/authority fixtures, no network or credentials.
use super::*;
use crate::principal as p;
use coordinator::{hex, Failure, Observation, ProtocolContract};
use serde_json::{json, Value};
use std::collections::VecDeque;

const MODEL: &str = "fixture/exact-model";
const CONTEXT: &str = "principal-private-context";
const DELEGATE_ONLY: &str = "delegate-only-private-input";
const OUTPUT: &str = "verified fixture result";
fn reference(n: u8, text: &str) -> c::PayloadRef {
    ai::PayloadFormat::TextPlain
        .reference(
            c::Digest([n; 32]),
            ai::content_digest(text.as_bytes()),
            text.len() as u64,
        )
        .unwrap()
}
fn remote(protocol: Protocol) -> MissionSpec {
    let mut s = spec();
    s.principal.location = Location::Remote;
    s.principal.protocol = protocol;
    s.allow_network = true;
    s.allow_mailbox = true;
    s.principal_context = vec![CoreFrame(reference(51, CONTEXT))];
    s.allowed_inputs = vec![CoreFrame(reference(52, DELEGATE_ONLY))];
    s
}
fn registration(s: &MissionSpec) -> p::Registration {
    p::Registration {
        selection: s.principal.clone(),
        model: MODEL.into(),
        endpoint_binding: [91; 32],
    }
}
fn http(value: Value) -> p::TransportOutcome {
    p::TransportOutcome::Http {
        status: 200,
        body: serde_json::to_vec(&value).unwrap(),
    }
}
fn response(finish: &str, message: Value) -> p::TransportOutcome {
    http(json!({"model":MODEL,"choices":[{"index":0,"finish_reason":finish,"message":message}]}))
}
fn answer_for(protocol: Protocol) -> p::TransportOutcome {
    let content = if protocol == Protocol::Json {
        r#"{"calls":[],"answer":"done"}"#
    } else {
        "done"
    };
    response(
        "stop",
        json!({"role":"assistant","content":content,"reasoning":"discarded metadata"}),
    )
}
fn task_args() -> Value {
    json!({"task_id":"task-1","target":{"location":"local","alias":"local-1","profile":hex(&profile().reference().unwrap().identity.0)},
        "objective":"fixture work","parameters":{"operation":"llm","max_output_tokens":16},
        "inputs":[{"id":hex(&[52;32]),"role":"context"}],"outputs":[{"kind":"text","media_type":"text/plain","max_bytes":128}],
        "required_capabilities":[],"runtime_ms":8000})
}
fn native_tool(name: &str, raw: &str) -> p::TransportOutcome {
    response(
        "tool_calls",
        json!({"role":"assistant","tool_calls":[{"id":"call-1","type":"function","function":{"name":name,"arguments":raw}}]}),
    )
}
fn json_tool(name: &str, raw: &str) -> p::TransportOutcome {
    let content = format!(
        r#"{{"calls":[{{"id":"call-1","name":"{name}","arguments":{raw}}}],"answer":null}}"#
    );
    response("stop", json!({"role":"assistant","content":content}))
}
fn action(protocol: Protocol, name: &str, raw: &str) -> p::TransportOutcome {
    match protocol {
        Protocol::NativeTools => native_tool(name, raw),
        Protocol::Json => json_tool(name, raw),
    }
}

#[derive(Default)]
struct State {
    responses: VecDeque<p::TransportOutcome>,
    bodies: Vec<Value>,
    evidence: Vec<(EffectKey, Outcome)>,
    contexts: usize,
    outputs: usize,
    delegates: usize,
    result_checks: usize,
    deny_outer: bool,
    deny_gate: bool,
    deny_exchange: bool,
    deny_completion: bool,
    deny_result: bool,
    corrupt_context: bool,
    wrong_correlation: bool,
    withhold_output: bool,
    corrupt_output: bool,
    output_fault: Option<OutputFault>,
}
#[derive(Clone, Copy)]
enum OutputFault {
    SubstitutedDigest,
    WrongId,
    WrongSchema,
    WrongSize,
    DenyProvenance,
}
type Shared = Arc<Mutex<State>>;
struct Gate {
    shared: Shared,
    path: PathBuf,
    registration: p::Registration,
}
impl p::ProviderGate for Gate {
    fn authorize(
        &mut self,
        call: &p::CallContext<'_>,
        view: &coordinator::PrincipalView<'_>,
    ) -> Result<()> {
        assert!(call.registration == &self.registration);
        assert!(view.selection == &self.registration.selection);
        if self.shared.lock().unwrap().deny_gate {
            return Err(Error::Unauthorized);
        }
        // Exercise private snapshot extraction against the exact frozen
        // Principal projection, with only in-memory mutations to test
        // task/report/provenance mismatches (no on-disk tampering).
        if !view.tasks.iter().all(|task| task.outputs.is_empty()) {
            let bytes = fs::read(&self.path).unwrap();
            let revision = serde_json::from_slice::<Value>(&bytes).unwrap()["revision"]
                .as_u64()
                .unwrap();
            let read = || header(&bytes, &call.key.scope, revision).unwrap();
            let original = read().principal_outputs(view, call.key.sequence).unwrap();
            assert_eq!(original.len(), 1);
            for case in 0..5 {
                let mut changed = read();
                match case {
                    0 => changed.tasks[0].binding.args.task_id = "other-task".into(),
                    1 => {
                        changed.tasks[0].original = Some(Binding::Local {
                            invocation: hex(&[99; 32]),
                        })
                    }
                    2 => {
                        let Some(TaskProgress::LocalStopped { report, .. }) =
                            &mut changed.tasks[0].terminal
                        else {
                            panic!("expected fixture terminal")
                        };
                        report.0.request_digest = c::Digest([99; 32]);
                    }
                    3 => changed.tasks[0].terminal = None,
                    _ => {
                        let record = changed
                            .effects
                            .iter_mut()
                            .find(|r| matches!(r.observation, Some(Observation::Task { .. })))
                            .unwrap();
                        let Some(Observation::Task { task }) = &mut record.observation else {
                            unreachable!()
                        };
                        task.task_id = "other-task".into();
                    }
                }
                assert!(changed.principal_outputs(view, call.key.sequence).is_err());
            }
        }
        Ok(())
    }
    fn read_context(
        &mut self,
        _: &p::CallContext<'_>,
        r: &c::PayloadRef,
        max: usize,
    ) -> Result<Vec<u8>> {
        let mut s = self.shared.lock().unwrap();
        s.contexts += 1;
        assert!(*r == reference(51, CONTEXT));
        assert!(max >= CONTEXT.len());
        Ok(if s.corrupt_context {
            b"bad".to_vec()
        } else {
            CONTEXT.as_bytes().to_vec()
        })
    }
    fn read_output(
        &mut self,
        _: &p::CallContext<'_>,
        task: &str,
        r: &OutputView,
        max: usize,
    ) -> Result<Option<p::MaterializedOutput>> {
        let mut s = self.shared.lock().unwrap();
        s.outputs += 1;
        assert_eq!(task, "task-1");
        assert_eq!(r.id, hex(&[53; 32]));
        assert!(max >= OUTPUT.len());
        if s.withhold_output {
            return Ok(None);
        }
        if let Some(fault) = s.output_fault {
            let mut r = reference(53, OUTPUT);
            let mut bytes = OUTPUT.as_bytes().to_vec();
            match fault {
                OutputFault::SubstitutedDigest => {
                    bytes = vec![b'X'; bytes.len()];
                    r.content = ai::content_digest(&bytes);
                }
                OutputFault::WrongId => r.id = c::Digest([99; 32]),
                OutputFault::WrongSchema => r.schema = ai::PayloadFormat::FileCsv.schema(),
                OutputFault::WrongSize => {
                    bytes.push(b'x');
                    r.bytes = bytes.len() as u64;
                    r.content = ai::content_digest(&bytes);
                }
                OutputFault::DenyProvenance => return Err(Error::Unauthorized),
            }
            return Ok(Some(p::MaterializedOutput {
                reference: r,
                bytes,
            }));
        }
        Ok(Some(p::MaterializedOutput {
            reference: reference(53, OUTPUT),
            bytes: if s.corrupt_output {
                b"bad".to_vec()
            } else {
                OUTPUT.as_bytes().to_vec()
            },
        }))
    }
    fn exchange(&mut self, request: &p::Request) -> Result<p::Completion> {
        let mut s = self.shared.lock().unwrap();
        if s.deny_exchange {
            return Err(Error::Unauthorized);
        }
        assert!(request.correlation.registration == self.registration);
        assert_eq!(
            request.correlation.request_digest,
            anchor::digest(&[b"LOXI-PRINCIPAL-REQUEST-V1", &request.body])
        );
        assert_eq!(request.correlation.deadline_ms, NOW.utc_ms + 60_000);
        assert_eq!(
            request.correlation.monotonic_deadline_ms,
            NOW.monotonic_ms + 60_000
        );
        let disk: Value = serde_json::from_slice(&fs::read(&self.path).unwrap()).unwrap();
        assert_eq!(
            disk["effects"][(request.correlation.key.sequence - 1) as usize]["state"],
            "issued"
        );
        let raw = std::str::from_utf8(&request.body).unwrap();
        assert!(!raw.contains(DELEGATE_ONLY));
        assert!(!raw.contains("fixture-mission"));
        assert!(!raw.contains("fixture-principal"));
        assert!(!raw.contains(&hex(&[3; 32])));
        assert!(!raw.contains(&hex(&[91; 32])));
        assert!(!raw.contains(&hex(&[51; 32])));
        assert!(!raw.contains(&hex(&ai::content_digest(OUTPUT.as_bytes()).0)));
        assert!(!raw.contains(&hex(&[54; 32])));
        assert!(!raw.contains(&hex(&[55; 32])));
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body["model"], MODEL);
        assert_eq!(body["stream"], false);
        s.bodies.push(body);
        let mut correlation = request.correlation.clone();
        if s.wrong_correlation {
            correlation.key.sequence += 1;
        }
        let outcome = s.responses.pop_front().ok_or(Error::Unsupported)?;
        Ok(p::Completion {
            correlation,
            outcome,
        })
    }
    fn verify_completion(
        &mut self,
        req: &p::Request,
        completion: &p::Completion,
        normalized: &Outcome,
    ) -> Result<()> {
        let mut s = self.shared.lock().unwrap();
        assert!(req.correlation == completion.correlation);
        if s.deny_completion {
            return Err(Error::Unauthorized);
        }
        s.evidence
            .push((req.correlation.key.clone(), normalized.clone()));
        Ok(())
    }
}
struct Policy {
    spec: MissionSpec,
    shared: Shared,
}
struct Delegate {
    shared: Shared,
}
impl Executor for Delegate {
    fn execute(&mut self, e: Execution<'_>) -> Result<Dispatch> {
        // A real Engine action, with synthetic task execution/stop evidence.
        assert!(e.principal.is_none());
        let Effect::Action { call } = e.effect else {
            panic!("unexpected delegated effect")
        };
        if matches!(call.action, Action::DiscoverOffers(_)) {
            assert!(e.search.is_some());
            assert!(e.task.is_none());
            let descriptor = profile();
            let validity = c::Validity {
                issued_ms: NOW.utc_ms,
                expires_ms: NOW.utc_ms + 10_000,
            };
            let public = descriptor.public_projection().unwrap();
            let outcome = Outcome::Discovered {
                page: AiFrame(ai::CataloguePage {
                    snapshot: c::Digest([57; 32]),
                    validity: validity.clone(),
                    coverage: ai::CatalogueCoverage {
                        accepted_workers: 1,
                        rejected_workers: 0,
                        expired_or_unknown_workers: 0,
                        active_offers: 1,
                        grouped_offers: 1,
                        unresolved_offers: 0,
                    },
                    offset: 0,
                    total_matches: 1,
                    entries: ai::List(vec![ai::CatalogueEntry {
                        profile: public,
                        validity,
                        oldest_announced_ms: NOW.utc_ms - 100,
                        oldest_observed_ms: NOW.utc_ms - 50,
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
                    }]),
                }),
                descriptors: vec![AiFrame(descriptor)],
            };
            self.shared
                .lock()
                .unwrap()
                .evidence
                .push((e.key.clone(), outcome.clone()));
            return Ok(Dispatch::Immediate(outcome));
        }
        assert!(e.search.is_none());
        assert!(matches!(call.action, Action::SpawnAgent(_)));
        let task = e.task.unwrap();
        assert_eq!(task.args.inputs.len(), 1);
        self.shared.lock().unwrap().delegates += 1;
        let report = ai::ResultReport {
            key: task.request.0.key.clone(),
            request_digest: task.request.0.semantic_digest().unwrap(),
            profile: task.request.0.requirement.profile.clone(),
            operation: ai::Operation::Llm,
            status: ai::ResultStatus::Completed,
            outputs: ai::List(vec![ai::ResultOutput {
                kind: ai::OutputKind::Text,
                payload: reference(53, OUTPUT),
            }]),
            error: None,
        };
        let outcome = Outcome::Task {
            update: TaskUpdate {
                task_id: task.args.task_id.clone(),
                request: task.request.clone(),
                progress: TaskProgress::LocalStopped {
                    invocation: hex(&[54; 32]),
                    evidence: hex(&[55; 32]),
                    report: AiFrame(report),
                },
            },
        };
        // Running binding must precede local stop. Return running and test
        // explicitly delivers the authenticated synthetic terminal later.
        self.shared
            .lock()
            .unwrap()
            .evidence
            .push((e.key.clone(), outcome));
        Ok(Dispatch::Immediate(Outcome::Task {
            update: TaskUpdate {
                task_id: task.args.task_id.clone(),
                request: task.request.clone(),
                progress: TaskProgress::Running {
                    binding: Binding::Local {
                        invocation: hex(&[54; 32]),
                    },
                },
            },
        }))
    }
}
impl Authority for Policy {
    fn authorize_open(&mut self, s: &Scope, _: OpenMode) -> Result<()> {
        if s != &self.spec.scope {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn authorize(&mut self, s: &MissionSpec, _: Access) -> Result<Clock> {
        if s != &self.spec {
            return Err(Error::Unauthorized);
        }
        Ok(NOW)
    }
    fn with_snapshot(
        &mut self,
        _: &MissionSpec,
        _: Option<u64>,
        _: u64,
        _: &[u8],
        op: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        op()
    }
    fn with_effect(
        &mut self,
        _: &EffectView<'_>,
        op: impl FnOnce(&mut dyn Executor, EdgeAuthorization) -> Result<()>,
    ) -> Result<()> {
        if self.shared.lock().unwrap().deny_outer {
            return Err(Error::Unauthorized);
        }
        op(
            &mut Delegate {
                shared: self.shared.clone(),
            },
            EdgeAuthorization::Execution(NOW),
        )
    }
    fn verify_result(&mut self, v: &EffectView<'_>, outcome: &Outcome) -> Result<Clock> {
        let mut s = self.shared.lock().unwrap();
        s.result_checks += 1;
        if s.deny_result {
            return Err(Error::Unauthorized);
        }
        if s.evidence
            .iter()
            .any(|(key, o)| key == &v.key && o == outcome)
        {
            return Ok(NOW);
        }
        if let Outcome::Task { update } = outcome {
            if v.task.is_some_and(|t| update.request == t.request)
                && matches!(&update.progress,TaskProgress::Running { binding:Binding::Local{invocation} } if invocation==&hex(&[54;32]))
            {
                return Ok(NOW);
            }
        }
        Err(Error::Correlation)
    }
    fn authorize_view(&mut self, _: &MissionSpec, _: &MissionView) -> Result<()> {
        Ok(())
    }
}
fn setup(t: &Temp, s: MissionSpec, state: State) -> (NativeMission<FixtureAnchor, Policy>, Shared) {
    let shared = Arc::new(Mutex::new(state));
    let reg = registration(&s);
    let gate = Gate {
        shared: shared.clone(),
        path: t.mission(&s.scope).join("snapshot.v1"),
        registration: reg.clone(),
    };
    let m = NativeMission::create_with_principal_provider(
        &t.0,
        s.clone(),
        FixtureAnchor::new(),
        Policy {
            spec: s,
            shared: shared.clone(),
        },
        reg,
        Box::new(gate),
    )
    .unwrap();
    (m, shared)
}
fn with_responses(responses: Vec<p::TransportOutcome>) -> State {
    State {
        responses: responses.into(),
        ..State::default()
    }
}
fn projection(body: &Value) -> Value {
    serde_json::from_str(body["messages"][1]["content"].as_str().unwrap()).unwrap()
}
fn assert_contract(body: &Value, s: &MissionSpec) {
    let view = coordinator::PrincipalView {
        selection: &s.principal,
        preferences: &s.preferences,
        context: &s.principal_context,
        local_profiles: s
            .local_choices
            .iter()
            .map(|c| coordinator::LocalProfileView {
                alias: c.alias.clone(),
                profile: c.descriptor.0.public_projection().unwrap(),
            })
            .collect(),
        allowed_inputs: vec![],
        tools: vec![],
        tasks: vec![],
        allow_network: s.allow_network,
        allow_delegation: s.allow_delegation,
        allow_async: s.allow_async,
        allow_mailbox: s.allow_mailbox,
    };
    match view.contract() {
        ProtocolContract::NativeTools(tools) => {
            assert!(body.get("response_format").is_none());
            assert_eq!(body["tools"],json!(tools.into_iter().map(|t|json!({"type":"function","function":{"name":t.name,"description":t.description,"parameters":t.parameters}})).collect::<Vec<_>>()));
        }
        ProtocolContract::Json(schema) => {
            assert!(body.get("tools").is_none());
            assert_eq!(body["response_format"], json!({"type":"json_object"}));
            let text = body["messages"][0]["content"].as_str().unwrap();
            assert!(text.ends_with(&schema.to_string()));
        }
    }
}
fn failure(m: &mut NativeMission<FixtureAnchor, Policy>, code: Failure) {
    let v = m.inspect().unwrap();
    assert_eq!(v.phase, Phase::Failed);
    assert!(v
        .effects
        .iter()
        .any(|e| matches!(e.observation,Some(Observation::Failure{code:c}) if c==code)));
    assert!(m.advance().is_err());
}

#[test]
fn b1_actual_engine_native_and_json_exact_contract_result_and_no_replay() {
    for protocol in [Protocol::NativeTools, Protocol::Json] {
        let t = Temp::new();
        let s = remote(protocol);
        let (mut m, shared) = setup(
            &t,
            s.clone(),
            with_responses(vec![
                action(protocol, "spawn_agent", &task_args().to_string()),
                answer_for(protocol),
            ]),
        );
        let first = m.advance().unwrap();
        assert_eq!(m.dispatch(&first).unwrap(), EffectState::Resolved);
        assert!(m.dispatch(&first).is_err());
        let key = m.ready().unwrap().pop().unwrap();
        assert_eq!(m.dispatch(&key).unwrap(), EffectState::Waiting);
        let terminal = shared
            .lock()
            .unwrap()
            .evidence
            .iter()
            .find(|(k, _)| k == &key)
            .unwrap()
            .1
            .clone();
        assert_eq!(m.receive(&key, &terminal).unwrap(), EffectState::Resolved);
        let next = m.advance().unwrap();
        assert_eq!(m.dispatch(&next).unwrap(), EffectState::Resolved);
        assert_eq!(m.inspect().unwrap().answer.as_deref(), Some("done"));
        let prior = shared
            .lock()
            .unwrap()
            .evidence
            .iter()
            .find(|(k, _)| k == &next)
            .unwrap()
            .1
            .clone();
        assert_eq!(m.receive(&next, &prior).unwrap(), EffectState::Resolved);
        let st = shared.lock().unwrap();
        assert_eq!(st.bodies.len(), 2);
        assert_eq!(st.delegates, 1);
        assert_eq!(st.contexts, 2);
        assert_eq!(st.outputs, 1);
        assert_eq!(st.result_checks, 5);
        assert_contract(&st.bodies[0], &s);
        assert_contract(&st.bodies[1], &s);
        let first_view = projection(&st.bodies[0]);
        assert_eq!(first_view["preferences"], s.preferences);
        assert_eq!(first_view["context"][0]["text"], CONTEXT);
        assert_eq!(first_view["allowed_inputs"][0]["id"], hex(&[52; 32]));
        let next_view = projection(&st.bodies[1]);
        assert_eq!(next_view["result_data"][0]["text"], OUTPUT);
        assert_eq!(next_view["tasks"][0]["state"], "completed");
        assert_eq!(
            next_view["prior_observations"][0]["observation"]["task"]["state"],
            "completed"
        );
    }
}
#[test]
fn b1_raw_duplicate_arguments_reach_authoritative_engine_unchanged() {
    for protocol in [Protocol::NativeTools, Protocol::Json] {
        let t = Temp::new();
        let raw = r#"{ "available": true, "available": false }"#;
        let (mut m, shared) = setup(
            &t,
            remote(protocol),
            with_responses(vec![action(protocol, "discover_offers", raw)]),
        );
        let k = m.advance().unwrap();
        assert!(m.dispatch(&k).is_err());
        failure(&mut m, Failure::InvalidResponse);
        let st = shared.lock().unwrap();
        assert_eq!(st.bodies.len(), 1);
        assert_eq!(st.delegates, 0);
        match &st.evidence[0].1 {
            Outcome::Decision {
                reply: PrincipalReply::NativeTools { calls, .. },
            } => assert_eq!(calls[0].arguments, raw),
            Outcome::Decision {
                reply: PrincipalReply::Json { content, .. },
            } => assert!(content.contains(raw)),
            _ => panic!("raw decision did not reach engine"),
        }
    }
}
#[test]
fn b1_typed_failures_and_invalid_envelopes_are_single_attempt() {
    let cases = vec![
        (
            p::TransportOutcome::Http {
                status: 429,
                body: b"private provider error".to_vec(),
            },
            Failure::RateLimited,
        ),
        (
            p::TransportOutcome::Http {
                status: 307,
                body: vec![],
            },
            Failure::Unavailable,
        ),
        (
            p::TransportOutcome::Http {
                status: 403,
                body: vec![],
            },
            Failure::Unauthorized,
        ),
        (p::TransportOutcome::Timeout, Failure::Timeout),
        (p::TransportOutcome::Uncertain, Failure::Uncertain),
        (p::TransportOutcome::Unsupported, Failure::Unsupported),
        (p::TransportOutcome::Truncated, Failure::InvalidResponse),
        (
            p::TransportOutcome::Http {
                status: 200,
                body: b"{".to_vec(),
            },
            Failure::InvalidResponse,
        ),
        (
            response("length", json!({"role":"assistant","content":"partial"})),
            Failure::InvalidResponse,
        ),
        (
            response("unknown", json!({"role":"assistant","content":"x"})),
            Failure::Unsupported,
        ),
        (
            response("stop", json!({"role":"assistant"})),
            Failure::InvalidResponse,
        ),
        (
            response("tool_calls", json!({"role":"assistant","tool_calls":[]})),
            Failure::InvalidResponse,
        ),
        (
            http(
                json!({"model":"other","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"bad"}}]}),
            ),
            Failure::InvalidResponse,
        ),
        (
            http(json!({"model":MODEL,"choices":[[0,"stop",{"role":"assistant","content":"x"}]]})),
            Failure::InvalidResponse,
        ),
        (
            p::TransportOutcome::Http {
                status: 200,
                body: format!(r#"{{"model":"{MODEL}","model":"{MODEL}","choices":[]}}"#)
                    .into_bytes(),
            },
            Failure::InvalidResponse,
        ),
    ];
    for (response, code) in cases {
        let t = Temp::new();
        let (mut m, shared) = setup(
            &t,
            remote(Protocol::NativeTools),
            with_responses(vec![response]),
        );
        let k = m.advance().unwrap();
        assert_eq!(m.dispatch(&k).unwrap(), EffectState::Unknown);
        failure(&mut m, code);
        assert!(m.dispatch(&k).is_err());
        assert_eq!(shared.lock().unwrap().bodies.len(), 1);
    }
}
#[test]
fn b1_consent_correlation_bounds_and_result_authority_fail_closed() {
    for case in 0..9 {
        let t = Temp::new();
        let mut st = with_responses(vec![answer_for(Protocol::NativeTools)]);
        match case {
            0 => st.deny_outer = true,
            1 => st.deny_gate = true,
            2 => st.corrupt_context = true,
            3 => st.deny_exchange = true,
            4 => st.wrong_correlation = true,
            5 => st.deny_completion = true,
            6 => st.deny_result = true,
            7 => {
                st.responses = vec![p::TransportOutcome::Http {
                    status: 200,
                    body: vec![b'x'; p::MAX_RESPONSE_BYTES + 1],
                }]
                .into()
            }
            _ => {}
        }
        let mut s = remote(Protocol::NativeTools);
        if case == 8 {
            s.principal_context = vec![CoreFrame(
                ai::PayloadFormat::TextPlain
                    .reference(
                        c::Digest([51; 32]),
                        c::Digest([56; 32]),
                        (p::MAX_REQUEST_BYTES + 1) as u64,
                    )
                    .unwrap(),
            )];
        }
        let (mut m, shared) = setup(&t, s, st);
        let k = m.advance().unwrap();
        let _ = m.dispatch(&k);
        assert!(m.inspect().unwrap().answer.is_none());
        assert!(m.advance().is_err());
        assert!(m.dispatch(&k).is_err());
        let st = shared.lock().unwrap();
        assert_eq!(st.bodies.len(), usize::from((4..=7).contains(&case)));
        if case < 4 || case == 8 {
            assert_eq!(st.result_checks, 0);
        }
        if case == 8 {
            assert_eq!(st.contexts, 0);
        }
    }
}
#[test]
fn b1_local_only_and_registration_mismatch_rejected_before_store() {
    for case in 0..3 {
        let t = Temp::new();
        let mut s = remote(Protocol::NativeTools);
        if case == 0 {
            s.allow_network = false;
            s.principal.location = Location::Local;
        }
        let mut reg = registration(&s);
        if case == 1 {
            reg.selection.protocol = Protocol::Json;
        }
        if case == 2 {
            reg.selection.registration = "different".into();
        }
        let shared = Arc::new(Mutex::new(State::default()));
        let gate = Gate {
            shared: shared.clone(),
            path: t.mission(&s.scope).join("snapshot.v1"),
            registration: reg.clone(),
        };
        assert!(NativeMission::create_with_principal_provider(
            &t.0,
            s.clone(),
            FixtureAnchor::new(),
            Policy {
                spec: s.clone(),
                shared: shared.clone()
            },
            reg,
            Box::new(gate)
        )
        .is_err());
        assert!(!t.mission(&s.scope).exists());
        assert_eq!(shared.lock().unwrap().bodies.len(), 0);
    }
}
#[test]
fn b1_withheld_or_corrupted_result_does_not_leak_bytes() {
    for corrupt in [false, true] {
        let t = Temp::new();
        let mut st = with_responses(vec![
            native_tool("spawn_agent", &task_args().to_string()),
            answer_for(Protocol::NativeTools),
        ]);
        st.withhold_output = !corrupt;
        st.corrupt_output = corrupt;
        let (mut m, shared) = setup(&t, remote(Protocol::NativeTools), st);
        let k = m.advance().unwrap();
        m.dispatch(&k).unwrap();
        let key = m.ready().unwrap().pop().unwrap();
        m.dispatch(&key).unwrap();
        let terminal = shared
            .lock()
            .unwrap()
            .evidence
            .iter()
            .find(|(k, _)| k == &key)
            .unwrap()
            .1
            .clone();
        m.receive(&key, &terminal).unwrap();
        let k = m.advance().unwrap();
        let _ = m.dispatch(&k);
        let st = shared.lock().unwrap();
        if corrupt {
            assert_eq!(st.bodies.len(), 1);
        } else {
            assert_eq!(
                projection(&st.bodies[1])["result_data"][0]["disclosure"],
                "withheld"
            );
            assert!(!st.bodies[1].to_string().contains(OUTPUT));
        }
    }
}

#[test]
fn b1_public_catalogue_observation_and_pagination_id_without_private_snapshot() {
    let t = Temp::new();
    let (mut m, shared) = setup(
        &t,
        remote(Protocol::NativeTools),
        with_responses(vec![
            native_tool("discover_offers", r#"{"available":true}"#),
            answer_for(Protocol::NativeTools),
        ]),
    );
    let first = m.advance().unwrap();
    assert_eq!(m.dispatch(&first).unwrap(), EffectState::Resolved);
    let discover = m.ready().unwrap().pop().unwrap();
    assert_eq!(m.dispatch(&discover).unwrap(), EffectState::Resolved);
    let next = m.advance().unwrap();
    assert_eq!(m.dispatch(&next).unwrap(), EffectState::Resolved);
    let s = shared.lock().unwrap();
    let view = projection(&s.bodies[1]);
    let tool = &view["prior_observations"][0];
    assert_eq!(tool["effect_id"], discover.sequence);
    let o = &tool["observation"];
    assert_eq!(o["kind"], "catalogue");
    assert_eq!(o["has_next"], false);
    assert_eq!(o["coverage"]["grouped_offers"], 1);
    assert_eq!(
        o["entries"][0]["profile"]["profile"],
        hex(&profile().reference().unwrap().identity.0)
    );
    assert_eq!(o["entries"][0]["profile"]["capabilities"], json!(["chat"]));
    assert_eq!(
        o["entries"][0]["aggregate_availability"]["slots_available"],
        1
    );
    assert!(o.get("snapshot").is_none());
    assert!(!s.bodies[1].to_string().contains(&hex(&[57; 32])));
    assert!(!s.bodies[1].to_string().contains(&hex(&[5; 32])));
}

#[test]
fn b1_r2_original_report_reference_is_authoritative_in_both_protocols() {
    for protocol in [Protocol::NativeTools, Protocol::Json] {
        for fault in [
            OutputFault::SubstitutedDigest,
            OutputFault::WrongId,
            OutputFault::WrongSchema,
            OutputFault::WrongSize,
            OutputFault::DenyProvenance,
        ] {
            let t = Temp::new();
            let mut st = with_responses(vec![
                action(protocol, "spawn_agent", &task_args().to_string()),
                answer_for(protocol),
            ]);
            st.output_fault = Some(fault);
            let (mut m, shared) = setup(&t, remote(protocol), st);
            let first = m.advance().unwrap();
            assert_eq!(m.dispatch(&first).unwrap(), EffectState::Resolved);
            let task = m.ready().unwrap().pop().unwrap();
            assert_eq!(m.dispatch(&task).unwrap(), EffectState::Waiting);
            let terminal = shared
                .lock()
                .unwrap()
                .evidence
                .iter()
                .find(|(k, _)| k == &task)
                .unwrap()
                .1
                .clone();
            m.receive(&task, &terminal).unwrap();
            let next = m.advance().unwrap();
            assert_eq!(m.dispatch(&next).unwrap(), EffectState::Unknown);
            assert!(m.inspect().unwrap().answer.is_none());
            assert!(m.dispatch(&next).is_err());
            assert!(m.advance().is_err());
            let st = shared.lock().unwrap();
            assert_eq!(st.bodies.len(), 1);
            assert_eq!(st.outputs, 1);
            assert_eq!(st.responses.len(), 1);
        }
    }
}

#[test]
fn b1_r2_explicit_completion_discriminator_and_no_delta() {
    for protocol in [Protocol::NativeTools, Protocol::Json] {
        for case in 0..9 {
            let t = Temp::new();
            let content = if protocol == Protocol::Json {
                r#"{"calls":[],"answer":"done"}"#
            } else {
                "done"
            };
            let mut envelope = json!({"model":MODEL,"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":content}}]});
            match case {
                0 => {}
                1 => envelope["object"] = json!("chat.completion"),
                2 => envelope["object"] = json!("chat.completion.chunk"),
                3 => envelope["object"] = json!(null),
                4 => envelope["object"] = json!(17),
                5 => envelope["object"] = json!({}),
                6 => envelope["object"] = json!("unknown"),
                7 => envelope["choices"][0]["delta"] = json!({"content":"partial"}),
                _ => envelope["choices"][0]["delta"] = json!(null),
            }
            let (mut m, shared) = setup(&t, remote(protocol), with_responses(vec![http(envelope)]));
            let k = m.advance().unwrap();
            let result = m.dispatch(&k).unwrap();
            if case < 2 {
                assert_eq!(result, EffectState::Resolved);
                assert_eq!(m.inspect().unwrap().answer.as_deref(), Some("done"));
            } else {
                assert_eq!(result, EffectState::Unknown);
                failure(&mut m, Failure::InvalidResponse);
                assert!(m.inspect().unwrap().answer.is_none());
            }
            assert!(m.dispatch(&k).is_err());
            assert_eq!(shared.lock().unwrap().bodies.len(), 1);
        }
        let t = Temp::new();
        let body = format!(
            r#"{{"object":"chat.completion.chunk","object":"chat.completion","model":"{MODEL}","choices":[{{"index":0,"finish_reason":"stop","message":{{"role":"assistant","content":"done"}}}}]}}"#
        );
        let (mut m, shared) = setup(
            &t,
            remote(protocol),
            with_responses(vec![p::TransportOutcome::Http {
                status: 200,
                body: body.into_bytes(),
            }]),
        );
        let k = m.advance().unwrap();
        assert_eq!(m.dispatch(&k).unwrap(), EffectState::Unknown);
        failure(&mut m, Failure::InvalidResponse);
        assert_eq!(shared.lock().unwrap().bodies.len(), 1);
    }
}
