mod common;
use common::*;
use loxi_ai_coordinator::*;
use serde_json::{json, Value};

fn start_network() -> (Engine, FixtureHost, TaskBinding) {
    let p = Protocol::NativeTools;
    let s = spec(p);
    let mut h = FixtureHost::new(&s);
    let mut e = Engine::create(s, &mut h).unwrap();
    discover(&mut e, &mut h, p, 10);
    turn(
        &mut e,
        &mut h,
        reply(
            p,
            vec![call("start-a", Action::StartTask(task("a", 10, false)))],
        ),
    )
    .unwrap();
    let k = one(&e, &mut h);
    h.pending();
    e.dispatch(&k, &mut h).unwrap();
    let a = h.task("a");
    e.receive(&k, &running(&a, 30), &mut h).unwrap();
    (e, h, a)
}
fn cancel_a(e: &mut Engine, h: &mut FixtureHost) -> EffectKey {
    let p = Protocol::NativeTools;
    turn(
        e,
        h,
        reply(
            p,
            vec![call(
                "cancel-a",
                Action::CancelTask(TaskIdArgs {
                    task_id: "a".into(),
                }),
            )],
        ),
    )
    .unwrap();
    one(e, h)
}
fn expire_a(h: &mut FixtureHost) {
    h.clock = Clock {
        utc_ms: NOW + 8000,
        monotonic_ms: 8100,
    };
}
fn next_start() -> Outcome {
    reply(
        Protocol::NativeTools,
        vec![call("start-b", Action::StartTask(task("b", 10, false)))],
    )
}

#[test]
fn expired_unresolved_after_denied_cancel_blocks_decisions_with_or_without_tick() {
    for explicit_tick in [false, true] {
        let (mut e, mut h, _) = start_network();
        let cancel = cancel_a(&mut e, &mut h);
        h.gate = Gate::Deny;
        assert_eq!(e.dispatch(&cancel, &mut h), Ok(EffectState::Blocked));
        h.gate = Gate::Allow;
        expire_a(&mut h);
        if explicit_tick {
            e.tick(&mut h).unwrap();
        }
        let count = h.executions;
        assert_eq!(
            turn(&mut e, &mut h, next_start()).err(),
            Some(Error::Uncertain)
        );
        assert_eq!(state(&e, &mut h, "a"), TaskState::Unknown);
        assert_eq!(h.executions, count + 1); // only selected Principal
        assert!(e.ready(&mut h).unwrap().is_empty());
        assert!(!h.tasks.contains_key("b"));
        e.tick(&mut h).unwrap();
        assert!(e.ready(&mut h).unwrap().is_empty());
    }
}

#[test]
fn expired_task_blocks_decision_at_result_boundary_and_sibling_dispatch() {
    let p = Protocol::NativeTools;
    for during_principal in [true, false] {
        let (mut e, mut h, _) = start_network();
        let cancel = cancel_a(&mut e, &mut h);
        h.gate = Gate::Deny;
        e.dispatch(&cancel, &mut h).unwrap();
        h.gate = Gate::Allow;
        if during_principal {
            let k = e.advance(&mut h).unwrap();
            h.pending();
            e.dispatch(&k, &mut h).unwrap();
            expire_a(&mut h);
            assert_eq!(e.receive(&k, &next_start(), &mut h), Err(Error::Uncertain));
        } else {
            // Different deadlines so the new start itself is still live.
            h.clock.utc_ms += 1000;
            h.clock.monotonic_ms += 1000;
            turn(
                &mut e,
                &mut h,
                reply(
                    p,
                    vec![
                        call("start-b", Action::StartTask(task("b", 10, false))),
                        call("start-c", Action::StartTask(task("c", 10, false))),
                    ],
                ),
            )
            .unwrap();
            let ready = e.ready(&mut h).unwrap();
            assert_eq!(ready.len(), 2);
            expire_a(&mut h);
            let count = h.executions;
            for k in ready {
                assert_eq!(e.dispatch(&k, &mut h), Err(Error::Uncertain));
            }
            assert_eq!(count, h.executions);
        }
        assert_eq!(state(&e, &mut h, "a"), TaskState::Unknown);
        assert!(!h.tasks.contains_key("b"));
        assert!(e.ready(&mut h).unwrap().is_empty());
    }
}

#[test]
fn gate_edge_uses_earliest_unresolved_deadline_on_each_clock() {
    for mono_only in [false, true] {
        let (mut e, mut h, _) = start_network();
        let cancel = cancel_a(&mut e, &mut h);
        h.gate = Gate::Deny;
        e.dispatch(&cancel, &mut h).unwrap();
        h.gate = Gate::Allow;
        h.clock.utc_ms += 1000;
        h.clock.monotonic_ms += 1000;
        turn(&mut e, &mut h, next_start()).unwrap();
        let k = one(&e, &mut h);
        h.clock_at_gate = Some(if mono_only {
            Clock {
                utc_ms: h.clock.utc_ms,
                monotonic_ms: 8100,
            }
        } else {
            Clock {
                utc_ms: NOW + 8000,
                monotonic_ms: h.clock.monotonic_ms,
            }
        });
        let count = h.executions;
        assert_eq!(e.dispatch(&k, &mut h), Ok(EffectState::Blocked));
        assert_eq!(count, h.executions);
        assert!(!h.tasks.contains_key("b"));
        e.tick(&mut h).unwrap();
        assert_eq!(state(&e, &mut h, "a"), TaskState::Unknown);
        assert!(e.ready(&mut h).unwrap().is_empty());
    }
}

#[test]
fn answered_or_expired_mission_does_not_replay_cancel_or_claim_stop() {
    let p = Protocol::NativeTools;
    let (mut e, mut h, a) = start_network();
    let k = cancel_a(&mut e, &mut h);
    h.immediate(update(&a, TaskProgress::CancelRequested));
    e.dispatch(&k, &mut h).unwrap();
    turn(
        &mut e,
        &mut h,
        answer(p, "Cancellation is not physical stop."),
    )
    .unwrap();
    expire_a(&mut h);
    e.tick(&mut h).unwrap();
    assert_eq!(state(&e, &mut h, "a"), TaskState::Unknown);
    assert_eq!(e.inspect(&mut h).unwrap().phase, Phase::Answered);
    h.clock = Clock {
        utc_ms: NOW + 60_000,
        monotonic_ms: 60_100,
    };
    e.tick(&mut h).unwrap();
    assert!(e.ready(&mut h).unwrap().is_empty());
    assert_eq!(e.inspect(&mut h).unwrap().phase, Phase::Answered);
    assert_eq!(state(&e, &mut h, "a"), TaskState::Unknown);
}

#[test]
fn expiry_at_principal_reply_deduplicates_queued_stop_and_allows_verified_read() {
    let p = Protocol::NativeTools;
    let (mut e, mut h, a) = start_network();
    let k = e.advance(&mut h).unwrap();
    h.pending();
    e.dispatch(&k, &mut h).unwrap();
    expire_a(&mut h);
    let reply = reply(
        p,
        vec![call(
            "cancel-at-expiry",
            Action::CancelTask(TaskIdArgs {
                task_id: "a".into(),
            }),
        )],
    );
    e.receive(&k, &reply, &mut h).unwrap();
    // Expiry queued the control effect before the explicit cancel decision.
    // They must not create two signals.
    let stop = one(&e, &mut h);
    h.immediate(update(&a, TaskProgress::CancelRequested));
    e.dispatch(&stop, &mut h).unwrap();
    assert!(e.ready(&mut h).unwrap().is_empty());
    assert_eq!(state(&e, &mut h, "a"), TaskState::Unknown);
    turn(
        &mut e,
        &mut h,
        common::reply(
            p,
            vec![call(
                "read-after-expiry",
                Action::TaskStatus(TaskIdArgs {
                    task_id: "a".into(),
                }),
            )],
        ),
    )
    .unwrap();
    let status = one(&e, &mut h);
    h.immediate(completed(&a, 30, h.clock.utc_ms));
    e.dispatch(&status, &mut h).unwrap();
    assert_eq!(state(&e, &mut h, "a"), TaskState::Completed);
    assert!(e.ready(&mut h).unwrap().is_empty());
}

#[test]
fn control_dispatch_has_separate_live_authority_and_no_false_stop() {
    for direct_cancel in [false, true] {
        let (mut e, mut h, a) = start_network();
        let k = if direct_cancel {
            cancel_a(&mut e, &mut h)
        } else {
            h.clock = Clock {
                utc_ms: NOW + 60_000,
                monotonic_ms: 60_100,
            };
            e.tick(&mut h).unwrap();
            one(&e, &mut h)
        };
        h.dispatch_access = false;
        h.control_access = false;
        let count = h.executions;
        assert_eq!(e.dispatch(&k, &mut h), Err(Error::Unauthorized));
        assert_eq!(h.executions, count);
        h.control_access = true;
        h.immediate(update(&a, TaskProgress::CancelRequested));
        assert_eq!(e.dispatch(&k, &mut h), Ok(EffectState::Resolved));
        assert_eq!(h.executions, count + 1);
        assert!(matches!(
            state(&e, &mut h, "a"),
            TaskState::CancelRequested | TaskState::Unknown
        ));
        assert_eq!(e.dispatch(&k, &mut h), Err(Error::Conflict));
        expire_a(&mut h);
        // Do not regress the clock of the already expired mission.
        if direct_cancel {
            e.tick(&mut h).unwrap();
        }
        assert!(e.ready(&mut h).unwrap().is_empty());
    }
    let (mut e, mut h, _) = start_network();
    let k = cancel_a(&mut e, &mut h);
    h.dispatch_access = false;
    h.gate = Gate::Deny; // live gate, not the sample
    let count = h.executions;
    assert_eq!(e.dispatch(&k, &mut h), Ok(EffectState::Blocked));
    assert_eq!(h.executions, count);
    expire_a(&mut h);
    e.tick(&mut h).unwrap();
    assert_eq!(state(&e, &mut h, "a"), TaskState::Unknown);
    assert!(e.ready(&mut h).unwrap().is_empty());
    // Control authorization cannot launch a noncontrol effect.
    let k = e.advance(&mut h).unwrap();
    assert_eq!(e.dispatch(&k, &mut h), Err(Error::Unauthorized));
    assert_eq!(h.executions, count);
}

fn native(name: &str, args: &str) -> PrincipalReply {
    PrincipalReply::NativeTools {
        finish: Finish::ToolCalls,
        content: None,
        calls: vec![NativeCall {
            id: "x".into(),
            name: name.into(),
            arguments: args.into(),
        }],
    }
}
fn json_reply(raw: &str) -> PrincipalReply {
    PrincipalReply::Json {
        finish: Finish::Stop,
        content: raw.into(),
    }
}
#[test]
fn closed_object_shapes_and_explicit_answer_in_both_protocols() {
    for (name, args) in [
        ("task_status", r#"["t"]"#),
        ("discover_offers", "[]"),
        ("instruct_task", r#"["t","instruction"]"#),
        ("spawn_agent", "[]"),
        ("task_status", r#"{"task_id":"t","task_id":"x"}"#),
        ("task_status", r#"{"task_id":"t"} []"#),
    ] {
        assert!(normalize(Protocol::NativeTools, &native(name, args)).is_err());
    }
    for raw in [
        r#"[[],"answer"]"#,
        r#"{"calls":[["a","task_status",{"task_id":"t"}]],"answer":null}"#,
        r#"{"calls":[{"id":"a","name":"discover_offers","arguments":{}}]}"#,
        r#"{"calls":[{"id":"a","name":"discover_offers","arguments":[]}],"answer":null}"#,
        r#"{"calls":[{"id":"a","name":"discover_offers","arguments":{}}],"answer":null,"answer":null}"#,
        r#"{"calls":[],"answer":"yes","ans\u0077er":"no"}"#,
        r#"{"calls":[],"answer":"yes"}{}"#,
    ] {
        assert!(
            normalize(Protocol::Json, &json_reply(raw)).is_err(),
            "{raw}"
        );
    }
    let base = serde_json::to_value(task("a", 10, true)).unwrap();
    for (field, bad) in [
        ("target", json!(["local", "local-1", profile_id(10)])),
        ("parameters", json!(["llm", 32])),
        ("inputs", json!([[id(6), "context"]])),
        ("outputs", json!([["text", "text/plain", 128]])),
    ] {
        let mut args = base.clone();
        args[field] = bad;
        assert!(normalize(
            Protocol::NativeTools,
            &native("spawn_agent", &args.to_string())
        )
        .is_err());
        let raw = json!({"calls":[{"id":"x","name":"spawn_agent","arguments":args}],"answer":null});
        assert!(normalize(Protocol::Json, &json_reply(&raw.to_string())).is_err());
    }
    let args = base.to_string();
    let n = normalize(Protocol::NativeTools, &native("spawn_agent", &args)).unwrap();
    let j = normalize(
        Protocol::Json,
        &json_reply(
            &json!({"calls":[{"id":"x","name":"spawn_agent","arguments":base}],"answer":null})
                .to_string(),
        ),
    )
    .unwrap();
    assert!(n == j);
    let mut s = local_spec(Protocol::Json);
    s.principal.protocol = Protocol::Json;
    let view = PrincipalView {
        selection: &s.principal,
        preferences: &s.preferences,
        context: &s.principal_context,
        local_profiles: vec![LocalProfileView {
            alias: "local-1".into(),
            profile: profile(10).public_projection().unwrap(),
        }],
        allowed_inputs: vec![],
        tools: vec![],
        tasks: vec![],
        allow_network: false,
        allow_delegation: true,
        allow_async: true,
        allow_mailbox: true,
    };
    let ProtocolContract::Json(schema) = view.contract() else {
        panic!()
    };
    assert!(schema["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .all(|v| v["required"]
            .as_array()
            .unwrap()
            .contains(&Value::String("answer".into()))));
}

#[test]
fn duplicate_retry_must_name_actual_terminal_semantic_predecessor() {
    let p = Protocol::NativeTools;
    for (predecessor, alternative, accepted) in
        [("b", false, false), ("a", false, true), ("b", true, true)]
    {
        let mut s = local_spec(p);
        s.local_choices[0].descriptor.0.declaration.operations = Some(ai::List(vec![
            ai::Operation::Llm,
            ai::Operation::ToolCalling,
        ]));
        let chosen = hex(&s.local_choices[0]
            .descriptor
            .0
            .reference()
            .unwrap()
            .identity
            .0);
        let mut h = FixtureHost::new(&s);
        let mut e = Engine::create(s, &mut h).unwrap();
        let mut a = task("a", 10, true);
        a.target = Target::Local {
            alias: "local-1".into(),
            profile: chosen,
        };
        a.required_capabilities = vec!["chat".into(), "tools".into()];
        let mut b = a.clone();
        b.task_id = "b".into();
        b.objective = "different objective".into();
        for (t, n) in [(a.clone(), 30), (b, 40)] {
            turn(
                &mut e,
                &mut h,
                reply(p, vec![call(&t.task_id, Action::SpawnAgent(t.clone()))]),
            )
            .unwrap();
            let k = one(&e, &mut h);
            h.pending();
            e.dispatch(&k, &mut h).unwrap();
            let binding = h.task(&t.task_id);
            e.receive(&k, &completed(&binding, n, h.clock.utc_ms), &mut h)
                .unwrap();
        }
        let mut existing = a.clone();
        existing.required_capabilities.reverse();
        turn(
            &mut e,
            &mut h,
            reply(
                p,
                vec![call("same-key", Action::SpawnAgent(existing.clone()))],
            ),
        )
        .unwrap();
        assert!(e.ready(&mut h).unwrap().is_empty());
        existing.task_id = "a-copy".into();
        existing.retry_of = Some(predecessor.into());
        if alternative {
            existing.objective = "explicit alternative".into();
        }
        assert_eq!(
            turn(
                &mut e,
                &mut h,
                reply(p, vec![call("retry", Action::SpawnAgent(existing))])
            )
            .is_ok(),
            accepted
        );
        assert_eq!(!e.ready(&mut h).unwrap().is_empty(), accepted);
    }
}

fn expiry_pair() -> (Engine, FixtureHost, TaskBinding, EffectKey, EffectKey) {
    let p = Protocol::NativeTools;
    let (mut e, mut h, a) = start_network();
    let principal = e.advance(&mut h).unwrap();
    h.pending();
    e.dispatch(&principal, &mut h).unwrap();
    expire_a(&mut h);
    e.receive(
        &principal,
        &reply(
            p,
            vec![call(
                "status-at-expiry",
                Action::TaskStatus(TaskIdArgs {
                    task_id: "a".into(),
                }),
            )],
        ),
        &mut h,
    )
    .unwrap();
    let ready = e.ready(&mut h).unwrap();
    assert_eq!(ready.len(), 2);
    (e, h, a, ready[0].clone(), ready[1].clone())
}

fn journal_effect(h: &FixtureHost, k: &EffectKey) -> Value {
    let journal: Value = serde_json::from_slice(&h.bytes()).unwrap();
    journal["effects"][(k.sequence - 1) as usize].clone()
}

fn assert_local_control_resolution(h: &FixtureHost, k: &EffectKey, state: TaskState) {
    let r = journal_effect(h, k);
    assert_eq!(r["state"], "resolved");
    assert!(r["issued_at"].is_null());
    assert!(r["outcome_digest"].is_null());
    assert_eq!(r["observation"]["kind"], "task");
    assert_eq!(
        r["observation"]["task"]["state"],
        serde_json::to_value(state).unwrap()
    );
}

#[test]
fn verified_status_closure_retires_ready_stop_atomically_and_allows_advance() {
    let p = Protocol::NativeTools;
    let (mut e, mut h, a, stop, status) = expiry_pair();
    h.pending();
    e.dispatch(&status, &mut h).unwrap();
    let terminal = completed(&a, 30, h.clock.utc_ms);
    let before = h.bytes();
    h.result_access = false;
    assert_eq!(
        e.receive(&status, &terminal, &mut h),
        Err(Error::Unauthorized)
    );
    assert_eq!(h.bytes(), before);
    h.result_access = true;
    let mut bad = terminal.clone();
    if let Outcome::Task {
        update:
            TaskUpdate {
                progress: TaskProgress::NetworkAck { receipt, .. },
                ..
            },
    } = &mut bad
    {
        receipt.0.proof_digest = d(99);
    }
    assert!(e.receive(&status, &bad, &mut h).is_err());
    assert_eq!(h.bytes(), before);
    assert_eq!(h.state(stop.sequence), "ready");
    let rev = h.journal.as_ref().unwrap().0;
    assert_eq!(
        e.receive(&status, &terminal, &mut h),
        Ok(EffectState::Resolved)
    );
    assert_eq!(h.journal.as_ref().unwrap().0, rev + 1);
    assert_local_control_resolution(&h, &stop, TaskState::Completed);
    assert_eq!(state(&e, &mut h, "a"), TaskState::Completed);
    let count = h.executions;
    let closed = h.bytes();
    h.pending();
    assert!(e.dispatch(&stop, &mut h).is_err());
    assert_eq!(h.executions, count);
    assert_eq!(h.bytes(), closed);
    assert!(e.ready(&mut h).unwrap().is_empty());
    h.view_access = false;
    assert_eq!(e.inspect(&mut h).err(), Some(Error::Unauthorized));
    h.view_access = true;
    let view = e.inspect(&mut h).unwrap();
    let observed = &view
        .effects
        .iter()
        .find(|r| r.sequence == stop.sequence)
        .unwrap()
        .observation;
    assert!(matches!(observed, Some(Observation::Task { task }) if task == &view.tasks[0]));
    // A later explicit cancel on the closed task returns that same state,
    // without needing to execute any control signal.
    h.control_access = false;
    let k = turn(
        &mut e,
        &mut h,
        reply(
            p,
            vec![call(
                "cancel-closed",
                Action::CancelTask(TaskIdArgs {
                    task_id: "a".into(),
                }),
            )],
        ),
    )
    .unwrap();
    let explicit = EffectKey {
        scope: k.scope.clone(),
        sequence: k.sequence + 1,
    };
    assert_local_control_resolution(&h, &explicit, TaskState::Completed);
    assert!(e.ready(&mut h).unwrap().is_empty());
    assert_eq!(h.executions, count + 1);
    let final_turn = turn(&mut e, &mut h, answer(p, "Verified completion.")).unwrap();
    assert_eq!(
        h.principal_views[&final_turn.sequence].1[0].state,
        TaskState::Completed
    );
    assert_eq!(e.inspect(&mut h).unwrap().phase, Phase::Answered);
    let scope = h.scope.clone();
    let restored = Engine::restore(&scope, &mut h).unwrap();
    assert_eq!(state(&restored, &mut h, "a"), TaskState::Completed);
    assert_local_control_resolution(&h, &stop, TaskState::Completed);
}

#[test]
fn closure_cas_fault_never_leaves_live_writer_or_half_retired_stop() {
    for fault in [PersistFault::Before, PersistFault::After] {
        let (mut e, mut h, a, stop, status) = expiry_pair();
        h.pending();
        e.dispatch(&status, &mut h).unwrap();
        let old = h.bytes();
        h.persist_fault = fault;
        assert_eq!(
            e.receive(&status, &completed(&a, 30, h.clock.utc_ms), &mut h),
            Err(Error::Persistence)
        );
        assert_eq!(e.dispatch(&stop, &mut h), Err(Error::Persistence));
        if fault == PersistFault::Before {
            assert_eq!(h.bytes(), old);
        } else {
            assert_local_control_resolution(&h, &stop, TaskState::Completed);
            let saved: Value = serde_json::from_slice(&h.bytes()).unwrap();
            assert_eq!(saved["tasks"][0]["state"], "completed");
        }
        let scope = h.scope.clone();
        let mut restored = Engine::restore(&scope, &mut h).unwrap();
        assert_eq!(restored.dispatch(&stop, &mut h), Err(Error::RecoveryOnly));
        assert_eq!(
            state(&restored, &mut h, "a"),
            if fault == PersistFault::Before {
                TaskState::Unknown
            } else {
                TaskState::Completed
            }
        );
    }
}

#[test]
fn uncertain_status_keeps_ready_stop_and_recovery_only_retires_control() {
    let p = Protocol::NativeTools;
    let (mut e, mut h, a, stop, status) = expiry_pair();
    h.immediate(update(&a, TaskProgress::Unknown));
    e.dispatch(&status, &mut h).unwrap();
    assert_eq!(state(&e, &mut h, "a"), TaskState::Unknown);
    assert_eq!(one(&e, &mut h).sequence, stop.sequence);
    let n = h.executions;
    h.immediate(update(&a, TaskProgress::CancelRequested));
    assert_eq!(e.dispatch(&stop, &mut h), Ok(EffectState::Resolved));
    assert_eq!(h.executions, n + 1);
    assert_eq!(state(&e, &mut h, "a"), TaskState::Unknown);
    assert!(e.ready(&mut h).unwrap().is_empty());

    let (mut e, mut h, a, stop, status) = expiry_pair();
    let held = hold(&a, 30);
    let proof = core::Reconciliation {
        correlation: core::LeaseCorrelation::from_hold(&held).unwrap(),
        recovery_binding_digest: d(77),
        recovery_commitment: held.recovery_commitment,
        evidence: core::EvidenceKind::RecoveredStopped,
        evidence_digest: d(78),
    };
    let receipt = core::SettlementReceipt {
        correlation: proof.correlation.clone(),
        receipt: core::ReceiptId([30; 16]),
        proof_digest: core::digest(&proof).unwrap(),
        evidence_digest: proof.evidence_digest,
        evidence: proof.evidence,
        settled_ms: h.clock.utc_ms,
    };
    h.immediate(update(
        &a,
        TaskProgress::NetworkRecovered {
            hold: CoreFrame(held),
            proof: CoreFrame(proof),
            receipt: CoreFrame(receipt),
        },
    ));
    e.dispatch(&status, &mut h).unwrap();
    assert_eq!(state(&e, &mut h, "a"), TaskState::StoppedUnresolved);
    assert_local_control_resolution(&h, &stop, TaskState::StoppedUnresolved);
    let n = h.executions;
    assert!(e.dispatch(&stop, &mut h).is_err());
    assert_eq!(h.executions, n);
    let view = e.inspect(&mut h).unwrap();
    assert!(view.tasks[0].outputs.is_empty());
    h.control_access = false;
    let k = turn(
        &mut e,
        &mut h,
        reply(
            p,
            vec![call(
                "cancel-recovered",
                Action::CancelTask(TaskIdArgs {
                    task_id: "a".into(),
                }),
            )],
        ),
    )
    .unwrap();
    assert_local_control_resolution(
        &h,
        &EffectKey {
            scope: k.scope.clone(),
            sequence: k.sequence + 1,
        },
        TaskState::StoppedUnresolved,
    );
    assert!(e.ready(&mut h).unwrap().is_empty());
    let mut retry = task("retry", 10, false);
    retry.retry_of = Some("a".into());
    assert!(turn(
        &mut e,
        &mut h,
        reply(p, vec![call("retry", Action::StartTask(retry))])
    )
    .is_err());
    assert_eq!(state(&e, &mut h, "a"), TaskState::StoppedUnresolved);
}

#[test]
fn closure_does_not_rewrite_or_replay_already_emitted_control() {
    for gate in [Gate::Allow, Gate::AfterErr] {
        let (mut e, mut h, a, stop, status) = expiry_pair();
        h.gate = gate;
        h.pending();
        let expected = if gate == Gate::Allow {
            EffectState::Waiting
        } else {
            EffectState::Unknown
        };
        assert_eq!(e.dispatch(&stop, &mut h), Ok(expected));
        let issued = journal_effect(&h, &stop);
        h.gate = Gate::Allow;
        let terminal = completed(&a, 30, h.clock.utc_ms);
        h.immediate(terminal.clone());
        e.dispatch(&status, &mut h).unwrap();
        assert_eq!(state(&e, &mut h, "a"), TaskState::Completed);
        assert_eq!(journal_effect(&h, &stop), issued);
        let n = h.executions;
        assert!(e.dispatch(&stop, &mut h).is_err());
        assert_eq!(h.executions, n);
        if expected == EffectState::Waiting {
            assert_eq!(e.advance(&mut h).err(), Some(Error::Busy));
            // Only the actual correlated result may close an issued signal.
            assert_eq!(
                e.receive(&stop, &terminal, &mut h),
                Ok(EffectState::Resolved)
            );
        } else {
            assert_eq!(e.receive(&stop, &terminal, &mut h), Err(Error::Conflict));
            assert_eq!(journal_effect(&h, &stop), issued);
        }
        assert_eq!(state(&e, &mut h, "a"), TaskState::Completed);
        assert!(e.ready(&mut h).unwrap().is_empty());
        assert!(e.advance(&mut h).is_ok());
    }
}
