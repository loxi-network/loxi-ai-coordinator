mod common;
use common::*;
use loxi_ai_coordinator::{ai, core as c, *};

#[test]
fn both_protocols_execute_same_local_state_machine() {
    portable_smoke(Protocol::NativeTools);
    portable_smoke(Protocol::Json);
}

#[test]
fn native_and_json_closed_equivalent_no_switch_or_truncation() {
    assert_eq!(Protocol::default(), Protocol::NativeTools);
    let calls = vec![
        call("a", Action::SpawnAgent(task("t", 10, true))),
        call("b", Action::DiscoverOffers(SearchArgs::default())),
    ];
    let Outcome::Decision { reply: n } = reply(Protocol::NativeTools, calls.clone()) else {
        unreachable!()
    };
    let Outcome::Decision { reply: j } = reply(Protocol::Json, calls) else {
        unreachable!()
    };
    assert!(
        normalize(Protocol::NativeTools, &n).unwrap() == normalize(Protocol::Json, &j).unwrap()
    );
    assert!(normalize(Protocol::Json, &n).is_err());
    assert!(normalize(Protocol::NativeTools, &j).is_err());
    for raw in [
        r#"{"calls":[],"answer":"x","answer":"y"}"#,
        r#"{"calls":[],"answer":"x","provider":"other"}"#,
        r#"{"calls":[{"id":"x","name":"discover_offers","arguments":{"available":true,"available":false}}]}"#,
        r#"{"calls":[{"id":"x","name":"discover_offers","arguments":{"router":"auto"}}]}"#,
        r#"{"calls":[{"id":"x","name":"discover_offers","arguments":{}}],"answer":"mixed"}"#,
        r#"{"calls":[{"id":"x","name":"discover_offers","arguments":{}},{"id":"x","name":"discover_offers","arguments":{}}]}"#,
    ] {
        assert!(
            normalize(
                Protocol::Json,
                &PrincipalReply::Json {
                    finish: Finish::Stop,
                    content: raw.into()
                }
            )
            .is_err(),
            "{raw}"
        );
    }
    assert!(normalize(
        Protocol::NativeTools,
        &PrincipalReply::NativeTools {
            finish: Finish::Length,
            content: Some("truncated".into()),
            calls: vec![]
        }
    )
    .is_err());
}

#[test]
fn principal_rate_limit_ends_mission_without_retry_or_fallback() {
    let s = spec(Protocol::NativeTools);
    let mut h = FixtureHost::new(&s);
    let mut e = Engine::create(s, &mut h).unwrap();
    let k = turn(
        &mut e,
        &mut h,
        Outcome::Failure {
            code: Failure::RateLimited,
        },
    )
    .unwrap();
    assert_eq!(e.inspect(&mut h).unwrap().phase, Phase::Failed);
    assert_eq!(h.executions, 1);
    assert!(e.advance(&mut h).is_err());
    assert_eq!(e.dispatch(&k, &mut h), Err(Error::Conflict));
}

#[test]
fn permissions_and_discovery_are_atomic_and_exact() {
    let p = Protocol::NativeTools;
    for variant in 0..6 {
        let mut s = if variant < 3 { local_spec(p) } else { spec(p) };
        if variant == 2 {
            s.allow_delegation = false;
            s.allow_async = false;
            s.allow_mailbox = false;
            s.local_choices.clear();
        }
        let mut h = FixtureHost::new(&s);
        let mut e = Engine::create(s, &mut h).unwrap();
        let mut t = task("t", 10, variant == 1 || variant == 2);
        if variant == 1 {
            t.inputs[0].id = id(5);
        } // principal-only history
        let actions = match variant {
            0 => vec![call("d", Action::DiscoverOffers(SearchArgs::default()))],
            1 | 2 | 3 => vec![call("s", Action::SpawnAgent(t))],
            4 => vec![
                call("d", Action::DiscoverOffers(SearchArgs::default())),
                call("s", Action::SpawnAgent(t)),
            ],
            _ => {
                t.target = Target::Network {
                    profile: profile_id(11),
                };
                vec![call("s", Action::SpawnAgent(t))]
            }
        };
        assert!(turn(&mut e, &mut h, reply(p, actions)).is_err());
        let v = e.inspect(&mut h).unwrap();
        assert_eq!(v.phase, Phase::Failed);
        assert!(v.tasks.is_empty());
        assert_eq!(h.executions, 1);
        assert!(e.ready(&mut h).unwrap().is_empty());
    }
    let mut s = local_spec(p);
    s.principal.location = Location::Remote;
    let mut h = FixtureHost::new(&s);
    assert!(Engine::create(s, &mut h).is_err());
    assert!(h.journal.is_none());
}

#[test]
fn catalogue_restrictions_and_pagination_no_partial_authorization() {
    let p = Protocol::Json;
    let mut s = spec(p);
    s.allowed_profiles = Some(vec![profile_id(10)]);
    s.allowed_selectors = Some(vec![hex(&profile(10)
        .public_projection()
        .unwrap()
        .selector
        .0)]);
    s.network_filter.0.required_operations = ai::List(vec![ai::Operation::Llm]);
    let mut h = FixtureHost::new(&s);
    let mut e = Engine::create(s, &mut h).unwrap();
    turn(
        &mut e,
        &mut h,
        reply(
            p,
            vec![call(
                "d",
                Action::DiscoverOffers(SearchArgs {
                    min_context_tokens: Some(4096),
                    ..Default::default()
                }),
            )],
        ),
    )
    .unwrap();
    let k = one(&e, &mut h);
    h.pending();
    e.dispatch(&k, &mut h).unwrap();
    let invalid = page(&[10, 11], 0, 2, 90, h.clock.utc_ms);
    let before = h.bytes();
    assert_eq!(e.receive(&k, &invalid, &mut h), Err(Error::Unauthorized));
    assert_eq!(before, h.bytes());
    let valid = page(&[10], 0, 1, 90, h.clock.utc_ms);
    assert_eq!(e.receive(&k, &valid, &mut h), Ok(EffectState::Resolved));
    let before = h.bytes();
    assert_eq!(e.receive(&k, &valid, &mut h), Ok(EffectState::Resolved));
    assert_eq!(before, h.bytes());
    assert!(turn(
        &mut e,
        &mut h,
        reply(
            p,
            vec![call(
                "bad-cursor",
                Action::DiscoverOffers(SearchArgs {
                    next_page_of: Some(k.sequence),
                    ..Default::default()
                })
            )]
        )
    )
    .is_err());

    let mut h = FixtureHost::new(&spec(p));
    let mut e = Engine::create(spec(p), &mut h).unwrap();
    let mut ids = [10, 11];
    ids.sort_by_key(|n| profile(*n).reference().unwrap().identity);
    turn(
        &mut e,
        &mut h,
        reply(
            p,
            vec![call("d1", Action::DiscoverOffers(SearchArgs::default()))],
        ),
    )
    .unwrap();
    let first = one(&e, &mut h);
    h.immediate(page(&ids[..1], 0, 2, 90, h.clock.utc_ms));
    e.dispatch(&first, &mut h).unwrap();
    turn(
        &mut e,
        &mut h,
        reply(
            p,
            vec![call(
                "d2",
                Action::DiscoverOffers(SearchArgs {
                    next_page_of: Some(first.sequence),
                    ..Default::default()
                }),
            )],
        ),
    )
    .unwrap();
    let second = one(&e, &mut h);
    h.pending();
    e.dispatch(&second, &mut h).unwrap();
    let invalid = page(&ids[1..], 1, 2, 91, h.clock.utc_ms);
    assert_eq!(
        e.receive(&second, &invalid, &mut h),
        Err(Error::Correlation)
    );
    assert_eq!(
        e.receive(&second, &page(&ids[1..], 1, 2, 90, h.clock.utc_ms), &mut h),
        Ok(EffectState::Resolved)
    );
}

#[test]
fn async_mailbox_status_exact_receipt_and_idempotent_task() {
    let p = Protocol::NativeTools;
    let s = spec(p);
    let mut h = FixtureHost::new(&s);
    let mut e = Engine::create(s, &mut h).unwrap();
    discover(&mut e, &mut h, p, 10);
    let a = task("a", 10, false);
    let principal = turn(
        &mut e,
        &mut h,
        reply(p, vec![call("start", Action::StartTask(a.clone()))]),
    )
    .unwrap();
    let k = one(&e, &mut h);
    h.pending();
    e.dispatch(&k, &mut h).unwrap();
    let binding = h.task("a");
    let r = running(&binding, 30);
    assert_eq!(e.receive(&k, &r, &mut h), Ok(EffectState::Resolved));
    let before = h.bytes();
    assert_eq!(e.receive(&k, &r, &mut h), Ok(EffectState::Resolved));
    assert_eq!(before, h.bytes());
    assert_eq!(state(&e, &mut h, "a"), TaskState::Running);
    let executions = h.executions;
    turn(
        &mut e,
        &mut h,
        reply(p, vec![call("same", Action::StartTask(a))]),
    )
    .unwrap();
    assert!(e.ready(&mut h).unwrap().is_empty());
    assert_eq!(h.executions, executions + 1); // Principal only
    turn(
        &mut e,
        &mut h,
        reply(
            p,
            vec![call(
                "mail",
                Action::InstructTask(MailArgs {
                    task_id: "a".into(),
                    instruction: "consider this additional instruction".into(),
                }),
            )],
        ),
    )
    .unwrap();
    let m = one(&e, &mut h);
    h.immediate(Outcome::MailAccepted);
    e.dispatch(&m, &mut h).unwrap();
    assert_eq!(state(&e, &mut h, "a"), TaskState::Running);
    turn(
        &mut e,
        &mut h,
        reply(
            p,
            vec![call(
                "result",
                Action::TaskResult(TaskIdArgs {
                    task_id: "a".into(),
                }),
            )],
        ),
    )
    .unwrap();
    let k2 = one(&e, &mut h);
    h.pending();
    e.dispatch(&k2, &mut h).unwrap();
    let valid = completed(&binding, 30, h.clock.utc_ms);
    let mut bad = valid.clone();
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
    let before = h.bytes();
    assert!(e.receive(&k2, &bad, &mut h).is_err());
    assert_eq!(before, h.bytes());
    let mut foreign = k2.clone();
    foreign.scope.owner = CoreFrame(owner(8));
    assert_eq!(e.receive(&foreign, &valid, &mut h), Err(Error::Correlation));
    h.result_access = false;
    assert_eq!(e.receive(&k2, &valid, &mut h), Err(Error::Unauthorized));
    h.result_access = true;
    assert_eq!(e.receive(&k2, &valid, &mut h), Ok(EffectState::Resolved));
    assert_eq!(state(&e, &mut h, "a"), TaskState::Completed);
    // Verifying an exact old Principal duplicate must retain its original
    // context, not the newer task/result projection.
    let old = reply(
        p,
        vec![call("start", Action::StartTask(task("a", 10, false)))],
    );
    assert_eq!(
        e.receive(&principal, &old, &mut h),
        Ok(EffectState::Resolved)
    );
    let seen = h.verified_principal_views.last().unwrap();
    assert_eq!(seen.1, h.principal_views[&principal.sequence].0);
    assert!(seen.2 == h.principal_views[&principal.sequence].1);
    turn(&mut e, &mut h, answer(p, "synthesized")).unwrap();
    let scope = h.scope.clone();
    let mut restored = Engine::restore(&scope, &mut h).unwrap();
    assert_eq!(state(&restored, &mut h, "a"), TaskState::Completed);
    assert_eq!(restored.advance(&mut h).err(), Some(Error::RecoveryOnly));
}

#[test]
fn parallel_uncertainty_blocks_sibling_and_requires_explicit_positive_recovery() {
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
            vec![
                call("a", Action::StartTask(task("a", 10, false))),
                call("b", Action::StartTask(task("b", 10, false))),
            ],
        ),
    )
    .unwrap();
    let keys = e.ready(&mut h).unwrap();
    assert_eq!(keys.len(), 2);
    h.gate = Gate::AfterErr;
    h.pending();
    assert_eq!(e.dispatch(&keys[0], &mut h), Ok(EffectState::Unknown));
    assert_eq!(state(&e, &mut h, "a"), TaskState::Unknown);
    h.gate = Gate::Allow;
    let count = h.executions;
    assert_eq!(e.dispatch(&keys[1], &mut h), Err(Error::Uncertain));
    assert_eq!(h.executions, count);
    assert_eq!(state(&e, &mut h, "b"), TaskState::Rejected);
    let a = h.task("a");
    turn(
        &mut e,
        &mut h,
        reply(
            p,
            vec![call(
                "status",
                Action::TaskStatus(TaskIdArgs {
                    task_id: "a".into(),
                }),
            )],
        ),
    )
    .unwrap();
    let k = one(&e, &mut h);
    h.immediate(update(&a, TaskProgress::NoEffect { evidence: id(50) }));
    e.dispatch(&k, &mut h).unwrap();
    assert_eq!(state(&e, &mut h, "a"), TaskState::Rejected);
    let mut retry = task("a-retry", 10, false);
    retry.retry_of = Some("a".into());
    retry.objective = a.args.objective.clone();
    turn(
        &mut e,
        &mut h,
        reply(p, vec![call("retry", Action::StartTask(retry))]),
    )
    .unwrap();
    let k = one(&e, &mut h);
    h.pending();
    e.dispatch(&k, &mut h).unwrap();
    assert_ne!(
        h.task("a-retry").request.0.key.request,
        a.request.0.key.request
    );
}

#[test]
fn no_effect_before_gate_and_ambiguous_persistence_or_unwind_never_replay() {
    let p = Protocol::NativeTools;
    for fault in 0..5 {
        let s = local_spec(p);
        let mut h = FixtureHost::new(&s);
        let mut e = Engine::create(s, &mut h).unwrap();
        turn(
            &mut e,
            &mut h,
            reply(
                p,
                vec![call("start", Action::StartTask(task("t", 10, true)))],
            ),
        )
        .unwrap();
        let k = one(&e, &mut h);
        let before = h.executions;
        h.pending();
        match fault {
            0 => {
                h.gate = Gate::Deny;
                assert_eq!(e.dispatch(&k, &mut h), Ok(EffectState::Blocked));
                assert_eq!(state(&e, &mut h, "t"), TaskState::Rejected);
            }
            1 => {
                h.persist_fault = PersistFault::Before;
                assert_eq!(e.dispatch(&k, &mut h), Err(Error::Persistence));
            }
            2 => {
                h.persist_fault = PersistFault::After;
                assert_eq!(e.dispatch(&k, &mut h), Err(Error::Persistence));
            }
            3 => {
                h.gate = Gate::PersistAfter;
                assert_eq!(e.dispatch(&k, &mut h), Err(Error::Persistence));
            }
            _ => {
                h.gate = Gate::PanicAfter;
                assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                    || e.dispatch(&k, &mut h)
                ))
                .is_err());
            }
        }
        assert_eq!(h.executions, before + usize::from(fault >= 3));
        assert!(e.dispatch(&k, &mut h).is_err());
        if fault > 0 {
            assert_eq!(e.advance(&mut h).err(), Some(Error::Persistence));
        }
        let scope = h.scope.clone();
        let mut r = Engine::restore(&scope, &mut h).unwrap();
        assert_eq!(r.dispatch(&k, &mut h), Err(Error::RecoveryOnly));
        assert_eq!(
            state(&r, &mut h, "t"),
            if fault == 0 {
                TaskState::Rejected
            } else {
                TaskState::Unknown
            }
        );
    }
}

#[test]
fn cancel_and_deadline_keep_unknown_without_replaying_signal() {
    let p = Protocol::NativeTools;
    for deadline in [false, true] {
        let s = local_spec(p);
        let mut h = FixtureHost::new(&s);
        let mut e = Engine::create(s, &mut h).unwrap();
        turn(
            &mut e,
            &mut h,
            reply(
                p,
                vec![call("start", Action::StartTask(task("t", 10, true)))],
            ),
        )
        .unwrap();
        let k = one(&e, &mut h);
        h.pending();
        e.dispatch(&k, &mut h).unwrap();
        let t = h.task("t");
        if deadline {
            h.clock.utc_ms += 8000;
            h.clock.monotonic_ms += 8000;
            e.tick(&mut h).unwrap();
        } else {
            e.cancel(&mut h).unwrap();
        }
        assert_eq!(state(&e, &mut h, "t"), TaskState::Unknown);
        let stop = one(&e, &mut h);
        assert_eq!(
            e.receive(&k, &completed(&t, 30, h.clock.utc_ms), &mut h),
            Err(Error::Conflict)
        );
        h.immediate(update(&t, TaskProgress::CancelRequested));
        e.dispatch(&stop, &mut h).unwrap();
        assert_eq!(state(&e, &mut h, "t"), TaskState::Unknown);
        let n = h.executions;
        e.tick(&mut h).unwrap();
        assert!(e.ready(&mut h).unwrap().is_empty());
        assert_eq!(n, h.executions);
        assert!(e.dispatch(&stop, &mut h).is_err());
    }
}

#[test]
fn time_regression_and_revocation_do_not_run_effects() {
    let s = spec(Protocol::NativeTools);
    let mut h = FixtureHost::new(&s);
    let mut e = Engine::create(s, &mut h).unwrap();
    let k = e.advance(&mut h).unwrap();
    h.access = false;
    assert_eq!(e.dispatch(&k, &mut h), Err(Error::Unauthorized));
    assert_eq!(h.executions, 0);
    h.access = true;
    h.clock.monotonic_ms -= 1;
    assert_eq!(e.dispatch(&k, &mut h), Err(Error::Stale));
    assert_eq!(h.executions, 0);
    assert_eq!(e.dispatch(&k, &mut h), Err(Error::Persistence));
}

#[test]
fn answer_does_not_disarm_deadline_for_unresolved_work() {
    let p = Protocol::NativeTools;
    let s = local_spec(p);
    let mut h = FixtureHost::new(&s);
    let mut e = Engine::create(s, &mut h).unwrap();
    turn(
        &mut e,
        &mut h,
        reply(
            p,
            vec![call("start", Action::StartTask(task("t", 10, true)))],
        ),
    )
    .unwrap();
    let k = one(&e, &mut h);
    h.pending();
    h.gate = Gate::AfterErr;
    assert_eq!(e.dispatch(&k, &mut h), Ok(EffectState::Unknown));
    h.gate = Gate::Allow;
    turn(&mut e, &mut h, answer(p, "Execution remains unknown.")).unwrap();
    assert_eq!(e.inspect(&mut h).unwrap().phase, Phase::Answered);
    h.clock.utc_ms += 8_000;
    h.clock.monotonic_ms += 8_000;
    e.tick(&mut h).unwrap();
    let stop = one(&e, &mut h);
    let t = h.task("t");
    h.immediate(update(&t, TaskProgress::CancelRequested));
    e.dispatch(&stop, &mut h).unwrap();
    e.tick(&mut h).unwrap();
    assert!(e.ready(&mut h).unwrap().is_empty());
    let view = e.inspect(&mut h).unwrap();
    assert_eq!(view.phase, Phase::Answered);
    assert_eq!(view.answer.as_deref(), Some("Execution remains unknown."));
    assert_eq!(state(&e, &mut h, "t"), TaskState::Unknown);
}

#[test]
fn recovery_receipt_does_not_fabricate_ai_result_or_retry_authority() {
    let p = Protocol::NativeTools;
    let s = spec(p);
    let mut h = FixtureHost::new(&s);
    let mut e = Engine::create(s, &mut h).unwrap();
    discover(&mut e, &mut h, p, 10);
    turn(
        &mut e,
        &mut h,
        reply(p, vec![call("s", Action::StartTask(task("t", 10, false)))]),
    )
    .unwrap();
    let k = one(&e, &mut h);
    h.pending();
    e.dispatch(&k, &mut h).unwrap();
    let t = h.task("t");
    let held = hold(&t, 30);
    let proof = c::Reconciliation {
        correlation: c::LeaseCorrelation::from_hold(&held).unwrap(),
        recovery_binding_digest: d(77),
        recovery_commitment: held.recovery_commitment,
        evidence: c::EvidenceKind::RecoveredStopped,
        evidence_digest: d(78),
    };
    let receipt = c::SettlementReceipt {
        correlation: proof.correlation.clone(),
        receipt: c::ReceiptId([30; 16]),
        proof_digest: c::digest(&proof).unwrap(),
        evidence_digest: proof.evidence_digest,
        evidence: proof.evidence,
        settled_ms: h.clock.utc_ms,
    };
    let recovery = update(
        &t,
        TaskProgress::NetworkRecovered {
            hold: CoreFrame(held),
            proof: CoreFrame(proof),
            receipt: CoreFrame(receipt),
        },
    );
    assert_eq!(e.receive(&k, &recovery, &mut h), Ok(EffectState::Resolved));
    assert_eq!(state(&e, &mut h, "t"), TaskState::StoppedUnresolved);
    assert!(e.inspect(&mut h).unwrap().tasks[0].outputs.is_empty());
    let mut retry = task("retry", 10, false);
    retry.retry_of = Some("t".into());
    assert!(turn(
        &mut e,
        &mut h,
        reply(p, vec![call("r", Action::StartTask(retry))])
    )
    .is_err());
}
