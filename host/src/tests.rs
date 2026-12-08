//! Synthetic authority and effects. Real filesystem/process tests only.
#[path = "principal_tests.rs"]
mod principal_tests;
use super::*;
use anchor::scope_keys;
use coordinator::{
    ai, core as c, AiFrame, Call, CoreFrame, Dispatch, Execution, Finish, LocalChoice, Location,
    PrincipalReply, PrincipalSelection, Protocol, TaskArgs, TaskProgress, TaskState, TaskUpdate,
};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

const NOW: Clock = Clock {
    utc_ms: 10_000,
    monotonic_ms: 100,
};
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("loxi-native-host-test-{}-{n}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("test directory: {e}"),
            }
        }
    }
    fn mission(&self, scope: &Scope) -> PathBuf {
        self.0
            .join(coordinator::hex(&scope_keys(scope).unwrap().0 .0))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy)]
enum Fault {
    None,
    Unavailable,
    BeforeCas,
    AfterCas,
    BadResponse,
    LoseFence,
    GuardOmit,
    GuardAfter,
    ExitBeforeCas,
}
struct Row {
    anchored: Anchored,
    takeover: bool,
}
struct AnchorState {
    rows: BTreeMap<MissionKey, Row>,
    fault: Fault,
}
#[derive(Clone)]
struct FixtureAnchor(Arc<Mutex<AnchorState>>);
impl FixtureAnchor {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(AnchorState {
            rows: BTreeMap::new(),
            fault: Fault::None,
        })))
    }
    fn fault(&self, f: Fault) {
        self.0.lock().unwrap().fault = f;
    }
    // Explicit test-only independent knowledge that the prior writer ended.
    // Not an automatic lease expiry, proof of stop or production authority.
    fn allow_history(&self, s: &Scope) {
        let key = scope_keys(s).unwrap().0;
        self.0.lock().unwrap().rows.get_mut(&key).unwrap().takeover = true;
    }
    fn row(&self, s: &Scope) -> Anchored {
        self.0.lock().unwrap().rows[&scope_keys(s).unwrap().0].anchored
    }
}
impl Anchor for FixtureAnchor {
    fn acquire(&mut self, key: MissionKey, scope: Hash, mode: OpenMode) -> Result<Anchored> {
        let mut s = self.0.lock().unwrap();
        if matches!(s.fault, Fault::Unavailable) {
            return Err(Error::Unsupported);
        }
        match s.rows.get_mut(&key) {
            None if mode == OpenMode::Create => {
                let a = Anchored {
                    fence: Fence {
                        key,
                        scope,
                        generation: 1,
                    },
                    head: Head::Virgin,
                };
                s.rows.insert(
                    key,
                    Row {
                        anchored: a,
                        takeover: false,
                    },
                );
                Ok(a)
            }
            Some(r)
                if mode == OpenMode::History
                    && r.takeover
                    && r.anchored.fence.scope == scope
                    && matches!(r.anchored.head, Head::Committed(_)) =>
            {
                r.takeover = false;
                r.anchored.fence.generation += 1;
                Ok(r.anchored)
            }
            _ => Err(Error::Conflict),
        }
    }
    fn current(&mut self, fence: Fence) -> Result<Anchored> {
        let s = self.0.lock().unwrap();
        if matches!(s.fault, Fault::Unavailable) {
            return Err(Error::Unsupported);
        }
        let a = s.rows.get(&fence.key).ok_or(Error::Unauthorized)?.anchored;
        if a.fence != fence {
            return Err(Error::Unauthorized);
        }
        Ok(a)
    }
    fn compare_exchange(
        &mut self,
        fence: Fence,
        expected: Head,
        next: Commitment,
    ) -> Result<Anchored> {
        let mut s = self.0.lock().unwrap();
        let fault = s.fault;
        if matches!(fault, Fault::ExitBeforeCas) {
            std::process::exit(73);
        }
        if matches!(fault, Fault::BeforeCas | Fault::Unavailable) {
            return Err(Error::Uncertain);
        }
        let r = s.rows.get_mut(&fence.key).ok_or(Error::Unauthorized)?;
        if r.anchored.fence != fence || r.anchored.head != expected || next.scope != fence.scope {
            return Err(Error::Conflict);
        }
        let old = match expected {
            Head::Virgin => 0,
            Head::Committed(c) => c.revision,
        };
        if old.checked_add(1) != Some(next.revision) {
            return Err(Error::Conflict);
        }
        r.anchored.head = Head::Committed(next);
        if matches!(fault, Fault::AfterCas) {
            return Err(Error::Uncertain);
        }
        if matches!(fault, Fault::LoseFence) {
            r.anchored.fence.generation += 1;
            return Err(Error::Uncertain);
        }
        let mut a = r.anchored;
        if matches!(fault, Fault::BadResponse) {
            a.fence.generation += 1;
        }
        Ok(a)
    }
    fn with_current<T>(
        &mut self,
        fence: Fence,
        expected: Commitment,
        op: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let s = self.0.lock().unwrap();
        let a = s.rows.get(&fence.key).ok_or(Error::Unauthorized)?.anchored;
        if a.fence != fence
            || a.head != Head::Committed(expected)
            || matches!(s.fault, Fault::Unavailable)
        {
            return Err(Error::Unauthorized);
        }
        if matches!(s.fault, Fault::GuardOmit) {
            return Err(Error::Uncertain);
        }
        // Mutex simulates the authority's serialized boundary, not external
        // antirollback or authentication. Only fixture code is invoked.
        let r = op();
        if matches!(s.fault, Fault::GuardAfter) {
            return Err(Error::Uncertain);
        }
        r
    }
}

fn scope() -> Scope {
    Scope {
        mission: "fixture-mission".into(),
        owner: CoreFrame(c::Owner {
            authority: c::AuthorityId([1; 16]),
            kind: c::OwnerKind::Client,
            subject: c::OwnerId([2; 16]),
        }),
        session: coordinator::hex(&[3; 32]),
    }
}
fn store(root: &Temp, a: &FixtureAnchor) -> Store<FixtureAnchor> {
    Store::open(&root.0, &scope(), OpenMode::Create, a.clone()).unwrap()
}
fn write_private(path: &Path, bytes: &[u8]) {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}

#[test]
fn real_cas_readback_conflict_and_historical_fence() {
    let t = Temp::new();
    let a = FixtureAnchor::new();
    let s = scope();
    let mut j = store(&t, &a);
    assert!(j.checked(MAX_SNAPSHOT_BYTES).unwrap().is_none());
    j.persist(&s, None, 1, b"first bytes").unwrap();
    j.persist(&s, Some(1), 2, b"second bytes").unwrap();
    assert_eq!(
        j.checked(MAX_SNAPSHOT_BYTES).unwrap().unwrap(),
        b"second bytes"
    );
    let disk = t.mission(&s).join("snapshot.v1");
    assert_eq!(fs::read(&disk).unwrap(), b"second bytes");
    assert_eq!(
        j.persist(&s, Some(1), 2, b"duplicate"),
        Err(Error::Conflict)
    );
    assert!(matches!(
        j.checked(MAX_SNAPSHOT_BYTES),
        Err(Error::Persistence)
    ));
    drop(j);
    assert!(Store::open(&t.0, &s, OpenMode::History, a.clone()).is_err());
    a.allow_history(&s);
    let mut old = Store::open(&t.0, &s, OpenMode::History, a.clone()).unwrap();
    assert_eq!(
        old.checked(MAX_SNAPSHOT_BYTES).unwrap().unwrap(),
        b"second bytes"
    );
    assert_eq!(a.row(&s).fence.generation, 2);
    assert!(matches!(a.row(&s).head,Head::Committed(c) if c.revision==2));
}

#[test]
fn virgin_is_global_owner_mission_not_missing_path_or_new_session() {
    let t = Temp::new();
    let other_root = Temp::new();
    let a = FixtureAnchor::new();
    let s = scope();
    let mut j = store(&t, &a);
    j.persist(&s, None, 1, b"bytes").unwrap();
    drop(j);
    let mut other_session = s.clone();
    other_session.session = coordinator::hex(&[4; 32]);
    assert!(scope_keys(&s).unwrap().0 == scope_keys(&other_session).unwrap().0);
    assert!(Store::open(&other_root.0, &other_session, OpenMode::Create, a.clone()).is_err());
    assert!(Store::open(&other_root.0, &s, OpenMode::Create, a.clone()).is_err());
    a.allow_history(&s);
    assert!(Store::open(&t.0, &other_session, OpenMode::History, a.clone()).is_err());
    // Remove only our synthetic snapshot; a committed anchor is never Virgin.
    fs::remove_file(t.mission(&s).join("snapshot.v1")).unwrap();
    assert!(Store::open(&t.0, &s, OpenMode::History, a.clone()).is_err());
    assert!(Store::open(&t.0, &s, OpenMode::Create, a.clone()).is_err());
    // Independent owner may explicitly provision its own mission.
    let mut other_owner = s.clone();
    other_owner.owner.0.subject = c::OwnerId([9; 16]);
    let mut new = Store::open(&t.0, &other_owner, OpenMode::Create, a.clone()).unwrap();
    new.persist(&other_owner, None, 1, b"separate").unwrap();
}

#[test]
fn actual_filesystem_rollback_or_corruption_mismatch_external_anchor() {
    for bad in [b"first".as_slice(), b"other".as_slice()] {
        let t = Temp::new();
        let a = FixtureAnchor::new();
        let s = scope();
        let mut j = store(&t, &a);
        j.persist(&s, None, 1, b"first").unwrap();
        j.persist(&s, Some(1), 2, b"latest").unwrap();
        drop(j);
        // Simulated local rollback/corruption with independent latest anchor.
        fs::write(t.mission(&s).join("snapshot.v1"), bad).unwrap();
        a.allow_history(&s);
        assert!(Store::open(&t.0, &s, OpenMode::History, a.clone()).is_err());
        assert!(matches!(a.row(&s).head,Head::Committed(c) if c.revision==2));
    }
}

#[test]
fn before_after_anchor_faults_and_wrong_response_keep_pending_fail_closed() {
    for fault in [
        Fault::BeforeCas,
        Fault::AfterCas,
        Fault::BadResponse,
        Fault::LoseFence,
    ] {
        let t = Temp::new();
        let a = FixtureAnchor::new();
        let s = scope();
        let mut j = store(&t, &a);
        j.persist(&s, None, 1, b"first").unwrap();
        a.fault(fault);
        assert!(j.persist(&s, Some(1), 2, b"second").is_err());
        assert!(j.checked(MAX_SNAPSHOT_BYTES).is_err());
        assert_eq!(
            fs::read(t.mission(&s).join("pending.v1")).unwrap(),
            b"second"
        );
        assert_eq!(
            fs::read(t.mission(&s).join("snapshot.v1")).unwrap(),
            b"first"
        );
        drop(j);
        a.fault(Fault::None);
        a.allow_history(&s);
        assert!(Store::open(&t.0, &s, OpenMode::History, a.clone()).is_err());
        assert!(Store::open(&t.0, &s, OpenMode::Create, a.clone()).is_err());
    }
}

#[test]
fn unavailable_anchor_never_virgin_and_no_write_or_guard_callback() {
    let t = Temp::new();
    let a = FixtureAnchor::new();
    let s = scope();
    a.fault(Fault::Unavailable);
    assert!(Store::open(&t.0, &s, OpenMode::Create, a.clone()).is_err());
    assert!(!t.mission(&s).exists());
    a.fault(Fault::None);
    let mut j = store(&t, &a);
    j.persist(&s, None, 1, b"first").unwrap();
    a.fault(Fault::Unavailable);
    assert!(j.persist(&s, Some(1), 2, b"second").is_err());
    assert!(!t.mission(&s).join("pending.v1").exists());
    assert_eq!(
        fs::read(t.mission(&s).join("snapshot.v1")).unwrap(),
        b"first"
    );
    let mut called = false;
    assert!(j
        .guard(|| {
            called = true;
            Ok(())
        })
        .is_err());
    assert!(!called);
}

#[test]
fn bounds_wrong_scope_revision_and_partial_pending() {
    for case in 0..5 {
        let t = Temp::new();
        let a = FixtureAnchor::new();
        let s = scope();
        let mut j = store(&t, &a);
        let mut foreign = s.clone();
        foreign.session = coordinator::hex(&[4; 32]);
        let r = match case {
            0 => j.persist(&s, None, 1, &[]),
            1 => j.persist(&s, None, 1, &vec![0; MAX_SNAPSHOT_BYTES + 1]),
            2 => j.persist(&foreign, None, 1, b"foreign"),
            3 => j.persist(&s, None, 2, b"bad rev"),
            _ => {
                write_private(&t.mission(&s).join("pending.v1"), b"partial");
                j.persist(&s, None, 1, b"new")
            }
        };
        assert!(r.is_err());
        assert!(matches!(a.row(&s).head, Head::Virgin));
        assert!(j.checked(MAX_SNAPSHOT_BYTES).is_err());
        assert!(!t.mission(&s).join("snapshot.v1").exists());
    }
    let t = Temp::new();
    let a = FixtureAnchor::new();
    let s = scope();
    let mut j = store(&t, &a);
    j.persist(&s, None, 1, b"longer").unwrap();
    assert!(matches!(j.checked(1), Err(Error::Limit)));
}

#[test]
fn rejects_unsafe_paths_permissions_symlinks_hardlinks_and_lock_replacement() {
    let t = Temp::new();
    let a = FixtureAnchor::new();
    let mut s = scope();
    s.mission = "../escape".into();
    assert!(Store::open(&t.0, &s, OpenMode::Create, a.clone()).is_err());
    assert!(Store::open(&t.0.join(".."), &scope(), OpenMode::Create, a.clone()).is_err());
    let link = t.0.join("alias");
    symlink(&t.0, &link).unwrap();
    assert!(Store::open(&link, &scope(), OpenMode::Create, a.clone()).is_err());
    fs::set_permissions(&t.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Store::open(&t.0, &scope(), OpenMode::Create, a.clone()).is_err());
    fs::set_permissions(&t.0, fs::Permissions::from_mode(0o700)).unwrap();
    for case in 0..5 {
        let t = Temp::new();
        let a = FixtureAnchor::new();
        let s = scope();
        let mut j = store(&t, &a);
        j.persist(&s, None, 1, b"first").unwrap();
        let p = t.mission(&s).join("snapshot.v1");
        match case {
            0 => fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap(),
            1 => {
                fs::rename(&p, t.0.join("other")).unwrap();
                symlink(t.0.join("other"), &p).unwrap();
            }
            2 => fs::hard_link(&p, t.0.join("other")).unwrap(),
            3 => {
                fs::rename(t.mission(&s).join("writer.lock"), t.0.join("old-lock")).unwrap();
                write_private(&t.mission(&s).join("writer.lock"), b"");
            }
            _ => fs::set_permissions(t.mission(&s), fs::Permissions::from_mode(0o755)).unwrap(),
        }
        assert!(j.checked(MAX_SNAPSHOT_BYTES).is_err());
        assert!(j.persist(&s, Some(1), 2, b"second").is_err());
    }
}

#[test]
fn process_helper() {
    let Ok(mode) = std::env::var("LOXI_NATIVE_HOST_TEST_MODE") else {
        return;
    };
    let root = PathBuf::from(std::env::var_os("LOXI_NATIVE_HOST_TEST_ROOT").unwrap());
    let a = FixtureAnchor::new();
    let s = scope();
    match mode.as_str() {
        "lock" => {
            // History takes the real OS lock before consulting the anchor.
            // This fresh synthetic anchor has no authoritative record.
            assert!(matches!(
                Store::open(&root, &s, OpenMode::History, a),
                Err(Error::Busy)
            ));
        }
        "crash" => {
            let mut j = Store::open(&root, &s, OpenMode::Create, a.clone()).unwrap();
            a.fault(Fault::ExitBeforeCas);
            let _ = j.persist(&s, None, 1, b"durable pending before abrupt exit");
            panic!("expected abrupt exit");
        }
        _ => panic!("unknown fixture mode"),
    }
}
fn child(t: &Temp, mode: &str) -> std::process::ExitStatus {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::process_helper", "--test-threads=1"])
        .env("LOXI_NATIVE_HOST_TEST_MODE", mode)
        .env("LOXI_NATIVE_HOST_TEST_ROOT", &t.0)
        .status()
        .unwrap()
}
#[test]
fn real_process_lock_excludes_second_writer_and_crash_pending_is_not_recreated() {
    let t = Temp::new();
    let a = FixtureAnchor::new();
    let s = scope();
    let mut j = store(&t, &a);
    j.persist(&s, None, 1, b"original").unwrap();
    assert!(child(&t, "lock").success());
    assert!(Store::open(&t.0, &s, OpenMode::History, a.clone()).is_err());
    assert_eq!(j.checked(MAX_SNAPSHOT_BYTES).unwrap().unwrap(), b"original");
    let crash = Temp::new();
    assert_eq!(child(&crash, "crash").code(), Some(73));
    assert_eq!(
        fs::read(crash.mission(&s).join("pending.v1")).unwrap(),
        b"durable pending before abrupt exit"
    );
    assert!(!crash.mission(&s).join("snapshot.v1").exists());
    let fresh_fixture = FixtureAnchor::new();
    assert!(Store::open(&crash.0, &s, OpenMode::History, fresh_fixture.clone()).is_err());
    assert!(Store::open(&crash.0, &s, OpenMode::Create, fresh_fixture).is_err());
}

fn profile() -> ai::ProfileDescriptor {
    let label = |f, s: &str| Some(ai::LabelField::commitment(f, s).unwrap());
    ai::ProfileDescriptor {
        declaration: ai::ModelDeclaration {
            selector: label(ai::LabelField::Selector, "fixture"),
            artifact: Some(c::Digest([5; 32])),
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
fn spec() -> MissionSpec {
    MissionSpec {
        scope: scope(),
        principal: PrincipalSelection {
            registration: "fixture-principal".into(),
            location: Location::Local,
            protocol: Protocol::Json,
        },
        allow_network: false,
        allow_delegation: true,
        allow_async: true,
        allow_mailbox: false,
        allow_result_inputs: false,
        preferences: "fixture only".into(),
        allowed_profiles: None,
        allowed_selectors: None,
        network_filter: AiFrame(ai::ProfileFilter::default()),
        local_choices: vec![LocalChoice {
            alias: "local-1".into(),
            descriptor: AiFrame(profile()),
        }],
        resources: CoreFrame(c::ResourceBounds {
            minimum: c::List(vec![c::ResourceAmount {
                kind: c::ResourceKind::Cpu,
                unit: c::Unit::Millicores,
                amount: 1000,
            }]),
        }),
        principal_context: vec![CoreFrame(
            ai::PayloadFormat::TextPlain
                .reference(c::Digest([6; 32]), ai::content_digest(b"fixture"), 7)
                .unwrap(),
        )],
        allowed_inputs: vec![],
        deadline_ms: NOW.utc_ms + 60_000,
    }
}
fn answer() -> Outcome {
    Outcome::Decision {
        reply: PrincipalReply::Json {
            finish: Finish::Stop,
            content: r#"{"calls":[],"answer":"fixture"}"#.into(),
        },
    }
}
fn start() -> Outcome {
    let task = TaskArgs {
        task_id: "task-1".into(),
        target: coordinator::Target::Local {
            alias: "local-1".into(),
            profile: coordinator::hex(&profile().reference().unwrap().identity.0),
        },
        objective: "fixture task".into(),
        expected_result: None,
        parameters: coordinator::OperationArgs::Llm {
            max_output_tokens: 16,
        },
        inputs: vec![],
        outputs: vec![coordinator::OutputArgs {
            kind: coordinator::OutputKind::Text,
            media_type: "text/plain".into(),
            max_bytes: 128,
        }],
        required_capabilities: vec![],
        runtime_ms: 8_000,
        retry_of: None,
    };
    let call = Call {
        id: "call-1".into(),
        action: Action::StartTask(task),
    };
    let v = serde_json::to_value(call.action).unwrap();
    Outcome::Decision{reply:PrincipalReply::Json{finish:Finish::Stop,
        content:serde_json::json!({"calls":[{"id":call.id,"name":v["name"],"arguments":v["args"]}],"answer":null}).to_string()}}
}

#[derive(Clone, Copy)]
enum PolicyFault {
    None,
    DenyOpen,
    DenyAuth,
    DenySnapshot,
    OmitSnapshot,
    DenyGate,
    OmitGate,
    WrongEdge,
    ExpiredEdge,
    RegressEdge,
    AfterEffect,
    DenyResult,
    DenyView,
}
struct PolicyState {
    now: Clock,
    fault: PolicyFault,
    next: Option<Outcome>,
    calls: usize,
    results: usize,
    controls: usize,
    pending: bool,
}
#[derive(Clone)]
struct FixturePolicy {
    state: Arc<Mutex<PolicyState>>,
    path: PathBuf,
}
impl FixturePolicy {
    fn new(t: &Temp) -> Self {
        Self {
            state: Arc::new(Mutex::new(PolicyState {
                now: NOW,
                fault: PolicyFault::None,
                next: Some(answer()),
                calls: 0,
                results: 0,
                controls: 0,
                pending: false,
            })),
            path: t.mission(&scope()).join("snapshot.v1"),
        }
    }
    fn fault(&self, f: PolicyFault) {
        self.state.lock().unwrap().fault = f;
    }
    fn calls(&self) -> usize {
        self.state.lock().unwrap().calls
    }
    fn results(&self) -> usize {
        self.state.lock().unwrap().results
    }
}
struct FixtureExecutor<'a> {
    s: &'a mut PolicyState,
    path: &'a Path,
}
impl Executor for FixtureExecutor<'_> {
    fn execute(&mut self, e: Execution<'_>) -> Result<Dispatch> {
        // Read actual published bytes inside synthetic effect; ensure Issued
        // precedes callback and the exact effect key and task are bound.
        let bytes = fs::read(self.path).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            v["effects"][(e.key.sequence - 1) as usize]["state"],
            "issued"
        );
        assert_eq!(
            v["effects"][(e.key.sequence - 1) as usize]["effect"],
            serde_json::to_value(e.effect).unwrap()
        );
        self.s.calls += 1;
        if control(e.effect) {
            self.s.controls += 1;
            let t = e.task.unwrap();
            return Ok(Dispatch::Immediate(Outcome::Task {
                update: TaskUpdate {
                    task_id: t.args.task_id.clone(),
                    request: t.request.clone(),
                    progress: TaskProgress::CancelRequested,
                },
            }));
        }
        if self.s.pending {
            return Ok(Dispatch::Pending);
        }
        if starting(e.effect) {
            let t = e.task.unwrap();
            return Ok(Dispatch::Immediate(Outcome::Task {
                update: TaskUpdate {
                    task_id: t.args.task_id.clone(),
                    request: t.request.clone(),
                    progress: TaskProgress::Running {
                        binding: Binding::Local {
                            invocation: coordinator::hex(&[7; 32]),
                        },
                    },
                },
            }));
        }
        Ok(Dispatch::Immediate(
            self.s.next.take().unwrap_or_else(answer),
        ))
    }
}
impl Authority for FixturePolicy {
    fn authorize_open(&mut self, s: &Scope, _: OpenMode) -> Result<()> {
        if s != &scope() || matches!(self.state.lock().unwrap().fault, PolicyFault::DenyOpen) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn authorize(&mut self, s: &MissionSpec, _: Access) -> Result<Clock> {
        let p = self.state.lock().unwrap();
        if s != &spec() || matches!(p.fault, PolicyFault::DenyAuth) {
            return Err(Error::Unauthorized);
        }
        Ok(p.now)
    }
    fn with_snapshot(
        &mut self,
        s: &MissionSpec,
        _: Option<u64>,
        _: u64,
        _: &[u8],
        op: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let p = self.state.lock().unwrap();
        if s != &spec() || matches!(p.fault, PolicyFault::DenySnapshot) {
            return Err(Error::Unauthorized);
        }
        if matches!(p.fault, PolicyFault::OmitSnapshot) {
            return Ok(());
        }
        op()
    }
    fn with_effect(
        &mut self,
        v: &EffectView<'_>,
        op: impl FnOnce(&mut dyn Executor, EdgeAuthorization) -> Result<()>,
    ) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        if matches!(s.fault, PolicyFault::DenyGate) {
            return Err(Error::Unauthorized);
        }
        if matches!(s.fault, PolicyFault::OmitGate) {
            return Ok(());
        }
        let now = s.now;
        let expiry = Clock {
            utc_ms: now.utc_ms + 1000,
            monotonic_ms: now.monotonic_ms + 1000,
        };
        let edge = match s.fault {
            PolicyFault::WrongEdge if control(v.effect) => EdgeAuthorization::Execution(now),
            PolicyFault::WrongEdge => EdgeAuthorization::Control {
                now,
                expires: expiry,
            },
            PolicyFault::ExpiredEdge if control(v.effect) => {
                EdgeAuthorization::Control { now, expires: now }
            }
            PolicyFault::ExpiredEdge => EdgeAuthorization::Execution(Clock {
                utc_ms: v.deadline_ms.unwrap(),
                monotonic_ms: now.monotonic_ms,
            }),
            PolicyFault::RegressEdge => EdgeAuthorization::Execution(Clock {
                utc_ms: now.utc_ms - 1,
                monotonic_ms: now.monotonic_ms,
            }),
            _ if control(v.effect) => EdgeAuthorization::Control {
                now,
                expires: expiry,
            },
            _ => EdgeAuthorization::Execution(now),
        };
        let r = op(
            &mut FixtureExecutor {
                s: &mut s,
                path: &self.path,
            },
            edge,
        );
        if matches!(s.fault, PolicyFault::AfterEffect) {
            return Err(Error::Uncertain);
        }
        r
    }
    fn verify_result(&mut self, _: &EffectView<'_>, _: &Outcome) -> Result<Clock> {
        let mut s = self.state.lock().unwrap();
        s.results += 1;
        if matches!(s.fault, PolicyFault::DenyResult) {
            return Err(Error::Unauthorized);
        }
        Ok(s.now)
    }
    fn authorize_view(&mut self, _: &MissionSpec, _: &MissionView) -> Result<()> {
        if matches!(self.state.lock().unwrap().fault, PolicyFault::DenyView) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
fn mission(
    t: &Temp,
    a: &FixtureAnchor,
    p: &FixturePolicy,
) -> NativeMission<FixtureAnchor, FixturePolicy> {
    NativeMission::create(&t.0, spec(), a.clone(), p.clone()).unwrap()
}
#[test]
fn actual_engine_persists_issued_before_synthetic_effect_and_verifies_result_duplicate() {
    let t = Temp::new();
    let a = FixtureAnchor::new();
    let p = FixturePolicy::new(&t);
    let mut m = mission(&t, &a, &p);
    let k = m.advance().unwrap();
    assert_eq!(m.ready().unwrap().len(), 1);
    assert!(matches!(m.dispatch(&k), Ok(EffectState::Resolved)));
    let v = m.inspect().unwrap();
    assert!(v.phase == Phase::Answered);
    assert_eq!(v.answer.as_deref(), Some("fixture"));
    assert_eq!(p.calls(), 1);
    assert_eq!(p.results(), 1);
    assert!(matches!(
        m.receive(&k, &answer()),
        Ok(EffectState::Resolved)
    ));
    assert_eq!(p.results(), 2);
    assert!(m.dispatch(&k).is_err());
    assert_eq!(p.calls(), 1);
    p.fault(PolicyFault::DenyView);
    assert!(m.inspect().is_err());
    p.fault(PolicyFault::DenyResult);
    assert!(m.receive(&k, &answer()).is_err());
    drop(m);
    a.allow_history(&scope());
    p.fault(PolicyFault::None);
    let mut h = NativeMission::restore(&t.0, &scope(), a.clone(), p.clone()).unwrap();
    assert!(h.inspect().unwrap().phase == Phase::RecoveryOnly);
    assert!(h.advance().is_err());
    assert!(h.dispatch(&k).is_err());
    assert!(h.receive(&k, &answer()).is_err());
    assert!(h.cancel().is_err());
    assert_eq!(p.calls(), 1);
}
#[test]
fn actual_engine_denied_open_auth_snapshot_and_gate_no_effect() {
    for fault in [
        PolicyFault::DenyOpen,
        PolicyFault::DenyAuth,
        PolicyFault::DenySnapshot,
        PolicyFault::OmitSnapshot,
    ] {
        let t = Temp::new();
        let a = FixtureAnchor::new();
        let p = FixturePolicy::new(&t);
        p.fault(fault);
        assert!(NativeMission::create(&t.0, spec(), a.clone(), p.clone()).is_err());
        assert_eq!(p.calls(), 0);
        assert!(!t.mission(&scope()).join("snapshot.v1").exists());
    }
    for fault in [
        PolicyFault::DenyGate,
        PolicyFault::OmitGate,
        PolicyFault::WrongEdge,
        PolicyFault::ExpiredEdge,
        PolicyFault::RegressEdge,
    ] {
        let t = Temp::new();
        let a = FixtureAnchor::new();
        let p = FixturePolicy::new(&t);
        let mut m = mission(&t, &a, &p);
        let k = m.advance().unwrap();
        p.fault(fault);
        assert!(matches!(m.dispatch(&k), Ok(EffectState::Blocked)));
        assert_eq!(p.calls(), 0);
        assert!(m.dispatch(&k).is_err());
    }
}
#[test]
fn actual_engine_pending_after_effect_failure_and_anchor_loss_no_replay() {
    for fault in [PolicyFault::AfterEffect, PolicyFault::DenyResult] {
        let t = Temp::new();
        let a = FixtureAnchor::new();
        let p = FixturePolicy::new(&t);
        let mut m = mission(&t, &a, &p);
        let k = m.advance().unwrap();
        p.fault(fault);
        let _ = m.dispatch(&k);
        assert_eq!(p.calls(), 1);
        assert!(m.dispatch(&k).is_err());
        assert_eq!(p.calls(), 1);
        assert!(m
            .inspect()
            .unwrap()
            .effects
            .iter()
            .any(|e| e.state == EffectState::Unknown));
    }
    let t = Temp::new();
    let a = FixtureAnchor::new();
    let p = FixturePolicy::new(&t);
    let mut m = mission(&t, &a, &p);
    p.state.lock().unwrap().pending = true;
    let k = m.advance().unwrap();
    assert!(matches!(m.dispatch(&k), Ok(EffectState::Waiting)));
    assert_eq!(p.calls(), 1);
    a.fault(Fault::Unavailable);
    assert!(m.receive(&k, &answer()).is_err());
    assert_eq!(p.results(), 0);
    a.fault(Fault::None);
    assert!(m.dispatch(&k).is_err());
    drop(m);
    a.allow_history(&scope());
    let mut h = NativeMission::restore(&t.0, &scope(), a, p.clone()).unwrap();
    let v = h.inspect().unwrap();
    assert!(v.phase == Phase::RecoveryOnly);
    assert!(v.effects.iter().any(|e| e.state == EffectState::Unknown));
    assert_eq!(p.calls(), 1);
}
#[test]
fn actual_engine_control_separate_authority_after_execution_expiry() {
    for fault in [
        PolicyFault::None,
        PolicyFault::WrongEdge,
        PolicyFault::ExpiredEdge,
    ] {
        let t = Temp::new();
        let a = FixtureAnchor::new();
        let p = FixturePolicy::new(&t);
        p.state.lock().unwrap().next = Some(start());
        let mut m = mission(&t, &a, &p);
        let k = m.advance().unwrap();
        m.dispatch(&k).unwrap();
        let k = m.ready().unwrap().pop().unwrap();
        m.dispatch(&k).unwrap();
        assert!(m.inspect().unwrap().tasks[0].state == TaskState::Running);
        p.state.lock().unwrap().now = Clock {
            utc_ms: NOW.utc_ms + 70_000,
            monotonic_ms: NOW.monotonic_ms + 70_000,
        };
        m.cancel().unwrap();
        let stop = m.ready().unwrap().pop().unwrap();
        p.fault(fault);
        let _ = m.dispatch(&stop);
        let good = matches!(fault, PolicyFault::None);
        assert_eq!(p.state.lock().unwrap().controls, usize::from(good));
        assert!(m
            .inspect()
            .unwrap()
            .tasks
            .iter()
            .all(|t| !matches!(t.state, TaskState::Completed | TaskState::Cancelled)));
        assert!(m.dispatch(&stop).is_err());
    }
}
#[test]
fn anchor_guard_denies_or_loses_boundary_never_accepts_outcome() {
    for fault in [Fault::GuardOmit, Fault::GuardAfter] {
        let t = Temp::new();
        let a = FixtureAnchor::new();
        let s = scope();
        let mut j = store(&t, &a);
        j.persist(&s, None, 1, b"first").unwrap();
        a.fault(fault);
        let mut called = false;
        assert!(j
            .guard(|| {
                called = true;
                Ok(42)
            })
            .is_err());
        assert_eq!(called, matches!(fault, Fault::GuardAfter));
        assert!(j.guard(|| Ok(42)).is_err());
    }
}

#[derive(Clone, Copy)]
enum EntryDiskFault {
    ChangedBytes,
    Pending,
}

// Synthetic fault injector, not a real independent anchor or an adversarial
// same-uid filesystem model. The fixture changes local disk state precisely
// after the anchor's current fence has been acquired, before its callback.
struct EntryFaultAnchor {
    inner: FixtureAnchor,
    snapshot: PathBuf,
    fault: EntryDiskFault,
    only_issued: bool,
    repair_after: bool,
    injected: bool,
}

impl Anchor for EntryFaultAnchor {
    fn acquire(&mut self, key: MissionKey, scope: Hash, mode: OpenMode) -> Result<Anchored> {
        self.inner.acquire(key, scope, mode)
    }
    fn current(&mut self, fence: Fence) -> Result<Anchored> {
        self.inner.current(fence)
    }
    fn compare_exchange(
        &mut self,
        fence: Fence,
        expected: Head,
        next: Commitment,
    ) -> Result<Anchored> {
        self.inner.compare_exchange(fence, expected, next)
    }
    fn with_current<T>(
        &mut self,
        fence: Fence,
        expected: Commitment,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let snapshot = &self.snapshot;
        let injected = &mut self.injected;
        let only_issued = self.only_issued;
        let repair_after = self.repair_after;
        let fault = self.fault;
        self.inner.with_current(fence, expected, || {
            let bytes = fs::read(snapshot).unwrap();
            let eligible = !only_issued
                || serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["effects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["state"] == "issued");
            if *injected || !eligible {
                return operation();
            }
            *injected = true;
            let pending = snapshot.with_file_name("pending.v1");
            match fault {
                EntryDiskFault::ChangedBytes => {
                    let mut corrupt = bytes.clone();
                    corrupt.push(b' ');
                    fs::write(snapshot, corrupt).unwrap();
                }
                EntryDiskFault::Pending => write_private(&pending, b"fixture pending"),
            }
            let result = operation();
            if repair_after {
                // Test-only cleanup of injected fault, not store recovery.
                match fault {
                    EntryDiskFault::ChangedBytes => fs::write(snapshot, bytes).unwrap(),
                    EntryDiskFault::Pending => fs::remove_file(pending).unwrap(),
                }
            }
            result
        })
    }
}

#[test]
fn r2_entry_disk_fault_blocks_actual_engine_executor() {
    for fault in [EntryDiskFault::ChangedBytes, EntryDiskFault::Pending] {
        let t = Temp::new();
        let a = FixtureAnchor::new();
        let p = FixturePolicy::new(&t);
        let wrapper = EntryFaultAnchor {
            inner: a.clone(),
            snapshot: p.path.clone(),
            fault,
            only_issued: true,
            repair_after: false,
            injected: false,
        };
        let mut m = NativeMission::create(&t.0, spec(), wrapper, p.clone()).unwrap();
        let key = m.advance().unwrap();
        assert!(m.dispatch(&key).is_err());
        assert_eq!(p.calls(), 0);
        assert_eq!(p.results(), 0);
        assert!(m.dispatch(&key).is_err());
        assert!(m.inspect().is_err());
        assert_eq!(p.calls(), 0);
        assert!(matches!(a.row(&scope()).head, Head::Committed(c) if c.revision == 3));
    }
}

#[test]
fn r2_repaired_entry_fault_does_not_unpoison_live_store() {
    for fault in [EntryDiskFault::ChangedBytes, EntryDiskFault::Pending] {
        let t = Temp::new();
        let a = FixtureAnchor::new();
        let s = scope();
        let path = t.mission(&s).join("snapshot.v1");
        let wrapper = EntryFaultAnchor {
            inner: a.clone(),
            snapshot: path.clone(),
            fault,
            only_issued: false,
            repair_after: true,
            injected: false,
        };
        let mut j = Store::open(&t.0, &s, OpenMode::Create, wrapper).unwrap();
        j.persist(&s, None, 1, b"first").unwrap();
        let mut called = false;
        assert!(j
            .guard(|| {
                called = true;
                Ok(())
            })
            .is_err());
        assert!(!called);
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert!(!path.with_file_name("pending.v1").exists());
        assert!(j.checked(MAX_SNAPSHOT_BYTES).is_err());
        assert!(j.persist(&s, Some(1), 2, b"second").is_err());
        assert!(j.guard(|| Ok(())).is_err());
        assert!(matches!(a.row(&s).head, Head::Committed(c) if c.revision == 1));
    }
}
