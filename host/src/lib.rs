//! Native single-writer host composition. Optional Principal provider seam;
//! no live transport, worker, server, IPC, UI or production authority.
#![cfg(unix)]
mod anchor;
pub mod principal;
mod storage;

pub use anchor::{Anchor, Anchored, Commitment, Fence, Hash, Head, MissionKey, OpenMode};
use coordinator::{
    Access, Action, Binding, Clock, Effect, EffectKey, EffectState, EffectView, Engine, Error,
    Executor, Host, MissionSpec, MissionView, Outcome, OutputView, Phase, Result, Scope,
    TaskBinding, TaskView, MAX_SNAPSHOT_BYTES,
};
pub use loxi_ai_coordinator as coordinator;
use serde::Deserialize;
use std::path::Path;
use storage::Store;

/// Fresh authenticated observation at the actual authorized callback edge.
/// A control grant never doubles as execution authority.
pub enum EdgeAuthorization {
    Execution(Clock),
    Control { now: Clock, expires: Clock },
}

/// Trusted policy and effect adapters. Implementations authenticate actual
/// owner/session, permissions, live revocation, private data/credential
/// guards and independently sourced clocks. Not a browser DTO or an
/// authorization bool. No default implementation.
pub trait Authority {
    /// Separate scoped authorization to create or read original historical
    /// custody, before opening the filesystem or acquiring the anchor.
    fn authorize_open(&mut self, scope: &Scope, mode: OpenMode) -> Result<()>;
    fn authorize(&mut self, spec: &MissionSpec, access: Access) -> Result<Clock>;
    /// Exact snapshot custody/privacy authorization, distinct from an
    /// execution grant. Must permit recording uncertainty when authorized
    /// to persist history even after execution permission was revoked.
    fn with_snapshot(
        &mut self,
        spec: &MissionSpec,
        expected: Option<u64>,
        revision: u64,
        snapshot: &[u8],
        persist: impl FnOnce() -> Result<()>,
    ) -> Result<()>;
    /// Revalidate and serialize actual current execution/control authority,
    /// exact selected registration/task/original binding and privacy/data
    /// at the effect edge. Invoke only once, with a fresh trusted clock.
    /// Executor may perform one immediate bounded effect or authenticated
    /// handoff; it cannot export a cached permit or start later without
    /// revalidation. Err after callback is uncertain, not no-effect proof.
    fn with_effect(
        &mut self,
        view: &EffectView<'_>,
        operation: impl FnOnce(&mut dyn Executor, EdgeAuthorization) -> Result<()>,
    ) -> Result<()>;
    /// Independently authenticate exact original result source, bytes,
    /// storage disposition and actual proof/receipt/stop where applicable,
    /// including duplicates, and current disclosure permission.
    fn verify_result(&mut self, view: &EffectView<'_>, outcome: &Outcome) -> Result<Clock>;
    fn authorize_view(&mut self, spec: &MissionSpec, view: &MissionView) -> Result<()>;
}

// Pinned private snapshot envelope read only for defensive correlation.
// Never construct/repair/interpret semantic state here; Engine owns full
// encoding, validation, frozen projection and transitions. These structs
// intentionally read a subset of the existing exact pinned representation.
#[derive(Deserialize)]
struct Header {
    version: u8,
    revision: u64,
    spec: MissionSpec,
    phase: Phase,
    clock: Clock,
    monotonic_deadline_ms: u64,
    effects: Vec<Record>,
    tasks: Vec<TaskRecord>,
}
#[derive(Deserialize)]
struct Record {
    sequence: u32,
    effect: Effect,
    state: EffectState,
    issued_at: Option<Clock>,
    original_at_issue: Option<Binding>,
    principal_at_issue: Option<Frozen>,
    start_fence: Option<Clock>,
    observation: Option<coordinator::Observation>,
}
#[derive(Deserialize)]
struct Frozen {
    allowed_inputs: Vec<OutputView>,
    tasks: Vec<TaskView>,
}
#[derive(Deserialize)]
struct TaskRecord {
    binding: TaskBinding,
    state: coordinator::TaskState,
    original: Option<Binding>,
    terminal: Option<coordinator::TaskProgress>,
}

fn header(bytes: &[u8], scope: &Scope, revision: u64) -> Result<Header> {
    if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(Error::Limit);
    }
    let h: Header = serde_json::from_slice(bytes).map_err(|_| Error::Persistence)?;
    if h.version != 1
        || h.revision != revision
        || revision == 0
        || &h.spec.scope != scope
        || h.effects.len() > 128
        || h.tasks.len() > 16
        || h.effects
            .iter()
            .enumerate()
            .any(|(i, r)| r.sequence as usize != i + 1)
    {
        return Err(Error::Correlation);
    }
    Ok(h)
}

fn control(effect: &Effect) -> bool {
    matches!(
        effect,
        Effect::Stop { .. }
            | Effect::Action {
                call: coordinator::Call {
                    action: Action::CancelTask(_),
                    ..
                }
            }
    )
}
fn starting(effect: &Effect) -> bool {
    matches!(
        effect,
        Effect::Action {
            call: coordinator::Call {
                action: Action::SpawnAgent(_) | Action::StartTask(_),
                ..
            }
        }
    )
}
fn task_id(effect: &Effect) -> Option<&str> {
    match effect {
        Effect::Stop { task_id } => Some(task_id),
        Effect::Action { call } => match &call.action {
            Action::SpawnAgent(a) | Action::StartTask(a) => Some(&a.task_id),
            Action::TaskStatus(a) | Action::TaskResult(a) | Action::CancelTask(a) => {
                Some(&a.task_id)
            }
            Action::InstructTask(a) => Some(&a.task_id),
            _ => None,
        },
        _ => None,
    }
}

impl Header {
    /// Recover exact original output commitments from the authenticated
    /// Issued snapshot. Only the current frozen task projection and its
    /// matching historical observations may select a report.
    fn principal_outputs(
        &self,
        p: &coordinator::PrincipalView<'_>,
        sequence: u32,
    ) -> Result<principal::OriginalOutputs> {
        use coordinator::{ai, Observation, TaskProgress, TaskState};
        let mut originals = principal::OriginalOutputs::new();
        if self.tasks.len() != p.tasks.len() {
            return Err(Error::Correlation);
        }
        for (task, frozen) in self.tasks.iter().zip(&p.tasks) {
            if task.binding.args.task_id != frozen.task_id
                || task.binding.args.target != frozen.target
                || task.state != frozen.state
            {
                return Err(Error::Correlation);
            }
            let mut expected = Vec::new();
            if matches!(task.state, TaskState::Completed | TaskState::Partial) {
                let binding = &task.binding;
                let report = match (&task.terminal, &task.original) {
                    (
                        Some(TaskProgress::LocalStopped {
                            invocation,
                            evidence,
                            report,
                        }),
                        Some(Binding::Local {
                            invocation: original,
                        }),
                    ) if invocation == original && binding.args.target.local() => {
                        coordinator::parse_digest(invocation)?;
                        coordinator::parse_digest(evidence)?;
                        &report.0
                    }
                    (
                        Some(TaskProgress::NetworkAck {
                            hold,
                            ack,
                            receipt,
                            report: Some(report),
                        }),
                        Some(Binding::Network { hold: original }),
                    ) if hold == original && !binding.args.target.local() => {
                        let proof = coordinator::core::ReleaseProof::Ack(ack.0.clone());
                        proof.matches_hold(&hold.0)?;
                        receipt.0.matches_proof(&proof)?;
                        report.0.bind_success_ack(
                            &ack.0,
                            &binding.request.0,
                            &binding.descriptor.0,
                            &binding.parameters.0,
                        )?;
                        &report.0
                    }
                    _ => return Err(Error::Correlation),
                };
                report.bind(
                    &binding.request.0,
                    &binding.descriptor.0,
                    &binding.parameters.0,
                )?;
                if !matches!(
                    (task.state, report.status),
                    (TaskState::Completed, ai::ResultStatus::Completed)
                        | (TaskState::Partial, ai::ResultStatus::Partial)
                ) {
                    return Err(Error::Correlation);
                }
                for output in &report.outputs.0 {
                    let reference = &output.payload;
                    let id = coordinator::hex(&reference.id.0);
                    expected.push(OutputView {
                        id: id.clone(),
                        media_type: ai::PayloadFormat::from_schema(&reference.schema)?
                            .media_type()
                            .into(),
                        bytes: reference.bytes,
                    });
                    if originals
                        .insert((frozen.task_id.clone(), id), output.clone())
                        .is_some()
                    {
                        return Err(Error::Correlation);
                    }
                }
            }
            if expected != frozen.outputs {
                return Err(Error::Correlation);
            }
        }
        // Reconstruct the exact history projection from committed records.
        // No global ID lookup; historical terminal observations must bind
        // to the same immutable terminal task and its full output set.
        let mut tools = p.tools.iter();
        let mut turn = 0;
        for record in self.effects.iter().take_while(|r| r.sequence < sequence) {
            if let Effect::Principal { turn: t } = &record.effect {
                turn = *t;
            }
            if let (Effect::Action { call }, Some(observation)) =
                (&record.effect, &record.observation)
            {
                let projected = tools.next().ok_or(Error::Correlation)?;
                if projected.effect_id != record.sequence
                    || projected.turn != turn
                    || &projected.call != call
                    || &projected.observation != observation
                {
                    return Err(Error::Correlation);
                }
                if let Observation::Task { task } = observation {
                    if task_id(&record.effect) != Some(task.task_id.as_str()) {
                        return Err(Error::Correlation);
                    }
                    if !task.outputs.is_empty() && !p.tasks.iter().any(|f| f == task) {
                        return Err(Error::Correlation);
                    }
                }
            }
        }
        if tools.next().is_some() {
            return Err(Error::Correlation);
        }
        Ok(originals)
    }

    fn bind_effect(&self, view: &EffectView<'_>, issue: bool) -> Result<Clock> {
        if self.phase == Phase::RecoveryOnly
            || view.spec != &self.spec
            || view.key.scope != self.spec.scope
        {
            return Err(Error::Correlation);
        }
        let r = self
            .effects
            .get(view.key.sequence.checked_sub(1).ok_or(Error::Correlation)? as usize)
            .ok_or(Error::Correlation)?;
        let issued = r.issued_at.ok_or(Error::Correlation)?;
        if r.sequence != view.key.sequence
            || &r.effect != view.effect
            || (issue && r.state != EffectState::Issued)
            || r.original_at_issue.as_ref() != view.original
        {
            return Err(Error::Correlation);
        }
        let task = task_id(view.effect)
            .map(|id| {
                self.tasks
                    .iter()
                    .find(|t| t.binding.args.task_id == id)
                    .map(|t| &t.binding)
                    .ok_or(Error::Correlation)
            })
            .transpose()?;
        if task != view.task {
            return Err(Error::Correlation);
        }
        match (&r.principal_at_issue, &view.principal) {
            (Some(f), Some(p))
                if matches!(view.effect, Effect::Principal { .. })
                    && f.allowed_inputs == p.allowed_inputs
                    && f.tasks == p.tasks
                    && p.selection == &self.spec.principal
                    && p.preferences == self.spec.preferences
                    && p.context == self.spec.principal_context.as_slice()
                    && p.allow_network == self.spec.allow_network
                    && p.allow_delegation == self.spec.allow_delegation
                    && p.allow_async == self.spec.allow_async
                    && p.allow_mailbox == self.spec.allow_mailbox => {}
            (None, None) if !matches!(view.effect, Effect::Principal { .. }) => {}
            _ => return Err(Error::Correlation),
        }
        let deadlines = if control(view.effect) {
            (None, None)
        } else if starting(view.effect) {
            let t = task.ok_or(Error::Correlation)?;
            let d = r.start_fence.ok_or(Error::Correlation)?;
            if d.utc_ms > t.request.0.requirement.window.expires_ms
                || d.monotonic_ms > t.monotonic_deadline_ms
            {
                return Err(Error::Correlation);
            }
            (Some(d.utc_ms), Some(d.monotonic_ms))
        } else {
            (
                Some(self.spec.deadline_ms),
                Some(self.monotonic_deadline_ms),
            )
        };
        if deadlines != (view.deadline_ms, view.monotonic_deadline_ms) {
            return Err(Error::Correlation);
        }
        Ok(issued)
    }
}

#[derive(Default)]
struct ClockFence {
    last: Option<Clock>,
    broken: bool,
}
impl ClockFence {
    fn accept(&mut self, now: Clock) -> Result<Clock> {
        if self.broken {
            return Err(Error::Stale);
        }
        if self
            .last
            .is_some_and(|p| now.utc_ms < p.utc_ms || now.monotonic_ms < p.monotonic_ms)
        {
            self.broken = true;
            return Err(Error::Stale);
        }
        self.last = Some(now);
        Ok(now)
    }
    fn edge(
        &mut self,
        issued: Clock,
        view: &EffectView<'_>,
        edge: EdgeAuthorization,
    ) -> Result<()> {
        let (now, expires) = match edge {
            EdgeAuthorization::Execution(now) if !control(view.effect) => (
                now,
                Clock {
                    utc_ms: view.deadline_ms.ok_or(Error::Correlation)?,
                    monotonic_ms: view.monotonic_deadline_ms.ok_or(Error::Correlation)?,
                },
            ),
            EdgeAuthorization::Control { now, expires }
                if control(view.effect)
                    && view.deadline_ms.is_none()
                    && view.monotonic_deadline_ms.is_none() =>
            {
                (now, expires)
            }
            _ => return Err(Error::Unauthorized),
        };
        self.accept(now)?;
        if now.utc_ms < issued.utc_ms || now.monotonic_ms < issued.monotonic_ms {
            self.broken = true;
            return Err(Error::Stale);
        }
        if now.utc_ms >= expires.utc_ms || now.monotonic_ms >= expires.monotonic_ms {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

// Not exported: only the pinned Engine in NativeMission can supply effect
// views or snapshot bytes. No public API to call Host::persist/with_effect
// with a forged snapshot/permit. Authorities remain privileged code.
struct NativeHost<A, P> {
    store: Store<A>,
    policy: P,
    scope: Scope,
    mode: OpenMode,
    initial_spec: Option<MissionSpec>,
    clock: ClockFence,
    principal_provider: Option<principal::Adapter>,
}
impl<A: Anchor, P: Authority> NativeHost<A, P> {
    fn current(&mut self) -> Result<Option<Header>> {
        let bytes = self.store.checked(MAX_SNAPSHOT_BYTES)?;
        match (self.store.revision(), bytes) {
            (None, None) => Ok(None),
            (Some(r), Some(bytes)) => Ok(Some(header(&bytes, &self.scope, r)?)),
            _ => Err(Error::Persistence),
        }
    }
    fn bound(&mut self, spec: &MissionSpec) -> Result<Option<Header>> {
        if spec.scope != self.scope {
            return Err(Error::Correlation);
        }
        let h = self.current()?;
        if h.as_ref().is_some_and(|h| &h.spec != spec)
            || self.initial_spec.as_ref().is_some_and(|s| s != spec)
        {
            return Err(Error::Correlation);
        }
        Ok(h)
    }
}
impl<A: Anchor, P: Authority> Host for NativeHost<A, P> {
    fn authorize(&mut self, spec: &MissionSpec, access: Access) -> Result<Clock> {
        let h = self.bound(spec)?;
        if h.is_none() && (self.mode != OpenMode::Create || access != Access::Create) {
            return Err(Error::Unauthorized);
        }
        if self.mode == OpenMode::History && !matches!(access, Access::Restore | Access::Inspect) {
            return Err(Error::RecoveryOnly);
        }
        let now = if h.is_some() {
            self.store.guard(|| self.policy.authorize(spec, access))?
        } else {
            self.policy.authorize(spec, access)?
        };
        self.clock.accept(now)
    }

    fn persist(
        &mut self,
        scope: &Scope,
        expected: Option<u64>,
        revision: u64,
        snapshot: &[u8],
    ) -> Result<()> {
        if scope != &self.scope {
            return Err(Error::Correlation);
        }
        let next = header(snapshot, scope, revision)?;
        let old = self.bound(&next.spec)?;
        if self.store.revision() != expected {
            return Err(Error::Conflict);
        }
        if self.mode == OpenMode::History
            && (expected.is_none() || next.phase != Phase::RecoveryOnly)
        {
            return Err(Error::RecoveryOnly);
        }
        if let Some(old) = old {
            if next.clock.utc_ms < old.clock.utc_ms
                || next.clock.monotonic_ms < old.clock.monotonic_ms
            {
                return Err(Error::Stale);
            }
        } else if expected.is_some() || self.mode != OpenMode::Create || revision != 1 {
            return Err(Error::Conflict);
        }
        let mut result = None;
        self.policy
            .with_snapshot(&next.spec, expected, revision, snapshot, || {
                let r = self.store.persist(scope, expected, revision, snapshot);
                result = Some(r);
                r
            })?;
        // The storage callback must actually finish, not merely be
        // authorized/queued. A swallowed callback error is still an error.
        result.ok_or(Error::Persistence)?
    }

    fn load(&mut self, scope: &Scope, max_bytes: usize) -> Result<Vec<u8>> {
        if scope != &self.scope || self.mode != OpenMode::History {
            return Err(Error::Unauthorized);
        }
        self.policy.authorize_open(scope, OpenMode::History)?;
        let bytes = self.store.checked(max_bytes)?.ok_or(Error::Persistence)?;
        header(
            &bytes,
            scope,
            self.store.revision().ok_or(Error::Persistence)?,
        )?;
        self.store.guard(|| Ok(bytes))
    }

    fn with_effect(
        &mut self,
        view: &EffectView<'_>,
        operation: impl FnOnce(&mut dyn Executor) -> Result<()>,
    ) -> Result<()> {
        if self.mode != OpenMode::Create {
            return Err(Error::RecoveryOnly);
        }
        let h = self.bound(view.spec)?.ok_or(Error::Persistence)?;
        let issued = h.bind_effect(view, true)?;
        let mut called = false;
        let mut callback_ok = false;
        self.store.guard(|| {
            self.policy.with_effect(view, |executor, edge| {
                called = true;
                self.clock.edge(issued, view, edge)?;
                let result = match (&mut self.principal_provider, view.effect) {
                    (Some(provider), Effect::Principal { .. }) => {
                        // h was read at this exact revision and the Store
                        // revalidated the same commitment inside its held
                        // current anchor before entering this callback.
                        let originals = h.principal_outputs(
                            view.principal.as_ref().ok_or(Error::Correlation)?,
                            view.key.sequence,
                        )?;
                        operation(&mut provider.bound(&view.key, &originals))
                    }
                    _ => operation(executor),
                };
                callback_ok = result.is_ok();
                result
            })?;
            // A privileged policy that forgets/swallow-errors in the
            // callback must not be interpreted as successful execution.
            if !called {
                return Err(Error::Unauthorized);
            }
            if !callback_ok {
                return Err(Error::Uncertain);
            }
            Ok(())
        })
    }

    fn verify_result(&mut self, view: &EffectView<'_>, outcome: &Outcome) -> Result<Clock> {
        if self.mode != OpenMode::Create {
            return Err(Error::RecoveryOnly);
        }
        let h = self.bound(view.spec)?.ok_or(Error::Persistence)?;
        let issued = h.bind_effect(view, false)?;
        let now = self
            .store
            .guard(|| self.policy.verify_result(view, outcome))?;
        if now.utc_ms < issued.utc_ms || now.monotonic_ms < issued.monotonic_ms {
            self.clock.broken = true;
            return Err(Error::Stale);
        }
        self.clock.accept(now)
    }

    fn authorize_view(&mut self, spec: &MissionSpec, view: &MissionView) -> Result<()> {
        let h = self.bound(spec)?.ok_or(Error::Persistence)?;
        if h.revision != view.revision || h.phase != view.phase {
            return Err(Error::Correlation);
        }
        self.store.guard(|| self.policy.authorize_view(spec, view))
    }
}

/// Owns the actual pinned Engine and its single writer/authorities. Only
/// explicit driver operations; no implicit loop, polling or replay.
pub struct NativeMission<A, P> {
    engine: Engine,
    host: NativeHost<A, P>,
}
impl<A: Anchor, P: Authority> NativeMission<A, P> {
    pub fn create(root: &Path, spec: MissionSpec, anchor: A, mut policy: P) -> Result<Self> {
        anchor::scope_keys(&spec.scope)?;
        policy.authorize_open(&spec.scope, OpenMode::Create)?;
        let mut clock = ClockFence::default();
        clock.accept(policy.authorize(&spec, Access::Create)?)?;
        let mut host = NativeHost {
            store: Store::open(root, &spec.scope, OpenMode::Create, anchor)?,
            scope: spec.scope.clone(),
            mode: OpenMode::Create,
            initial_spec: Some(spec.clone()),
            policy,
            clock,
            principal_provider: None,
        };
        let engine = Engine::create(spec, &mut host)?;
        Ok(Self { engine, host })
    }
    /// Install the privileged B1 adapter for the exact immutable selection.
    /// There is no built-in network transport or permissive gate.
    pub fn create_with_principal_provider(
        root: &Path,
        spec: MissionSpec,
        anchor: A,
        policy: P,
        registration: principal::Registration,
        gate: Box<dyn principal::ProviderGate>,
    ) -> Result<Self> {
        let adapter = principal::Adapter::new(&spec, registration, gate)?;
        let mut mission = Self::create(root, spec, anchor, policy)?;
        mission.host.principal_provider = Some(adapter);
        Ok(mission)
    }
    pub fn restore(root: &Path, scope: &Scope, anchor: A, mut policy: P) -> Result<Self> {
        anchor::scope_keys(scope)?;
        policy.authorize_open(scope, OpenMode::History)?;
        let mut host = NativeHost {
            store: Store::open(root, scope, OpenMode::History, anchor)?,
            scope: scope.clone(),
            mode: OpenMode::History,
            initial_spec: None,
            policy,
            clock: ClockFence::default(),
            principal_provider: None,
        };
        let engine = Engine::restore(scope, &mut host)?;
        Ok(Self { engine, host })
    }
    pub fn advance(&mut self) -> Result<EffectKey> {
        self.engine.advance(&mut self.host)
    }
    pub fn ready(&mut self) -> Result<Vec<EffectKey>> {
        self.engine.ready(&mut self.host)
    }
    pub fn dispatch(&mut self, key: &EffectKey) -> Result<EffectState> {
        self.engine.dispatch(key, &mut self.host)
    }
    pub fn receive(&mut self, key: &EffectKey, outcome: &Outcome) -> Result<EffectState> {
        self.engine.receive(key, outcome, &mut self.host)
    }
    pub fn cancel(&mut self) -> Result<()> {
        self.engine.cancel(&mut self.host)
    }
    pub fn tick(&mut self) -> Result<()> {
        self.engine.tick(&mut self.host)
    }
    pub fn inspect(&mut self) -> Result<MissionView> {
        self.engine.inspect(&mut self.host)
    }
}

#[cfg(test)]
mod tests;
