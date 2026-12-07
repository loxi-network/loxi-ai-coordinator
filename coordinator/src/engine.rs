use crate::{ai, core as c, wire::*, Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, io::Write};

pub const MAX_TASKS: usize = 16;
pub const MAX_EFFECTS: usize = 128;
pub const MAX_TURNS: usize = 16;
pub const MAX_SEEN: usize = 128;
pub const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub mission: String,
    pub owner: CoreFrame<c::Owner>,
    pub session: String,
}
impl Scope {
    fn validate(&self) -> Result<()> {
        token(&self.mission)?;
        parse_digest(&self.session)?;
        self.owner.0.validate()?;
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    Local,
    Remote,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalSelection {
    /// Opaque trusted host registration of one exact user-selected principal.
    pub registration: String,
    pub location: Location,
    #[serde(default)]
    pub protocol: Protocol,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalChoice {
    pub alias: String,
    pub descriptor: AiFrame<ai::ProfileDescriptor>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissionSpec {
    pub scope: Scope,
    pub principal: PrincipalSelection,
    /// Separate explicit permission: no remote principal or network discovery/
    /// execution in local-only mode, even if the model requests one.
    pub allow_network: bool,
    pub allow_delegation: bool,
    pub allow_async: bool,
    pub allow_mailbox: bool,
    pub allow_result_inputs: bool,
    pub preferences: String,
    pub allowed_profiles: Option<Vec<String>>,
    pub allowed_selectors: Option<Vec<String>>,
    pub network_filter: AiFrame<ai::ProfileFilter>,
    pub local_choices: Vec<LocalChoice>,
    /// Explicit Core minima selected by the host/user for this mission.
    pub resources: CoreFrame<c::ResourceBounds>,
    /// Principal context and delegated input permissions are separate.
    pub principal_context: Vec<CoreFrame<c::PayloadRef>>,
    pub allowed_inputs: Vec<CoreFrame<c::PayloadRef>>,
    pub deadline_ms: u64,
}
impl MissionSpec {
    fn validate(&self) -> Result<()> {
        self.scope.validate()?;
        token(&self.principal.registration)?;
        bounded_text(&self.preferences, 8000, false)?;
        if self.preferences.encode_utf16().count() > 2000
            || self.deadline_ms == 0
            || !self.allow_network && self.principal.location == Location::Remote
            || !self.allow_delegation
                && (self.allow_async
                    || self.allow_mailbox
                    || self.allow_result_inputs
                    || !self.local_choices.is_empty())
            || self.allow_mailbox && !self.allow_async
            || self.local_choices.len() > 32
            || self.principal_context.is_empty()
            || self.principal_context.len() > 32
            || self.allowed_inputs.len() > 32
        {
            return Err(Error::Invalid);
        }
        self.resources.0.validate()?;
        self.network_filter.0.validate()?;
        for set in [&self.allowed_profiles, &self.allowed_selectors]
            .into_iter()
            .flatten()
        {
            if set.len() > 64 {
                return Err(Error::Limit);
            }
            let mut unique = BTreeSet::new();
            for id in set {
                if !unique.insert(parse_digest(id)?) {
                    return Err(Error::Conflict);
                }
            }
        }
        let mut aliases = BTreeSet::new();
        for choice in &self.local_choices {
            token(&choice.alias)?;
            if !aliases.insert(&choice.alias) {
                return Err(Error::Conflict);
            }
            let public = choice.descriptor.0.public_projection()?;
            if !self.permits_profile(&public) {
                return Err(Error::Unauthorized);
            }
        }
        for refs in [&self.principal_context, &self.allowed_inputs] {
            let mut ids = BTreeSet::new();
            let mut bytes = 0u64;
            for r in refs {
                ai::PayloadFormat::from_schema(&r.0.schema)?.validate_ref(&r.0)?;
                if !ids.insert(r.0.id) {
                    return Err(Error::Conflict);
                }
                bytes = bytes.checked_add(r.0.bytes).ok_or(Error::Limit)?;
            }
            if bytes > ai::MAX_TOTAL_REF_BYTES {
                return Err(Error::Limit);
            }
        }
        // One opaque ID must never identify different content in the mission.
        for r in &self.principal_context {
            if self
                .allowed_inputs
                .iter()
                .any(|a| a.0.id == r.0.id && a != r)
            {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }
    fn permits_profile(&self, p: &ai::PublicProfile) -> bool {
        self.allowed_profiles
            .as_ref()
            .is_none_or(|ids| ids.contains(&hex(&p.reference.identity.0)))
            && self
                .allowed_selectors
                .as_ref()
                .is_none_or(|ids| ids.contains(&hex(&p.selector.0)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Clock {
    pub utc_ms: u64,
    pub monotonic_ms: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Create,
    Restore,
    Advance,
    Dispatch,
    Cancel,
    Tick,
    Inspect,
}

/// The host owns identity, revocation, consent, privacy/credential guards,
/// authenticated clocks, canonical journal custody and actual effect adapters.
/// No method is a public network DTO or a caller-asserted bool authorization.
pub trait Host {
    /// Authenticates the exact mission owner/session and immutable spec,
    /// checks current permission (including local-only isolation), and supplies
    /// a trusted nonregressive UTC/monotonic sample. Cancel/Tick/Restore need
    /// their own scoped authority, even after the execution deadline.
    /// Cancel is also the sample for dispatch of an exact cancellation effect;
    /// it grants no execution permission. with_effect must independently
    /// revalidate the control authority at the actual signal boundary.
    fn authorize(&mut self, spec: &MissionSpec, access: Access) -> Result<Clock>;
    /// Atomic durable CAS (None = virgin, not merely missing file). Mission
    /// identity is unique per owner across sessions; changing session cannot
    /// recreate a mission or its task keys. Bind exact scope/revision/bytes,
    /// single writer,
    /// authenticated integrity, anti-rollback, no recreation of missing state.
    /// Ok only after durable completion. Err can mean the write committed.
    fn persist(
        &mut self,
        scope: &Scope,
        expected: Option<u64>,
        revision: u64,
        snapshot: &[u8],
    ) -> Result<()>;
    /// Owner-scoped authenticated latest durable snapshot, with custody and
    /// integrity checked BEFORE returning bytes. No path/user supplied snapshot.
    fn load(&mut self, scope: &Scope, max_bytes: usize) -> Result<Vec<u8>>;
    /// Revalidate all live authority and data/privacy guards under a serialized
    /// boundary at the actual effect; enforce both deadlines, exact selected
    /// registration/target, local isolation and no buffered permits. For new
    /// starts the deadlines include the earliest unresolved sibling deadline.
    /// For cancellation, enforce current control permission and its separate
    /// deadline, never reuse revoked/expired execution authorization. The
    /// callback is the ONLY effect path and is invoked at most once. Missing
    /// authority never calls it. No fallback, retry or implicit enrollment.
    fn with_effect(
        &mut self,
        effect: &EffectView<'_>,
        operation: impl FnOnce(&mut dyn Executor) -> Result<()>,
    ) -> Result<()>;
    /// Authenticate exact effect result/owner/session/provenance and current
    /// permission to consume/disclose its contents, including privacy guards
    /// on decoded and serialized data. Verify actual upstream proof/receipt,
    /// independent local stop, no-effect evidence and data bytes as applicable.
    /// This is required even for immediate adapter results and duplicates.
    fn verify_result(&mut self, effect: &EffectView<'_>, outcome: &Outcome) -> Result<Clock>;
    /// Current owner-scoped disclosure authorization for the actual public
    /// projection, including prior catalogue, task outputs and answer.
    fn authorize_view(&mut self, spec: &MissionSpec, view: &MissionView) -> Result<()>;
}
pub trait Executor {
    /// One bounded nonblocking operation or synchronous bounded read. Pending
    /// is merely an accepted handoff; Err may mean an effect escaped.
    fn execute(&mut self, effect: Execution<'_>) -> Result<Dispatch>;
}
/// A usable default when no real effect gate is wired: it does nothing.
pub fn unavailable_effect(
    _: &EffectView<'_>,
    _: impl FnOnce(&mut dyn Executor) -> Result<()>,
) -> Result<()> {
    Err(Error::Unsupported)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    Unauthorized,
    Unavailable,
    RateLimited,
    InvalidResponse,
    Timeout,
    Uncertain,
    Unsupported,
    Stale,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Active,
    Answered,
    Failed,
    Cancelled,
    Expired,
    RecoveryOnly,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Queued,
    Running,
    CancelRequested,
    Unknown,
    Rejected,
    Completed,
    Partial,
    Failed,
    Cancelled,
    StoppedUnresolved,
}
impl TaskState {
    fn terminal(self) -> bool {
        matches!(
            self,
            Self::Rejected | Self::Completed | Self::Partial | Self::Failed | Self::Cancelled
        )
    }
    fn uncertain(self) -> bool {
        matches!(
            self,
            Self::Unknown | Self::CancelRequested | Self::StoppedUnresolved
        )
    }
    /// Physical cessation or proven absence of execution. Recovery may
    /// establish cessation without closing the logical AI result.
    fn closed_for_control(self) -> bool {
        self.terminal() || self == Self::StoppedUnresolved
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Binding {
    Network {
        hold: CoreFrame<c::Hold>,
    },
    /// Opaque durable original local invocation/fence identity from host.
    Local {
        invocation: String,
    },
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TaskProgress {
    Running {
        binding: Binding,
    },
    CancelRequested,
    Unknown,
    /// Host must positively prove no admission, launch or other effect could
    /// have escaped, across all relevant authorities. Missing entry is not it.
    NoEffect {
        evidence: String,
    },
    NetworkAck {
        hold: CoreFrame<c::Hold>,
        ack: CoreFrame<c::TerminalAck>,
        receipt: CoreFrame<c::SettlementReceipt>,
        report: Option<AiFrame<ai::ResultReport>>,
    },
    NetworkNeverDispatched {
        hold: CoreFrame<c::Hold>,
        proof: CoreFrame<c::NoDispatchProof>,
        intent: Option<CoreFrame<c::DispatchIntent>>,
        receipt: CoreFrame<c::SettlementReceipt>,
    },
    NetworkRecovered {
        hold: CoreFrame<c::Hold>,
        proof: CoreFrame<c::Reconciliation>,
        receipt: CoreFrame<c::SettlementReceipt>,
    },
    /// Local mailbox result is not a Grid receipt. Only an independent
    /// host-verified original stop+storage disposition can establish terminal.
    LocalStopped {
        invocation: String,
        evidence: String,
        report: AiFrame<ai::ResultReport>,
    },
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskUpdate {
    pub task_id: String,
    pub request: CoreFrame<c::TaskRequest>,
    pub progress: TaskProgress,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Outcome {
    Decision {
        reply: PrincipalReply,
    },
    Discovered {
        page: AiFrame<ai::CataloguePage>,
        descriptors: Vec<AiFrame<ai::ProfileDescriptor>>,
    },
    Task {
        update: TaskUpdate,
    },
    MailAccepted,
    Failure {
        code: Failure,
    },
}
pub enum Dispatch {
    Pending,
    Immediate(Outcome),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectKey {
    pub scope: Scope,
    pub sequence: u32,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Effect {
    Principal {
        turn: u16,
    },
    Action {
        call: Call,
    },
    /// User cancellation or a deadline; never a new semantic task decision.
    Stop {
        task_id: String,
    },
}
impl Effect {
    fn task_id(&self) -> Option<&str> {
        match self {
            Self::Stop { task_id } => Some(task_id),
            Self::Action { call } => match &call.action {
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
    fn start(&self) -> bool {
        matches!(
            self,
            Self::Action {
                call: Call {
                    action: Action::SpawnAgent(_) | Action::StartTask(_),
                    ..
                }
            }
        )
    }
    fn sync_spawn(&self) -> bool {
        matches!(
            self,
            Self::Action {
                call: Call {
                    action: Action::SpawnAgent(_),
                    ..
                }
            }
        )
    }
    fn cancel(&self) -> bool {
        matches!(
            self,
            Self::Stop { .. }
                | Self::Action {
                    call: Call {
                        action: Action::CancelTask(_),
                        ..
                    }
                }
        )
    }
    fn mail(&self) -> bool {
        matches!(
            self,
            Self::Action {
                call: Call {
                    action: Action::InstructTask(_),
                    ..
                }
            }
        )
    }
    fn discovery(&self) -> Option<&SearchArgs> {
        match self {
            Self::Action {
                call:
                    Call {
                        action: Action::DiscoverOffers(a),
                        ..
                    },
            } => Some(a),
            _ => None,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectState {
    Ready,
    Issued,
    Waiting,
    Resolved,
    Unknown,
    Blocked,
}
impl EffectState {
    fn open(self) -> bool {
        matches!(self, Self::Ready | Self::Issued | Self::Waiting)
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskBinding {
    pub args: TaskArgs,
    pub request: CoreFrame<c::TaskRequest>,
    pub descriptor: AiFrame<ai::ProfileDescriptor>,
    pub parameters: AiFrame<ai::TaskParameters>,
    pub monotonic_deadline_ms: u64,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskRecord {
    binding: TaskBinding,
    state: TaskState,
    original: Option<Binding>,
    terminal: Option<TaskProgress>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputView {
    pub id: String,
    pub media_type: String,
    pub bytes: u64,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskView {
    pub task_id: String,
    pub target: Target,
    pub state: TaskState,
    pub outputs: Vec<OutputView>,
}
impl TaskRecord {
    fn view(&self) -> Result<TaskView> {
        let report = match &self.terminal {
            Some(
                TaskProgress::NetworkAck {
                    report: Some(r), ..
                }
                | TaskProgress::LocalStopped { report: r, .. },
            ) => Some(&r.0),
            _ => None,
        };
        let mut outputs = Vec::new();
        if matches!(self.state, TaskState::Completed | TaskState::Partial) {
            for o in &report.ok_or(Error::Correlation)?.outputs.0 {
                outputs.push(OutputView {
                    id: hex(&o.payload.id.0),
                    media_type: ai::PayloadFormat::from_schema(&o.payload.schema)?
                        .media_type()
                        .into(),
                    bytes: o.payload.bytes,
                });
            }
        }
        Ok(TaskView {
            task_id: self.binding.args.task_id.clone(),
            target: self.binding.args.target.clone(),
            state: self.state,
            outputs,
        })
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Observation {
    Catalogue {
        page: AiFrame<ai::CataloguePage>,
        has_next: bool,
    },
    Task {
        task: TaskView,
    },
    MailAccepted,
    Failure {
        code: Failure,
    },
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EffectRecord {
    sequence: u32,
    effect: Effect,
    state: EffectState,
    /// Exact authenticated response identity, no raw provider reply retained.
    outcome_digest: Option<String>,
    observation: Option<Observation>,
    issued_at: Option<Clock>,
    original_at_issue: Option<Binding>,
    principal_at_issue: Option<PrincipalState>,
    /// Frozen earliest unresolved deadline at new-start issue, checked by
    /// the host at the real gate (not just at the earlier clock sample).
    #[serde(default)]
    start_fence: Option<Clock>,
}
impl EffectRecord {
    fn retire_obsolete_control(&mut self, task: &TaskView) {
        if self.state == EffectState::Ready
            && self.issued_at.is_none()
            && self.effect.cancel()
            && self.effect.task_id() == Some(task.task_id.as_str())
            && task.state.closed_for_control()
        {
            // A local resolution from already established task evidence,
            // not an executed signal or fabricated control outcome.
            self.state = EffectState::Resolved;
            self.observation = Some(Observation::Task { task: task.clone() });
        }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalState {
    allowed_inputs: Vec<OutputView>,
    tasks: Vec<TaskView>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Seen {
    entry: AiFrame<ai::CatalogueEntry>,
    descriptor: AiFrame<ai::ProfileDescriptor>,
    expires_ms: u64,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u8,
    revision: u64,
    spec: MissionSpec,
    phase: Phase,
    answer: Option<String>,
    clock: Clock,
    monotonic_deadline_ms: u64,
    turns: u16,
    effects: Vec<EffectRecord>,
    tasks: Vec<TaskRecord>,
    seen: Vec<Seen>,
}

pub struct PublicToolResult {
    pub effect_id: u32,
    pub turn: u16,
    pub call: Call,
    pub observation: Observation,
}
pub struct LocalProfileView {
    pub alias: String,
    pub profile: ai::PublicProfile,
}
pub struct PrincipalView<'a> {
    pub selection: &'a PrincipalSelection,
    pub preferences: &'a str,
    pub context: &'a [CoreFrame<c::PayloadRef>],
    pub local_profiles: Vec<LocalProfileView>,
    pub allowed_inputs: Vec<OutputView>,
    pub tools: Vec<PublicToolResult>,
    pub tasks: Vec<TaskView>,
    pub allow_network: bool,
    pub allow_delegation: bool,
    pub allow_async: bool,
    pub allow_mailbox: bool,
}
/// The adapter maps previous_page to the exact authorized AI Architect cursor
/// retained by the host. No host cursor or topology is visible to Principal.
pub struct SearchRequest {
    pub filter: ai::ProfileFilter,
    pub previous_page: Option<u32>,
    pub snapshot: Option<c::Digest>,
    pub offset: u32,
}
pub struct EffectView<'a> {
    pub key: EffectKey,
    pub effect: &'a Effect,
    pub spec: &'a MissionSpec,
    pub task: Option<&'a TaskBinding>,
    pub original: Option<&'a Binding>,
    pub principal: Option<PrincipalView<'a>>,
    pub search: Option<SearchRequest>,
    /// Gate-entry deadlines (not the delegated task's runtime budget).
    /// None only for control-plane cancellation: host applies its separate
    /// current control deadline, never reuses expired execution authorization.
    pub deadline_ms: Option<u64>,
    pub monotonic_deadline_ms: Option<u64>,
}
/// Minimal privileged executor input. Only Principal calls receive context
/// or preferences. Never send internal scope/hold/descriptor to a model.
pub struct Execution<'a> {
    pub key: &'a EffectKey,
    pub effect: &'a Effect,
    pub task: Option<&'a TaskBinding>,
    pub original: Option<&'a Binding>,
    pub principal: Option<&'a PrincipalView<'a>>,
    pub search: Option<&'a SearchRequest>,
    pub deadline_ms: Option<u64>,
    pub monotonic_deadline_ms: Option<u64>,
}
impl EffectView<'_> {
    fn execution(&self) -> Execution<'_> {
        Execution {
            key: &self.key,
            effect: self.effect,
            task: self.task,
            original: self.original,
            principal: self.principal.as_ref(),
            search: self.search.as_ref(),
            deadline_ms: self.deadline_ms,
            monotonic_deadline_ms: self.monotonic_deadline_ms,
        }
    }
}

impl Snapshot {
    fn task(&self, id: &str) -> Result<&TaskRecord> {
        self.tasks
            .iter()
            .find(|t| t.binding.args.task_id == id)
            .ok_or(Error::Correlation)
    }
    fn task_mut(&mut self, id: &str) -> Result<&mut TaskRecord> {
        self.tasks
            .iter_mut()
            .find(|t| t.binding.args.task_id == id)
            .ok_or(Error::Correlation)
    }
    fn effect(&self, id: u32) -> Result<&EffectRecord> {
        let i = id.checked_sub(1).ok_or(Error::Correlation)? as usize;
        self.effects
            .get(i)
            .filter(|e| e.sequence == id)
            .ok_or(Error::Correlation)
    }
    fn effect_mut(&mut self, id: u32) -> Result<&mut EffectRecord> {
        let i = id.checked_sub(1).ok_or(Error::Correlation)? as usize;
        self.effects
            .get_mut(i)
            .filter(|e| e.sequence == id)
            .ok_or(Error::Correlation)
    }
    fn push(&mut self, effect: Effect) -> Result<u32> {
        if self.effects.len() >= MAX_EFFECTS {
            return Err(Error::Limit);
        }
        let sequence = self.effects.len() as u32 + 1;
        self.effects.push(EffectRecord {
            sequence,
            effect,
            state: EffectState::Ready,
            outcome_digest: None,
            observation: None,
            issued_at: None,
            original_at_issue: None,
            principal_at_issue: None,
            start_fence: None,
        });
        Ok(sequence)
    }
    fn expired(&self, now: Clock) -> bool {
        now.utc_ms >= self.spec.deadline_ms || now.monotonic_ms >= self.monotonic_deadline_ms
    }
    fn clock(&mut self, now: Clock) -> Result<()> {
        if now.utc_ms < self.clock.utc_ms || now.monotonic_ms < self.clock.monotonic_ms {
            return Err(Error::Stale);
        }
        self.clock = now;
        Ok(())
    }
    fn search(&self, args: &SearchArgs, now: Clock) -> Result<SearchRequest> {
        if !self.spec.allow_network || !self.spec.allow_delegation {
            return Err(Error::Unauthorized);
        }
        if let Some(id) = args.next_page_of {
            if !args.cursor_only() {
                return Err(Error::Invalid);
            }
            let prev = self.effect(id)?;
            let Some(Observation::Catalogue {
                page,
                has_next: true,
            }) = &prev.observation
            else {
                return Err(Error::Correlation);
            };
            page.0.validity.live(now.utc_ms, 0)?;
            let filter =
                self.search_filter(prev.effect.discovery().ok_or(Error::Correlation)?, id)?;
            let offset = page
                .0
                .offset
                .checked_add(page.0.entries.0.len() as u32)
                .ok_or(Error::Limit)?;
            Ok(SearchRequest {
                filter,
                previous_page: Some(id),
                snapshot: Some(page.0.snapshot),
                offset,
            })
        } else {
            Ok(SearchRequest {
                filter: args.filter()?,
                previous_page: None,
                snapshot: None,
                offset: 0,
            })
        }
    }
    fn search_filter(&self, args: &SearchArgs, mut current: u32) -> Result<ai::ProfileFilter> {
        let mut a = args;
        for _ in 0..MAX_EFFECTS {
            match a.next_page_of {
                None => return a.filter(),
                Some(id) if id < current => {
                    current = id;
                    a = self
                        .effect(id)?
                        .effect
                        .discovery()
                        .ok_or(Error::Correlation)?;
                }
                _ => return Err(Error::Correlation),
            }
        }
        Err(Error::Limit)
    }
    fn input_refs(&self) -> Result<Vec<c::PayloadRef>> {
        let mut refs: Vec<_> = self
            .spec
            .allowed_inputs
            .iter()
            .map(|r| r.0.clone())
            .collect();
        if self.spec.allow_result_inputs {
            for t in &self.tasks {
                if !matches!(t.state, TaskState::Completed | TaskState::Partial) {
                    continue;
                }
                let report = match &t.terminal {
                    Some(
                        TaskProgress::NetworkAck {
                            report: Some(r), ..
                        }
                        | TaskProgress::LocalStopped { report: r, .. },
                    ) => &r.0,
                    _ => return Err(Error::Correlation),
                };
                for output in &report.outputs.0 {
                    if let Some(old) = refs.iter().find(|r| r.id == output.payload.id) {
                        if old != &output.payload {
                            return Err(Error::Conflict);
                        }
                    } else {
                        refs.push(output.payload.clone());
                    }
                }
            }
        }
        Ok(refs)
    }
    fn principal_state(&self) -> Result<PrincipalState> {
        let allowed_inputs = self
            .input_refs()?
            .iter()
            .map(|r| {
                Ok(OutputView {
                    id: hex(&r.id.0),
                    media_type: ai::PayloadFormat::from_schema(&r.schema)?
                        .media_type()
                        .into(),
                    bytes: r.bytes,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(PrincipalState {
            allowed_inputs,
            tasks: self
                .tasks
                .iter()
                .map(TaskRecord::view)
                .collect::<Result<_>>()?,
        })
    }
    fn principal_view(&self, id: u32) -> Result<PrincipalView<'_>> {
        let mut tools = Vec::new();
        let mut turn = 0;
        for record in self.effects.iter().take_while(|r| r.sequence < id) {
            if let Effect::Principal { turn: t } = &record.effect {
                turn = *t;
            }
            if let (Effect::Action { call }, Some(observation)) =
                (&record.effect, &record.observation)
            {
                tools.push(PublicToolResult {
                    effect_id: record.sequence,
                    turn,
                    call: call.clone(),
                    observation: observation.clone(),
                });
            }
        }
        let local_profiles = self
            .spec
            .local_choices
            .iter()
            .map(|c| {
                Ok(LocalProfileView {
                    alias: c.alias.clone(),
                    profile: c.descriptor.0.public_projection()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let frozen = self
            .effect(id)?
            .principal_at_issue
            .as_ref()
            .ok_or(Error::Correlation)?;
        Ok(PrincipalView {
            selection: &self.spec.principal,
            preferences: &self.spec.preferences,
            context: &self.spec.principal_context,
            local_profiles,
            allowed_inputs: frozen.allowed_inputs.clone(),
            tools,
            tasks: frozen.tasks.clone(),
            allow_network: self.spec.allow_network,
            allow_delegation: self.spec.allow_delegation,
            allow_async: self.spec.allow_async,
            allow_mailbox: self.spec.allow_mailbox,
        })
    }
    fn view(&self, id: u32) -> Result<EffectView<'_>> {
        let r = self.effect(id)?;
        let task = r.effect.task_id().map(|id| self.task(id)).transpose()?;
        let (deadline_ms, monotonic_deadline_ms) = if r.effect.cancel() {
            (None, None)
        } else if r.effect.start() {
            let t = &task.ok_or(Error::Correlation)?.binding;
            (
                Some(
                    r.start_fence
                        .map_or(t.request.0.requirement.window.expires_ms, |f| f.utc_ms),
                ),
                Some(
                    r.start_fence
                        .map_or(t.monotonic_deadline_ms, |f| f.monotonic_ms),
                ),
            )
        } else {
            (
                Some(self.spec.deadline_ms),
                Some(self.monotonic_deadline_ms),
            )
        };
        // A result verifier may need the original search after deadline.
        let at = r.issued_at.unwrap_or(self.clock);
        Ok(EffectView {
            key: EffectKey {
                scope: self.spec.scope.clone(),
                sequence: id,
            },
            effect: &r.effect,
            spec: &self.spec,
            task: task.map(|t| &t.binding),
            original: r.original_at_issue.as_ref(),
            principal: if matches!(r.effect, Effect::Principal { .. }) {
                Some(self.principal_view(id)?)
            } else {
                None
            },
            search: r
                .effect
                .discovery()
                .map(|a| self.search(a, at))
                .transpose()?,
            deadline_ms,
            monotonic_deadline_ms,
        })
    }
    fn chosen_descriptor(&self, target: &Target, now: Clock) -> Result<ai::ProfileDescriptor> {
        if !self.spec.allow_delegation {
            return Err(Error::Unauthorized);
        }
        let reference = profile_ref(target.profile())?;
        let descriptor = match target {
            Target::Local { alias, .. } => {
                token(alias)?;
                let choice = self
                    .spec
                    .local_choices
                    .iter()
                    .find(|c| &c.alias == alias)
                    .ok_or(Error::Unauthorized)?;
                choice.descriptor.0.clone()
            }
            Target::Network { .. } => {
                if !self.spec.allow_network {
                    return Err(Error::Unauthorized);
                }
                let seen = self
                    .seen
                    .iter()
                    .find(|s| s.entry.0.profile.reference == reference)
                    .ok_or(Error::Unauthorized)?;
                if now.utc_ms >= seen.expires_ms {
                    return Err(Error::Stale);
                }
                if seen
                    .entry
                    .0
                    .providers
                    .available_providers()
                    .is_none_or(|n| n == 0)
                {
                    return Err(Error::Stale);
                }
                if !self
                    .spec
                    .network_filter
                    .0
                    .matches_at(&seen.entry.0, now.utc_ms)?
                {
                    return Err(Error::Unauthorized);
                }
                seen.descriptor.0.clone()
            }
        };
        let public = descriptor.public_projection()?;
        if public.reference != reference || !self.spec.permits_profile(&public) {
            return Err(Error::Unauthorized);
        }
        Ok(descriptor)
    }
    fn task_binding(&self, args: &TaskArgs, now: Clock) -> Result<TaskBinding> {
        token(&args.task_id)?;
        if args.runtime_ms == 0
            || args.runtime_ms > 300_000
            || args.inputs.len() > 8
            || args.outputs.len() > 4
        {
            return Err(Error::Limit);
        }
        let end = now
            .utc_ms
            .checked_add(args.runtime_ms)
            .ok_or(Error::Limit)?;
        let mono = now
            .monotonic_ms
            .checked_add(args.runtime_ms)
            .ok_or(Error::Limit)?;
        if end > self.spec.deadline_ms || mono > self.monotonic_deadline_ms {
            return Err(Error::Stale);
        }
        let descriptor = self.chosen_descriptor(&args.target, now)?;
        let allowed = self.input_refs()?;
        let mut inputs = Vec::new();
        let mut specs = Vec::new();
        for i in &args.inputs {
            let id = parse_digest(&i.id)?;
            let r = allowed
                .iter()
                .find(|r| r.id == id)
                .ok_or(Error::Unauthorized)?;
            if inputs.iter().any(|p: &c::PayloadRef| p.id == id) {
                return Err(Error::Conflict);
            }
            inputs.push(r.clone());
            specs.push(ai::InputSpec {
                role: match i.role {
                    InputRole::Asset => ai::InputRole::Asset,
                    InputRole::Context => ai::InputRole::Context,
                },
                format: ai::PayloadFormat::from_schema(&r.schema)?,
            });
        }
        let mut outputs = Vec::new();
        for o in &args.outputs {
            let format = ai::PayloadFormat::ALL
                .into_iter()
                .find(|f| f.media_type() == o.media_type)
                .ok_or(Error::Invalid)?;
            outputs.push(ai::OutputSpec {
                kind: match o.kind {
                    OutputKind::Text => ai::OutputKind::Text,
                    OutputKind::Artifact => ai::OutputKind::Artifact,
                    OutputKind::Reference => ai::OutputKind::Reference,
                },
                format,
                max_bytes: o.max_bytes,
            });
        }
        let parameters = ai::TaskParameters {
            objective: ai::Instruction::new(&args.objective)?,
            expected_result: args
                .expected_result
                .as_deref()
                .map(ai::Instruction::new)
                .transpose()?,
            parameters: args.parameters.canonical(),
            inputs: ai::List(specs),
            outputs: ai::List(outputs),
            required_capabilities: ai::List(caps(&args.required_capabilities)?),
        };
        let id = task_identity(&self.spec.scope, &args.task_id, b"request")?;
        let request = c::TaskRequest {
            key: c::IdempotencyKey {
                domain: c::Name::new("ai")?,
                owner: self.spec.scope.owner.0.clone(),
                request: c::RequestId(id.0[..16].try_into().map_err(|_| Error::Invalid)?),
            },
            requirement: c::Requirement {
                operation: parameters.parameters.operation().qualified(),
                profile: descriptor.reference()?,
                required: parameters.required_ids()?,
                affinities: c::List(vec![]),
                resources: self.spec.resources.0.clone(),
                inputs: c::List(inputs),
                parameters: Some(parameters.reference(task_identity(
                    &self.spec.scope,
                    &args.task_id,
                    b"parameters",
                )?)?),
                window: c::Validity {
                    issued_ms: now.utc_ms,
                    expires_ms: end,
                },
                policy: c::ExecutionPolicy {
                    retry: c::RetryPolicy::Never,
                    payment: c::PaymentPolicy::FreeOnly,
                    max_runtime_ms: args.runtime_ms,
                },
            },
        };
        parameters.bind(&request, &descriptor)?;
        Ok(TaskBinding {
            args: args.clone(),
            request: CoreFrame(request),
            descriptor: AiFrame(descriptor),
            parameters: AiFrame(parameters),
            monotonic_deadline_ms: mono,
        })
    }
}

fn same_task_semantics(a: &TaskArgs, b: &TaskArgs) -> bool {
    let mut a = a.clone();
    let mut b = b.clone();
    a.task_id.clear();
    b.task_id.clear();
    a.retry_of = None;
    b.retry_of = None;
    a.required_capabilities.sort();
    b.required_capabilities.sort();
    a == b
}
fn task_identity(scope: &Scope, id: &str, domain: &[u8]) -> Result<c::Digest> {
    let mut bytes = b"LOXI-COORDINATOR-V1\0".to_vec();
    bytes.extend_from_slice(domain);
    bytes.push(0);
    bytes.extend_from_slice(&c::encode(&scope.owner.0)?);
    bytes.extend_from_slice(&(scope.mission.len() as u16).to_be_bytes());
    bytes.extend_from_slice(scope.mission.as_bytes());
    // Session is authorization context, not part of stable task identity.
    bytes.extend_from_slice(&(id.len() as u16).to_be_bytes());
    bytes.extend_from_slice(id.as_bytes());
    Ok(ai::content_digest(&bytes))
}
fn outcome_digest(outcome: &Outcome) -> Result<String> {
    match outcome {
        Outcome::Decision { reply } => check_reply_size(reply)?,
        Outcome::Discovered { descriptors, .. } if descriptors.len() > 16 => {
            return Err(Error::Limit)
        }
        Outcome::Task { update } => {
            token(&update.task_id)?;
            match &update.progress {
                TaskProgress::Running {
                    binding: Binding::Local { invocation },
                } => {
                    parse_digest(invocation)?;
                }
                TaskProgress::LocalStopped {
                    invocation,
                    evidence,
                    ..
                } => {
                    parse_digest(invocation)?;
                    parse_digest(evidence)?;
                }
                TaskProgress::NoEffect { evidence } => {
                    parse_digest(evidence)?;
                }
                _ => {}
            }
        }
        _ => {}
    }
    let bytes = bounded_json(outcome)?;
    Ok(hex(&ai::content_digest(&bytes).0))
}

impl Snapshot {
    fn plan(&mut self, decision: Decision, now: Clock) -> Result<()> {
        if self.phase != Phase::Active || self.expired(now) {
            return Err(Error::Stale);
        }
        match decision {
            Decision::Answer(answer) => {
                // Do not silently abandon an active asynchronous task. Unknown
                // remains visible separately even if Principal answers.
                if self
                    .tasks
                    .iter()
                    .any(|t| matches!(t.state, TaskState::Queued | TaskState::Running))
                {
                    return Err(Error::Busy);
                }
                self.answer = Some(answer);
                self.phase = Phase::Answered;
            }
            Decision::Actions(calls) => {
                if !self.spec.allow_delegation {
                    return Err(Error::Unauthorized);
                }
                let mut touched = BTreeSet::new();
                for call in calls {
                    if self
                        .effects
                        .iter()
                        .any(|r| matches!(&r.effect,Effect::Action{call:c} if c.id==call.id))
                    {
                        return Err(Error::Conflict);
                    }
                    let effect = Effect::Action { call: call.clone() };
                    if let Some(id) = effect.task_id() {
                        token(id)?;
                        if !touched.insert(id.to_owned()) {
                            return Err(Error::Conflict);
                        }
                    }
                    // Reserve capacity for one stop per task at all times.
                    if self.effects.len() >= MAX_EFFECTS - MAX_TASKS {
                        return Err(Error::Limit);
                    }
                    let mut existing = None;
                    match &call.action {
                        Action::DiscoverOffers(a) => {
                            self.search(a, now)?;
                        }
                        Action::SpawnAgent(a) | Action::StartTask(a) => {
                            if matches!(call.action, Action::StartTask(_)) && !self.spec.allow_async
                            {
                                return Err(Error::Unauthorized);
                            }
                            // Capabilities are a canonical set, not an ordered
                            // list. Validate duplicates even on an existing key.
                            caps(&a.required_capabilities)?;
                            if let Ok(t) = self.task(&a.task_id) {
                                if t.binding.args.retry_of != a.retry_of
                                    || !same_task_semantics(&t.binding.args, a)
                                {
                                    return Err(Error::Conflict);
                                }
                                existing = Some(t.view()?);
                            } else {
                                if self.tasks.len() >= MAX_TASKS {
                                    return Err(Error::Limit);
                                }
                                if self.tasks.iter().any(|t| t.state.uncertain()) {
                                    return Err(Error::Uncertain);
                                }
                                if a.target.local()
                                    && self.tasks.iter().any(|t| {
                                        t.binding.args.target.local() && !t.state.terminal()
                                    })
                                {
                                    return Err(Error::Busy);
                                }
                                if let Some(old) = &a.retry_of {
                                    token(old)?;
                                    if old == &a.task_id || !self.task(old)?.state.terminal() {
                                        return Err(Error::Uncertain);
                                    }
                                }
                                // A semantic duplicate needs an explicit new
                                // request after a positively closed predecessor.
                                let mut duplicate = false;
                                let mut named_duplicate = false;
                                for t in &self.tasks {
                                    if same_task_semantics(&t.binding.args, a) {
                                        duplicate = true;
                                        if !t.state.terminal() {
                                            return Err(Error::Conflict);
                                        }
                                        named_duplicate |=
                                            a.retry_of.as_ref() == Some(&t.binding.args.task_id);
                                    }
                                }
                                if duplicate && !named_duplicate {
                                    return Err(Error::Conflict);
                                }
                                let binding = self.task_binding(a, now)?;
                                if self
                                    .tasks
                                    .iter()
                                    .any(|t| t.binding.request.0.key == binding.request.0.key)
                                {
                                    return Err(Error::Conflict);
                                }
                                self.tasks.push(TaskRecord {
                                    binding,
                                    state: TaskState::Queued,
                                    original: None,
                                    terminal: None,
                                });
                            }
                        }
                        Action::TaskStatus(a) | Action::TaskResult(a) => {
                            self.task(&a.task_id)?;
                        }
                        Action::CancelTask(a) => {
                            let t = self.task(&a.task_id)?;
                            if t.state.closed_for_control()
                                || self.effects.iter().any(|r| {
                                    r.effect.cancel()
                                        && r.effect.task_id() == Some(a.task_id.as_str())
                                        && (r.issued_at.is_some() || r.state.open())
                                })
                            {
                                existing = Some(t.view()?);
                            }
                        }
                        Action::InstructTask(a) => {
                            if !self.spec.allow_mailbox {
                                return Err(Error::Unauthorized);
                            }
                            ai::Instruction::new(&a.instruction)?;
                            if self.task(&a.task_id)?.state != TaskState::Running {
                                return Err(Error::Busy);
                            }
                            if self.effects.iter().any(|r|matches!(&r.effect,Effect::Action{call:Call{action:Action::InstructTask(old),..}} if old==a)&&r.issued_at.is_some()){
                                return Err(Error::Conflict);
                            }
                        }
                    }
                    let id = self.push(effect)?;
                    if let Some(task) = existing {
                        let r = self.effect_mut(id)?;
                        r.state = EffectState::Resolved;
                        r.observation = Some(Observation::Task { task });
                    }
                }
            }
        }
        Ok(())
    }
    fn accept_page(
        &mut self,
        id: u32,
        page: &AiFrame<ai::CataloguePage>,
        descriptors: &[AiFrame<ai::ProfileDescriptor>],
        now: Clock,
    ) -> Result<Observation> {
        let p = &page.0;
        p.validate()?;
        p.validity.live(now.utc_ms, 0)?;
        if p.entries.0.len() > 16 || p.entries.0.len() != descriptors.len() {
            return Err(Error::Limit);
        }
        let args = self
            .effect(id)?
            .effect
            .discovery()
            .ok_or(Error::Correlation)?;
        let request = self.search(args, now)?;
        if request.offset != p.offset || request.snapshot.is_some_and(|s| s != p.snapshot) {
            return Err(Error::Correlation);
        }
        if let Some(prev) = request.previous_page {
            let Some(Observation::Catalogue { page: old, .. }) = &self.effect(prev)?.observation
            else {
                return Err(Error::Correlation);
            };
            if old.0.validity != p.validity
                || old.0.coverage != p.coverage
                || old.0.total_matches != p.total_matches
                || old
                    .0
                    .entries
                    .0
                    .last()
                    .zip(p.entries.0.first())
                    .is_some_and(|(a, b)| {
                        a.profile.reference.identity >= b.profile.reference.identity
                    })
            {
                return Err(Error::Correlation);
            }
        }
        for (entry, descriptor) in p.entries.0.iter().zip(descriptors) {
            entry.bind_descriptor(&descriptor.0)?;
            if !self.spec.permits_profile(&entry.profile)
                || !self.spec.network_filter.0.matches_at(entry, now.utc_ms)?
                || !request.filter.matches_at(entry, now.utc_ms)?
            {
                // Reject the whole unauthorized snapshot page, including its
                // counts; do not leak unauthorized rows via filtering.
                return Err(Error::Unauthorized);
            }
            let expires_ms = p.validity.expires_ms.min(entry.validity.expires_ms);
            if let Some(old) = self
                .seen
                .iter_mut()
                .find(|s| s.entry.0.profile.reference == entry.profile.reference)
            {
                if old.descriptor != *descriptor {
                    return Err(Error::Correlation);
                }
                if entry.validity.issued_ms >= old.entry.0.validity.issued_ms {
                    *old = Seen {
                        entry: AiFrame(entry.clone()),
                        descriptor: descriptor.clone(),
                        expires_ms,
                    };
                }
            } else {
                if self.seen.len() >= MAX_SEEN {
                    return Err(Error::Limit);
                }
                self.seen.push(Seen {
                    entry: AiFrame(entry.clone()),
                    descriptor: descriptor.clone(),
                    expires_ms,
                });
            }
        }
        let has_next = p
            .offset
            .checked_add(p.entries.0.len() as u32)
            .ok_or(Error::Limit)?
            < p.total_matches;
        Ok(Observation::Catalogue {
            page: page.clone(),
            has_next,
        })
    }
    fn validate_hold(task: &TaskRecord, hold: &c::Hold) -> Result<()> {
        hold.validate()?;
        let req = &task.binding.request.0;
        if task.binding.args.target.local()
            || hold.key != req.key
            || hold.semantic_digest != req.semantic_digest()?
            || !req.requirement.resources.satisfied_by(&hold.resources)?
        {
            return Err(Error::Correlation);
        }
        if let Some(old) = &task.original {
            let Binding::Network { hold: old } = old else {
                return Err(Error::Correlation);
            };
            if c::LeaseCorrelation::from_hold(&old.0)? != c::LeaseCorrelation::from_hold(hold)?
                || old.0.recovery_commitment != hold.recovery_commitment
            {
                return Err(Error::Correlation);
            }
        }
        Ok(())
    }
    fn validate_local(task: &TaskRecord, invocation: &str) -> Result<()> {
        parse_digest(invocation)?;
        if !task.binding.args.target.local() {
            return Err(Error::Correlation);
        }
        if let Some(old) = &task.original {
            if !matches!(old,Binding::Local{invocation:i} if i==invocation) {
                return Err(Error::Correlation);
            }
        }
        Ok(())
    }
    fn validate_receipt(
        task: &TaskRecord,
        hold: &c::Hold,
        proof: &c::ReleaseProof,
        receipt: &c::SettlementReceipt,
        now: Clock,
    ) -> Result<()> {
        Self::validate_hold(task, hold)?;
        proof.matches_hold(hold)?;
        receipt.matches_proof(proof)?;
        if receipt.settled_ms > now.utc_ms
            || receipt.settled_ms < task.binding.request.0.requirement.window.issued_ms
        {
            return Err(Error::Correlation);
        }
        Ok(())
    }
    fn validate_report(
        &self,
        id: &str,
        task: &TaskRecord,
        report: &ai::ResultReport,
        historical: bool,
    ) -> Result<()> {
        report.bind(
            &task.binding.request.0,
            &task.binding.descriptor.0,
            &task.binding.parameters.0,
        )?;
        for o in &report.outputs.0 {
            let previous = self
                .spec
                .allowed_inputs
                .iter()
                .chain(&self.spec.principal_context)
                .map(|r| &r.0);
            if previous.into_iter().any(|p| {
                p.id == o.payload.id && (*p != o.payload || o.kind != ai::OutputKind::Reference)
            }) {
                return Err(Error::Conflict);
            }
            for t in &self.tasks {
                if t.binding.args.task_id == id {
                    continue;
                }
                if let Some(
                    TaskProgress::NetworkAck {
                        report: Some(r), ..
                    }
                    | TaskProgress::LocalStopped { report: r, .. },
                ) = &t.terminal
                {
                    // During read-only restore, a later Reference may point
                    // to this earlier artifact. Never permit two producers
                    // or different bytes for one ID.
                    if r.0.outputs.0.iter().any(|prior| {
                        prior.payload.id == o.payload.id
                            && (prior.payload != o.payload
                                || (o.kind != ai::OutputKind::Reference
                                    && !(historical && prior.kind == ai::OutputKind::Reference)))
                    }) {
                        return Err(Error::Conflict);
                    }
                }
            }
        }
        Ok(())
    }
    fn task_progress(
        &mut self,
        id: &str,
        update: &TaskUpdate,
        now: Clock,
        historical: bool,
    ) -> Result<TaskView> {
        let task = self.task(id)?;
        if id != update.task_id || update.request != task.binding.request {
            return Err(Error::Correlation);
        }
        if task.state.terminal() || task.state == TaskState::StoppedUnresolved {
            if task.terminal.as_ref() == Some(&update.progress) {
                return task.view();
            }
            // A local gate rejection has no upstream proof and cannot be
            // transformed into a different observed execution.
            return Err(Error::Conflict);
        }
        let mut original = task.original.clone();
        let mut terminal = None;
        let state = match &update.progress {
            TaskProgress::Running { binding } => {
                match binding {
                    Binding::Network { hold } => {
                        Self::validate_hold(task, &hold.0)?;
                        if hold.0.slot_state != c::SlotState::Held {
                            return Err(Error::Correlation);
                        }
                    }
                    Binding::Local { invocation } => Self::validate_local(task, invocation)?,
                }
                original = Some(binding.clone());
                if task.state.uncertain() {
                    task.state
                } else {
                    TaskState::Running
                }
            }
            TaskProgress::CancelRequested => {
                if task.state == TaskState::Unknown {
                    TaskState::Unknown
                } else {
                    TaskState::CancelRequested
                }
            }
            TaskProgress::Unknown => TaskState::Unknown,
            TaskProgress::NoEffect { evidence } => {
                parse_digest(evidence)?;
                if task.original.is_some() {
                    return Err(Error::Conflict);
                }
                terminal = Some(update.progress.clone());
                TaskState::Rejected
            }
            TaskProgress::NetworkAck {
                hold,
                ack,
                receipt,
                report,
            } => {
                Self::validate_receipt(
                    task,
                    &hold.0,
                    &c::ReleaseProof::Ack(ack.0.clone()),
                    &receipt.0,
                    now,
                )?;
                let state = match ack.0.terminal {
                    c::TerminalState::Completed | c::TerminalState::Partial => {
                        let report = &report.as_ref().ok_or(Error::Correlation)?.0;
                        self.validate_report(id, task, report, historical)?;
                        report.bind_success_ack(
                            &ack.0,
                            &task.binding.request.0,
                            &task.binding.descriptor.0,
                            &task.binding.parameters.0,
                        )?;
                        if ack.0.terminal == c::TerminalState::Completed {
                            TaskState::Completed
                        } else {
                            TaskState::Partial
                        }
                    }
                    c::TerminalState::Failed | c::TerminalState::Cancelled => {
                        if report.is_some() {
                            return Err(Error::Correlation);
                        }
                        if ack.0.terminal == c::TerminalState::Failed {
                            TaskState::Failed
                        } else {
                            TaskState::Cancelled
                        }
                    }
                };
                original = Some(Binding::Network { hold: hold.clone() });
                terminal = Some(update.progress.clone());
                state
            }
            TaskProgress::NetworkNeverDispatched {
                hold,
                proof,
                intent,
                receipt,
            } => {
                if task.original.is_some() {
                    return Err(Error::Conflict);
                }
                proof.0.bind(&hold.0, intent.as_ref().map(|i| &i.0))?;
                Self::validate_receipt(
                    task,
                    &hold.0,
                    &c::ReleaseProof::NeverDispatched(proof.0.clone()),
                    &receipt.0,
                    now,
                )?;
                original = Some(Binding::Network { hold: hold.clone() });
                terminal = Some(update.progress.clone());
                TaskState::Rejected
            }
            TaskProgress::NetworkRecovered {
                hold,
                proof,
                receipt,
            } => {
                Self::validate_receipt(
                    task,
                    &hold.0,
                    &c::ReleaseProof::Recovery(proof.0.clone()),
                    &receipt.0,
                    now,
                )?;
                // A generic physical recovery proof is not a verified AI
                // storage disposition or a logical result.
                original = Some(Binding::Network { hold: hold.clone() });
                terminal = Some(update.progress.clone());
                TaskState::StoppedUnresolved
            }
            TaskProgress::LocalStopped {
                invocation,
                evidence,
                report,
            } => {
                Self::validate_local(task, invocation)?;
                parse_digest(evidence)?;
                self.validate_report(id, task, &report.0, historical)?;
                let state = match report.0.status {
                    ai::ResultStatus::Completed => TaskState::Completed,
                    ai::ResultStatus::Partial => TaskState::Partial,
                    ai::ResultStatus::Failed => TaskState::Failed,
                    ai::ResultStatus::Cancelled => TaskState::Cancelled,
                    ai::ResultStatus::Unknown => return Err(Error::Correlation),
                };
                original = Some(Binding::Local {
                    invocation: invocation.clone(),
                });
                terminal = Some(update.progress.clone());
                state
            }
        };
        // The same opaque lease or local invocation cannot identify two tasks.
        for other in &self.tasks {
            if other.binding.args.task_id == id {
                continue;
            }
            match (&original, &other.original) {
                (Some(Binding::Network { hold: a }), Some(Binding::Network { hold: b }))
                    if a.0.lease == b.0.lease =>
                {
                    return Err(Error::Conflict)
                }
                (
                    Some(Binding::Local { invocation: a }),
                    Some(Binding::Local { invocation: b }),
                ) if a == b => return Err(Error::Conflict),
                _ => {}
            }
            fn receipt(p: &Option<TaskProgress>) -> Option<c::ReceiptId> {
                match p {
                    Some(
                        TaskProgress::NetworkAck { receipt, .. }
                        | TaskProgress::NetworkNeverDispatched { receipt, .. }
                        | TaskProgress::NetworkRecovered { receipt, .. },
                    ) => Some(receipt.0.receipt),
                    _ => None,
                }
            }
            if receipt(&terminal).is_some_and(|r| Some(r) == receipt(&other.terminal)) {
                return Err(Error::Conflict);
            }
        }
        let task = self.task_mut(id)?;
        task.original = original;
        task.state = state;
        task.terminal = terminal;
        task.view()
    }
    fn failure(&mut self, id: u32, code: Failure, known_no_effect: bool) -> Result<()> {
        let effect = self.effect(id)?.effect.clone();
        if matches!(effect, Effect::Principal { .. }) {
            if self.phase == Phase::Active {
                self.phase = Phase::Failed;
            }
        }
        if let Some(task_id) = effect.task_id() {
            let t = self.task_mut(task_id)?;
            if !t.state.terminal() && t.state != TaskState::StoppedUnresolved {
                if effect.start() {
                    t.state = if known_no_effect {
                        TaskState::Rejected
                    } else {
                        TaskState::Unknown
                    };
                } else if (effect.cancel() || effect.mail()) && !known_no_effect {
                    t.state = TaskState::Unknown;
                }
            }
        }
        let r = self.effect_mut(id)?;
        r.state = if known_no_effect {
            EffectState::Blocked
        } else {
            EffectState::Unknown
        };
        r.observation = Some(Observation::Failure { code });
        Ok(())
    }
    fn apply(&mut self, id: u32, outcome: &Outcome, now: Clock) -> Result<()> {
        let effect = self.effect(id)?.effect.clone();
        let mut waiting = false;
        let observation = match outcome {
            Outcome::Failure { code } => {
                // Generic provider/transport errors never prove no effect.
                self.failure(id, *code, false)?;
                self.effect_mut(id)?.outcome_digest = Some(outcome_digest(outcome)?);
                return Ok(());
            }
            Outcome::Decision { reply } if matches!(effect, Effect::Principal { .. }) => {
                let d = normalize(self.spec.principal.protocol, reply)?;
                self.plan(d, now)?;
                None
            }
            Outcome::Discovered { page, descriptors } if effect.discovery().is_some() => {
                if self.phase != Phase::Active || self.expired(now) {
                    return Err(Error::Stale);
                }
                Some(self.accept_page(id, page, descriptors, now)?)
            }
            Outcome::Task { update } if effect.task_id().is_some() && !effect.mail() => {
                if effect.cancel() && matches!(update.progress, TaskProgress::Running { .. }) {
                    return Err(Error::Correlation);
                }
                let t = self.task_progress(
                    effect.task_id().ok_or(Error::Correlation)?,
                    update,
                    now,
                    false,
                )?;
                waiting = effect.sync_spawn() && t.state == TaskState::Running;
                Some(Observation::Task { task: t })
            }
            Outcome::MailAccepted if effect.mail() => Some(Observation::MailAccepted),
            _ => return Err(Error::Correlation),
        };
        let record = self.effect_mut(id)?;
        record.state = if waiting {
            EffectState::Waiting
        } else {
            EffectState::Resolved
        };
        record.outcome_digest = Some(outcome_digest(outcome)?);
        record.observation = observation;
        Ok(())
    }
    fn close(&mut self, phase: Phase) -> Result<()> {
        if self.phase == Phase::RecoveryOnly {
            return Err(Error::RecoveryOnly);
        }
        self.phase = phase;
        // Never issue any action which was queued before a user cancel/expiry.
        let open: Vec<_> = self
            .effects
            .iter()
            .filter(|r| r.state.open())
            .map(|r| (r.sequence, r.state, r.effect.clone()))
            .collect();
        for (id, state, effect) in open {
            if matches!(effect, Effect::Stop { .. }) {
                continue;
            }
            self.failure(id, Failure::Uncertain, state == EffectState::Ready)?;
        }
        let ids: Vec<_> = self
            .tasks
            .iter()
            .filter(|t| !t.state.terminal() && t.state != TaskState::StoppedUnresolved)
            .map(|t| t.binding.args.task_id.clone())
            .collect();
        for task_id in ids {
            // Unresolved execution remains uncertain regardless of whether
            // a cancellation signal was already issued, denied, or pending.
            self.task_mut(&task_id)?.state = TaskState::Unknown;
            // One cancellation signal per task; uncertain cancellation is
            // never replayed as a fresh effect.
            if self.effects.iter().any(|r| {
                r.effect.cancel()
                    && r.effect.task_id() == Some(task_id.as_str())
                    && (r.issued_at.is_some() || r.state.open())
            }) {
                continue;
            }
            self.push(Effect::Stop { task_id })?;
        }
        Ok(())
    }
    fn expire_tasks(&mut self, now: Clock) -> Result<()> {
        if !matches!(self.phase, Phase::Active | Phase::Answered | Phase::Failed) {
            return Ok(());
        }
        let ids: Vec<_> = self
            .tasks
            .iter()
            .filter(|t| {
                !t.state.terminal()
                    && t.state != TaskState::StoppedUnresolved
                    && (now.utc_ms >= t.binding.request.0.requirement.window.expires_ms
                        || now.monotonic_ms >= t.binding.monotonic_deadline_ms)
            })
            .map(|t| t.binding.args.task_id.clone())
            .collect();
        for task in ids {
            let open: Vec<_> = self
                .effects
                .iter()
                .filter(|r| {
                    r.state.open()
                        && r.effect.task_id() == Some(task.as_str())
                        && (r.effect.start() || r.effect.mail())
                })
                .map(|r| (r.sequence, r.state))
                .collect();
            for (id, state) in open {
                self.failure(id, Failure::Timeout, state == EffectState::Ready)?;
            }
            if self.task(&task)?.state.terminal() {
                continue;
            }
            // The uncertainty transition is independent of stop dedup.
            self.task_mut(&task)?.state = TaskState::Unknown;
            if !self.effects.iter().any(|r| {
                r.effect.cancel()
                    && r.effect.task_id() == Some(task.as_str())
                    && (r.state.open() || r.issued_at.is_some())
            }) {
                self.push(Effect::Stop { task_id: task })?;
            }
        }
        Ok(())
    }
    /// Retire only never-issued controls against already established task
    /// state. Commit this together with the closure, not in a second write.
    fn retire_closed_controls(&mut self) -> Result<()> {
        for task in &self.tasks {
            if task.state.closed_for_control() {
                let view = task.view()?;
                for effect in &mut self.effects {
                    effect.retire_obsolete_control(&view);
                }
            }
        }
        Ok(())
    }
    fn validate_history(&self) -> Result<()> {
        self.spec.validate()?;
        if self.version != 1
            || self.revision == 0
            || self.effects.len() > MAX_EFFECTS
            || self.tasks.len() > MAX_TASKS
            || self.seen.len() > MAX_SEEN
            || self.turns as usize > MAX_TURNS
        {
            return Err(Error::Invalid);
        }
        if let Some(a) = &self.answer {
            bounded_text(a, MAX_ANSWER_BYTES, true)?;
        }
        if self.phase == Phase::Answered && self.answer.is_none() {
            return Err(Error::Correlation);
        }
        let mut ids = BTreeSet::new();
        let mut keys = Vec::new();
        for t in &self.tasks {
            let b = &t.binding;
            token(&b.args.task_id)?;
            if !ids.insert(&b.args.task_id) || keys.contains(&b.request.0.key) {
                return Err(Error::Conflict);
            }
            keys.push(b.request.0.key.clone());
            b.parameters.0.bind(&b.request.0, &b.descriptor.0)?;
            let digest = task_identity(&self.spec.scope, &b.args.task_id, b"request")?;
            if b.request.0.key.owner != self.spec.scope.owner.0
                || b.request.0.key.request.0 != digest.0[..16]
                || b.request.0.requirement.profile != profile_ref(b.args.target.profile())?
                || b.request.0.requirement.window.expires_ms > self.spec.deadline_ms
                || b.monotonic_deadline_ms > self.monotonic_deadline_ms
                || b.request.0.requirement.resources != self.spec.resources.0
            {
                return Err(Error::Correlation);
            }
            if let Some(binding) = &t.original {
                match binding {
                    Binding::Network { hold } => Self::validate_hold(t, &hold.0)?,
                    Binding::Local { invocation } => Self::validate_local(t, invocation)?,
                }
            }
            // Revalidate historical terminal evidence structurally. Authentic
            // provenance/continuity still belongs to the host store.
            if let Some(progress) = &t.terminal {
                let mut replay = self.clone();
                let replay_task = replay.task_mut(&b.args.task_id)?;
                replay_task.state = TaskState::Unknown;
                replay_task.terminal = None;
                if matches!(progress, TaskProgress::NetworkNeverDispatched { .. }) {
                    replay_task.original = None;
                }
                let view = replay.task_progress(
                    &b.args.task_id,
                    &TaskUpdate {
                        task_id: b.args.task_id.clone(),
                        request: b.request.clone(),
                        progress: progress.clone(),
                    },
                    self.clock,
                    true,
                )?;
                if view.state != t.state {
                    return Err(Error::Correlation);
                }
            } else if matches!(
                t.state,
                TaskState::Completed
                    | TaskState::Partial
                    | TaskState::Failed
                    | TaskState::Cancelled
                    | TaskState::StoppedUnresolved
            ) {
                return Err(Error::Correlation);
            }
        }
        let mut calls = BTreeSet::new();
        let mut turns = 0u16;
        for (i, r) in self.effects.iter().enumerate() {
            if r.sequence != i as u32 + 1 {
                return Err(Error::Correlation);
            }
            if let Some(d) = &r.outcome_digest {
                parse_digest(d)?;
            }
            if matches!(r.state, EffectState::Issued | EffectState::Waiting)
                && r.issued_at.is_none()
            {
                return Err(Error::Correlation);
            }
            if (r.issued_at.is_some() && matches!(r.effect, Effect::Principal { .. }))
                != r.principal_at_issue.is_some()
            {
                return Err(Error::Correlation);
            }
            if let Some(fence) = r.start_fence {
                if !r.effect.start() || r.issued_at.is_none() {
                    return Err(Error::Correlation);
                }
                let task = self.task(r.effect.task_id().ok_or(Error::Correlation)?)?;
                let at = r.issued_at.ok_or(Error::Correlation)?;
                if fence.utc_ms <= at.utc_ms
                    || fence.monotonic_ms <= at.monotonic_ms
                    || fence.utc_ms > task.binding.request.0.requirement.window.expires_ms
                    || fence.monotonic_ms > task.binding.monotonic_deadline_ms
                {
                    return Err(Error::Correlation);
                }
            }
            if let Some(id) = r.effect.task_id() {
                self.task(id)?;
            }
            match &r.effect {
                Effect::Principal { turn } => {
                    turns += 1;
                    if *turn != turns {
                        return Err(Error::Correlation);
                    }
                }
                Effect::Action { call } => {
                    token(&call.id)?;
                    if !calls.insert(&call.id) {
                        return Err(Error::Conflict);
                    }
                    if let Some(a) = r.effect.discovery() {
                        if a.next_page_of.is_some_and(|p| p >= r.sequence) {
                            return Err(Error::Correlation);
                        }
                        self.search_filter(a, r.sequence)?;
                    }
                }
                _ => {}
            }
        }
        if turns != self.turns {
            return Err(Error::Correlation);
        }
        for seen in &self.seen {
            seen.entry.0.bind_descriptor(&seen.descriptor.0)?;
            if !self.spec.permits_profile(&seen.entry.0.profile)
                || seen.expires_ms > seen.entry.0.validity.expires_ms
            {
                return Err(Error::Correlation);
            }
        }
        Ok(())
    }
}

/// Single-writer coordinator. All external effects are invoked through the
/// host only after a durable intent. No detached executable permit is exposed.
pub struct Engine {
    state: Snapshot,
    poisoned: bool,
}
impl Engine {
    pub fn create(spec: MissionSpec, host: &mut impl Host) -> Result<Self> {
        spec.validate()?;
        let now = host.authorize(&spec, Access::Create)?;
        let duration = spec
            .deadline_ms
            .checked_sub(now.utc_ms)
            .ok_or(Error::Stale)?;
        if duration == 0 || duration > 300_000 {
            return Err(Error::Stale);
        }
        let monotonic_deadline_ms = now.monotonic_ms.checked_add(duration).ok_or(Error::Limit)?;
        let state = Snapshot {
            version: 1,
            revision: 1,
            spec,
            phase: Phase::Active,
            answer: None,
            clock: now,
            monotonic_deadline_ms,
            turns: 0,
            effects: vec![],
            tasks: vec![],
            seen: vec![],
        };
        let bytes = snapshot_bytes(&state)?;
        host.persist(&state.spec.scope, None, 1, &bytes)?;
        Ok(Self {
            state,
            poisoned: false,
        })
    }
    /// The current SDKs cannot establish live restart continuity. The only
    /// reopen mode is authenticated historical inspection; no new effect,
    /// even for a queued intent or an existing task, is replayed.
    pub fn restore(scope: &Scope, host: &mut impl Host) -> Result<Self> {
        scope.validate()?;
        let bytes = host.load(scope, MAX_SNAPSHOT_BYTES)?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(Error::Limit);
        }
        let state: Snapshot = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        if &state.spec.scope != scope {
            return Err(Error::Correlation);
        }
        state.validate_history()?;
        // Host authenticates the historical owner/session. Restart clock is
        // not assumed continuous and cannot re-enable an execution permit.
        host.authorize(&state.spec, Access::Restore)?;
        let mut engine = Self {
            state,
            poisoned: false,
        };
        let mut next = engine.state.clone();
        next.phase = Phase::RecoveryOnly;
        for r in &mut next.effects {
            if r.state.open() {
                r.state = EffectState::Unknown;
                r.observation = Some(Observation::Failure {
                    code: Failure::Uncertain,
                });
            }
        }
        for t in &mut next.tasks {
            if !t.state.terminal() && t.state != TaskState::StoppedUnresolved {
                t.state = TaskState::Unknown;
            }
        }
        engine.commit(next, host)?;
        Ok(engine)
    }
    fn live(&self) -> Result<()> {
        if self.poisoned {
            return Err(Error::Persistence);
        }
        if self.state.phase == Phase::RecoveryOnly {
            return Err(Error::RecoveryOnly);
        }
        Ok(())
    }
    fn commit(&mut self, mut next: Snapshot, host: &mut impl Host) -> Result<()> {
        // Also latch before encoding: a full/invalid snapshot after an
        // external effect must never leave a live writer on stale state.
        self.poisoned = true;
        next.retire_closed_controls()?;
        let expected = self.state.revision;
        next.revision = expected.checked_add(1).ok_or(Error::Limit)?;
        let bytes = snapshot_bytes(&next)?;
        // Latch before calling host: even an unwind or an ambiguous CAS
        // outcome cannot leave a usable old in-memory writer.
        host.persist(&next.spec.scope, Some(expected), next.revision, &bytes)
            .map_err(|_| Error::Persistence)?;
        self.state = next;
        self.poisoned = false;
        Ok(())
    }
    fn sample(&mut self, host: &mut impl Host, access: Access) -> Result<Clock> {
        let now = host.authorize(&self.state.spec, access)?;
        if now.utc_ms < self.state.clock.utc_ms || now.monotonic_ms < self.state.clock.monotonic_ms
        {
            self.poisoned = true;
            return Err(Error::Stale);
        }
        Ok(now)
    }
    /// Prepare exactly one call to the selected Principal, after every prior
    /// action in the batch has resolved/failed. Async starts may be running.
    pub fn advance(&mut self, host: &mut impl Host) -> Result<EffectKey> {
        self.live()?;
        if self.state.phase != Phase::Active {
            return Err(Error::Busy);
        }
        let now = self.sample(host, Access::Advance)?;
        // Expiry is safety state, not dependent on a scheduled tick.
        let mut aged = self.state.clone();
        aged.clock(now)?;
        aged.expire_tasks(now)?;
        if aged != self.state {
            self.commit(aged, host)?;
        }
        if self.state.expired(now) {
            return Err(Error::Stale);
        }
        if self.state.effects.iter().any(|r| r.state.open()) {
            return Err(Error::Busy);
        }
        if self.state.turns as usize >= MAX_TURNS
            || self.state.effects.len() >= MAX_EFFECTS - MAX_TASKS
        {
            return Err(Error::Limit);
        }
        let mut next = self.state.clone();
        next.clock(now)?;
        next.turns += 1;
        let turn = next.turns;
        let id = next.push(Effect::Principal { turn })?;
        self.commit(next, host)?;
        Ok(EffectKey {
            scope: self.state.spec.scope.clone(),
            sequence: id,
        })
    }
    fn key(&self, key: &EffectKey) -> Result<u32> {
        if key.scope != self.state.spec.scope {
            return Err(Error::Correlation);
        }
        self.state.effect(key.sequence)?;
        Ok(key.sequence)
    }
    /// Returns only identifiers. A key is not an execution permit.
    pub fn ready(&self, host: &mut impl Host) -> Result<Vec<EffectKey>> {
        self.live()?;
        host.authorize(&self.state.spec, Access::Inspect)?;
        Ok(self
            .state
            .effects
            .iter()
            .filter(|r| r.state == EffectState::Ready)
            .map(|r| EffectKey {
                scope: self.state.spec.scope.clone(),
                sequence: r.sequence,
            })
            .collect())
    }
    pub fn dispatch(&mut self, key: &EffectKey, host: &mut impl Host) -> Result<EffectState> {
        self.live()?;
        let id = self.key(key)?;
        let r = self.state.effect(id)?;
        if r.state != EffectState::Ready {
            return Err(Error::Conflict);
        }
        let effect = r.effect.clone();
        if self.state.phase != Phase::Active && !matches!(effect, Effect::Stop { .. }) {
            return Err(Error::Busy);
        }
        let now = self.sample(
            host,
            if effect.cancel() {
                Access::Cancel
            } else {
                Access::Dispatch
            },
        )?;
        // Revalidate queued task/discovery freshness and uncertainty at the
        // actual dispatch. A failed sibling may have become uncertain.
        let mut next = self.state.clone();
        next.clock(now)?;
        next.expire_tasks(now)?;
        next.retire_closed_controls()?;
        if next.effect(id)?.state != EffectState::Ready {
            let state = next.effect(id)?.state;
            self.commit(next, host)?;
            if effect.cancel() && state == EffectState::Resolved {
                return Ok(state);
            }
            return Err(Error::Stale);
        }
        let check = (|| -> Result<()> {
            if !effect.cancel() && next.expired(now) {
                return Err(Error::Stale);
            }
            if effect.start() {
                let t = next.task(effect.task_id().ok_or(Error::Correlation)?)?;
                if t.state != TaskState::Queued || next.tasks.iter().any(|t| t.state.uncertain()) {
                    return Err(Error::Uncertain);
                }
                if now.utc_ms >= t.binding.request.0.requirement.window.expires_ms
                    || now.monotonic_ms >= t.binding.monotonic_deadline_ms
                {
                    return Err(Error::Stale);
                }
                if next.chosen_descriptor(&t.binding.args.target, now)? != t.binding.descriptor.0 {
                    return Err(Error::Correlation);
                }
            }
            if let Some(args) = effect.discovery() {
                next.search(args, now)?;
            }
            if effect.mail()
                && next
                    .task(effect.task_id().ok_or(Error::Correlation)?)?
                    .state
                    != TaskState::Running
            {
                return Err(Error::Busy);
            }
            Ok(())
        })();
        if let Err(err) = check {
            next.failure(
                id,
                if err == Error::Stale {
                    Failure::Stale
                } else {
                    Failure::Uncertain
                },
                true,
            )?;
            self.commit(next, host)?;
            return Err(err);
        }
        let frozen = if matches!(effect, Effect::Principal { .. }) {
            Some(next.principal_state()?)
        } else {
            None
        };
        let original = effect
            .task_id()
            .map(|id| next.task(id))
            .transpose()?
            .and_then(|t| t.original.clone());
        // Fence a new launch against an earlier unresolved task expiring
        // between our clock sample and the actual serialized host gate.
        let start_fence = if effect.start() {
            let t = &next
                .task(effect.task_id().ok_or(Error::Correlation)?)?
                .binding;
            let mut deadline = Clock {
                utc_ms: t.request.0.requirement.window.expires_ms,
                monotonic_ms: t.monotonic_deadline_ms,
            };
            for prior in &next.tasks {
                if !prior.state.terminal() && prior.state != TaskState::StoppedUnresolved {
                    deadline.utc_ms = deadline
                        .utc_ms
                        .min(prior.binding.request.0.requirement.window.expires_ms);
                    deadline.monotonic_ms = deadline
                        .monotonic_ms
                        .min(prior.binding.monotonic_deadline_ms);
                }
            }
            Some(deadline)
        } else {
            None
        };
        let r = next.effect_mut(id)?;
        r.state = EffectState::Issued;
        r.issued_at = Some(now);
        r.principal_at_issue = frozen;
        r.original_at_issue = original;
        r.start_fence = start_fence;
        self.commit(next, host)?;
        let mut invoked = false;
        let mut outcome = None;
        // A panic after intent, including in the host gate or executor,
        // cannot leave sibling effects dispatchable in this instance.
        self.poisoned = true;
        let gate_result = {
            let view = self.state.view(id)?;
            host.with_effect(&view, |executor| {
                invoked = true;
                let returned = executor.execute(view.execution())?;
                outcome = Some(returned);
                Ok(())
            })
        };
        self.poisoned = false;
        let mut next = self.state.clone();
        if !invoked {
            next.failure(
                id,
                if gate_result == Err(Error::Unsupported) {
                    Failure::Unsupported
                } else if gate_result == Err(Error::Stale) {
                    Failure::Stale
                } else {
                    Failure::Unauthorized
                },
                true,
            )?;
            self.commit(next, host)?;
            return Ok(EffectState::Blocked);
        }
        if gate_result.is_err() || outcome.is_none() {
            next.failure(id, Failure::Uncertain, false)?;
            self.commit(next, host)?;
            return Ok(EffectState::Unknown);
        }
        match outcome.ok_or(Error::Uncertain)? {
            Dispatch::Pending => {
                next.effect_mut(id)?.state = EffectState::Waiting;
                self.commit(next, host)?;
            }
            Dispatch::Immediate(result) => {
                if let Err(error) = self.receive(key, &result, host) {
                    if self.poisoned {
                        return Err(error);
                    }
                    // If receive committed an authenticated invalid Principal
                    // response as failure, do not overwrite it.
                    if self.state.effect(id)?.state.open() {
                        let mut next = self.state.clone();
                        next.failure(id, Failure::Uncertain, false)?;
                        self.commit(next, host)?;
                    }
                    return Err(error);
                }
            }
        }
        Ok(self.state.effect(id)?.state)
    }
    /// Explicit authenticated outcome for an issued effect; no unsolicited
    /// task event, unknown-effect replay, or cross-mission result.
    pub fn receive(
        &mut self,
        key: &EffectKey,
        outcome: &Outcome,
        host: &mut impl Host,
    ) -> Result<EffectState> {
        self.live()?;
        let id = self.key(key)?;
        let digest = outcome_digest(outcome)?;
        let r = self.state.effect(id)?;
        if r.issued_at.is_none() {
            return Err(Error::Correlation);
        }
        let duplicate = r.outcome_digest.as_ref() == Some(&digest);
        if !duplicate && !matches!(r.state, EffectState::Issued | EffectState::Waiting) {
            return Err(Error::Conflict);
        }
        let principal = matches!(r.effect, Effect::Principal { .. });
        self.poisoned = true;
        let verified = {
            let view = self.state.view(id)?;
            host.verify_result(&view, outcome)
        };
        self.poisoned = false;
        let now = verified?;
        if now.utc_ms < self.state.clock.utc_ms || now.monotonic_ms < self.state.clock.monotonic_ms
        {
            self.poisoned = true;
            return Err(Error::Stale);
        }
        if duplicate {
            return Ok(self.state.effect(id)?.state);
        }
        if principal {
            // Persist elapsed deadlines independently of a later rejected
            // decision, using the authenticated result-boundary clock.
            let mut aged = self.state.clone();
            aged.clock(now)?;
            aged.expire_tasks(now)?;
            if aged != self.state {
                self.commit(aged, host)?;
            }
        }
        let mut next = self.state.clone();
        next.clock(now)?;
        if let Err(e) = next.apply(id, outcome, now) {
            if principal {
                // A verified but malformed Principal reply closes this turn
                // and mission. No automatic correction prompt or mode switch.
                let mut failed = self.state.clone();
                failed.clock(now)?;
                failed.failure(id, Failure::InvalidResponse, false)?;
                failed.effect_mut(id)?.outcome_digest = Some(digest);
                self.commit(failed, host)?;
            }
            return Err(e);
        }
        self.commit(next, host)?;
        Ok(self.state.effect(id)?.state)
    }
    /// Explicit user-authorized cancellation; no new task decisions, no
    /// conclusion about physical stop. Ready signals still require live gate.
    pub fn cancel(&mut self, host: &mut impl Host) -> Result<()> {
        self.live()?;
        let now = self.sample(host, Access::Cancel)?;
        if matches!(self.state.phase, Phase::Cancelled | Phase::Expired) {
            return Ok(());
        }
        let mut next = self.state.clone();
        next.clock(now)?;
        next.close(Phase::Cancelled)?;
        self.commit(next, host)
    }
    /// Host-driven trusted deadline tick. No wall clock, background loop or
    /// automatic retry. On task timeout only queue a cancellation signal.
    pub fn tick(&mut self, host: &mut impl Host) -> Result<()> {
        self.live()?;
        let now = self.sample(host, Access::Tick)?;
        let mut next = self.state.clone();
        next.clock(now)?;
        if next.expired(now)
            && !matches!(
                next.phase,
                Phase::Cancelled | Phase::Expired | Phase::Answered
            )
        {
            next.close(Phase::Expired)?;
        } else {
            next.expire_tasks(now)?;
        }
        if next == self.state {
            return Ok(());
        }
        self.commit(next, host)
    }
    pub fn inspect(&self, host: &mut impl Host) -> Result<MissionView> {
        if self.poisoned {
            return Err(Error::Persistence);
        }
        host.authorize(&self.state.spec, Access::Inspect)?;
        let view = MissionView {
            phase: self.state.phase,
            answer: self.state.answer.clone(),
            revision: self.state.revision,
            tasks: self
                .state
                .tasks
                .iter()
                .map(TaskRecord::view)
                .collect::<Result<_>>()?,
            effects: self
                .state
                .effects
                .iter()
                .map(|r| EffectSummary {
                    sequence: r.sequence,
                    state: r.state,
                    call_id: match &r.effect {
                        Effect::Action { call } => Some(call.id.clone()),
                        _ => None,
                    },
                    observation: r.observation.clone(),
                })
                .collect(),
        };
        host.authorize_view(&self.state.spec, &view)?;
        Ok(view)
    }
}
fn snapshot_bytes(snapshot: &Snapshot) -> Result<Vec<u8>> {
    bounded_json(snapshot)
}
fn bounded_json(value: &impl Serialize) -> Result<Vec<u8>> {
    struct Bounded {
        bytes: Vec<u8>,
        overflow: bool,
    }
    impl Write for Bounded {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            if b.len() > MAX_SNAPSHOT_BYTES - self.bytes.len() {
                self.overflow = true;
                return Err(std::io::Error::other("snapshot limit"));
            }
            self.bytes.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Bounded {
        bytes: Vec::new(),
        overflow: false,
    };
    serde_json::to_writer(&mut writer, value).map_err(|_| {
        if writer.overflow {
            Error::Limit
        } else {
            Error::Invalid
        }
    })?;
    Ok(writer.bytes)
}
pub struct MissionView {
    pub phase: Phase,
    pub answer: Option<String>,
    pub revision: u64,
    pub tasks: Vec<TaskView>,
    pub effects: Vec<EffectSummary>,
}
pub struct EffectSummary {
    pub sequence: u32,
    pub state: EffectState,
    pub call_id: Option<String>,
    pub observation: Option<Observation>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retirement_only_changes_matching_never_issued_controls() {
        // The public planner disallows two actions on the same task in a
        // batch. Exercise the shared reducer directly for an explicit Ready
        // cancel, as well as automatic Stop and issued/uncertain records.
        for explicit in [false, true] {
            for state in [
                EffectState::Ready,
                EffectState::Issued,
                EffectState::Waiting,
                EffectState::Unknown,
                EffectState::Resolved,
                EffectState::Blocked,
            ] {
                for task_state in [
                    TaskState::Queued,
                    TaskState::Running,
                    TaskState::Unknown,
                    TaskState::CancelRequested,
                    TaskState::Completed,
                    TaskState::Partial,
                    TaskState::Failed,
                    TaskState::Cancelled,
                    TaskState::Rejected,
                    TaskState::StoppedUnresolved,
                ] {
                    let effect = if explicit {
                        Effect::Action {
                            call: Call {
                                id: "cancel".into(),
                                action: Action::CancelTask(TaskIdArgs {
                                    task_id: "a".into(),
                                }),
                            },
                        }
                    } else {
                        Effect::Stop {
                            task_id: "a".into(),
                        }
                    };
                    let mut r = EffectRecord {
                        sequence: 1,
                        effect,
                        state,
                        outcome_digest: None,
                        observation: None,
                        issued_at: if state == EffectState::Ready {
                            None
                        } else {
                            Some(Clock {
                                utc_ms: 1,
                                monotonic_ms: 1,
                            })
                        },
                        original_at_issue: None,
                        principal_at_issue: None,
                        start_fence: None,
                    };
                    let before = r.clone();
                    let mut view = TaskView {
                        task_id: "other".into(),
                        target: Target::Local {
                            alias: "local".into(),
                            profile: "opaque".into(),
                        },
                        state: task_state,
                        outputs: vec![],
                    };
                    r.retire_obsolete_control(&view);
                    assert!(r == before);
                    view.task_id = "a".into();
                    r.retire_obsolete_control(&view);
                    if state == EffectState::Ready && task_state.closed_for_control() {
                        assert_eq!(r.state, EffectState::Resolved);
                        assert!(r.issued_at.is_none() && r.outcome_digest.is_none());
                        assert!(r.observation == Some(Observation::Task { task: view.clone() }));
                        let resolved = r.clone();
                        r.retire_obsolete_control(&view);
                        assert!(r == resolved);
                    } else {
                        assert!(r == before);
                    }
                }
            }
        }
    }
}
