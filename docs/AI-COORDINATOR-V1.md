# AI Coordinator V1 — LOXI-28

## Scope and ownership

The Principal selected by the user is the only semantic decision-maker. It decides discovery, exact profile and target, task content, parallel calls, asynchronous work, mailbox instructions, evaluation, explicit retries and the final answer. The coordinator never scores profiles, decomposes a prompt, selects an alternative, modifies a task after selection, chooses a provider, switches protocol or retries on its own. Preferences are context for the Principal, not policy or authorization. A rejected or rate-limited Principal turn is a failure, not permission to call another model.

The root crate remains the approved LOXI-36 AI contracts (unchanged bytes, wire, fixtures and lock). The new standalone `coordinator/` crate has its own manifest and lock; it uses the existing contracts via `path = ".."`, avoiding a circular Git dependency and preserving existing consumers. Core is the only Loxi Git dependency. Native and wasm32-unknown-unknown use the same engine and JSON parser, without a runtime, SDK transport, filesystem or OS clock dependency.

| Approved reference | Commit | Tree |
|---|---|---|
| AI contracts (local base) | acf91c612b6b4ba071bfb318111ee86d5c82497e | a65ed872f163ab9b85f9b918c6aa59c2200f3165 |
| Core (normal Git dependency) | 9313bd761f96da1b609326ef77dedbc1bc24bbb5 | b1aa5a834e1fd338fe98ddc09c1f5070f3785fd0 |
| Grid (adapter reference) | 8229b6ebf03c16cf772a9a118bfb1441cda19c6f | e3d6c61fa0929efb95431af372bafddbcf7d57d8 |
| Architect SDK | 4ac65d21b5f8e06bb430722b9ce479802e6c562a | ffd203833dc0d36b55def998c0579c00c0051979 |
| Worker SDK | 11aaf74d3437f41ca42972d66b5d5fbad6a7b5ec | aec6468c351098ea2eadcfda7cb33c145dffb16a |
| AI Architect | 6c23efeed9c08899cfd94a0d1b5b4c17653212fd | ad5592871f7898bc14a45c46716c38f7d5ab63e6 |
| AI Worker | e982bc4323d0636c6f3e2d4b6b5008d2ff3f7748 | 459d203b413dc16b82239a641549ccaf4de55b5c |

References above were checked from exact local Git objects, not from moving branch names. Native SDKs and runtimes are deliberately not dependencies of the portable engine. No copied Core/AI canonical wire definitions; private snapshot JSON embeds their actual canonical frames.

## Integration and decision protocol

1. The trusted host authenticates the user/session and creates an immutable MissionSpec: selected Principal registration, locality, explicit protocol (NativeTools default), user permissions, exact profile/selector allowlists, local registrations, catalogue restrictions, allowed input references, resource minima and deadline. A local-only mission cannot select a remote Principal or use network discovery/execution. No registration or enrollment is implicit.
2. Engine::advance durably plans a Principal effect. Engine::dispatch first checks the current authorization and deadlines, then commits an Issued intent before invoking a host gate. PrincipalView contains preferences, authorized context references, public local profiles, earlier tool observations, permitted inputs and task state at issue. The adapter reads only authorized data and renders the view for the selected Principal. Internal mission scope, leases, descriptors and credentials are not model messages.
3. PrincipalView::contract supplies the same closed action argument schemas in native tools or an explicitly selected JSON decision contract. Native uses typed finish status and call IDs, with no mixed nonempty answer and actions. JSON uses an object with calls (each has id, name, arguments) and a mandatory answer: explicit null for actions, a string for the final answer. Example: `{"calls":[{"id":"discover","name":"discover_offers","arguments":{"available":true}}],"answer":null}`. Final: `{"calls":[],"answer":"..."}`. Both protocols require objects at argument and nested object positions, never positional arrays; JSON envelope and call entries also require objects. Raw argument parsing rejects duplicate keys without a Value/map round trip, unknown fields/actions, invalid/truncated finish, mixed answer/actions, duplicate IDs, bounds violations and protocol mismatch. No correction or fallback turn is automatically issued.
4. The engine validates the complete decision against one state snapshot and commits it atomically. A failed call in a batch does not create any sibling intents. A batch contains at most three actions. It does not authorize a task from a discovery in that same batch. Engine::ready lists planned effects. Dispatch each explicitly; an authorized host may perform separate asynchronous effects in parallel. Calls themselves never confer authority.
5. Engine::receive accepts a correlated, host-verified outcome for an issued or waiting effect, or an exact duplicate with no repeated side effect. The next Principal turn is explicit and receives the prior observations. A final answer remains the Principal's text; the coordinator never declares task success from that text. Answer and task state are distinct. Host-driven deadlines remain active for unresolved work even after an answer.

Actions:

| Action | Behavior |
|---|---|
| discover_offers | Closed AI ProfileFilter, intersected with immutable mission restrictions. A page is accepted atomically only if every entry binds its exact descriptor, restrictions, page identity, offset and freshness. Continuation refers to a previously delivered effect, not a caller-supplied external cursor. |
| spawn_agent | Exact previously discovered network profile, or preauthorized local alias + exact profile. Waits for terminal/unknown outcome; no implicit substitution. |
| start_task | Explicit async permission; returns correlated running/terminal/unknown state. Later queries are explicit. |
| task_status / task_result | Exact mission task. The host supplies authenticated state/evidence; no missing-entry success. |
| instruct_task | Explicit mailbox permission, exact running task and bounded instruction. Acceptance is not consumption or execution. |
| cancel_task | Exact task; a cancel request is not positive stop evidence. |

Task arguments specify objective, expected result, operation-specific parameters, input IDs and roles, output kinds/MIME/bounds, capability requirements, runtime and optional retry_of. The coordinator builds the actual Core TaskRequest and AI TaskParameters, validates their binding to the exact descriptor and selected inputs, and sets the approved free-only/no-retry execution policy. Stable task IDs are scoped to mission and owner; equal arguments return existing state, conflicting reuse is rejected. Capability sets are compared independent of ordering (duplicates are invalid); ordered inputs/outputs retain their order. An explicit duplicate semantic request must name a positively closed member of its matching semantic predecessor set, not an unrelated terminal task. A nonduplicate alternative remains an explicit Principal decision subject to the same permissions and positive predecessor closure when retry_of is supplied. Unknown work blocks new starts, including not-yet-issued siblings. A different session cannot recreate the same mission; the host's journal must enforce this across sessions.

## Host trust boundary

The engine is a synchronous reducer with explicit effect handoffs, not a service. Host methods are privileged integration contracts:

- authorize: authenticate owner, mission, session, immutable consent and live permission for the requested access; supply authenticated non-regressive UTC and monotonic clock. Dispatch uses Access::Cancel exclusively for exact cancellation effects (Principal cancel_task or host Stop), otherwise Access::Dispatch. Separate cancellation authority can remain valid after execution consent/deadline expires; it grants no execution permission.
- persist/load: atomic durable compare-and-set revision, single writer per owner/mission, authenticated snapshot integrity, anti-rollback and virgin-vs-missing distinction. No caller-provided snapshot or replacement of a missing durable record. Host enforces storage confidentiality and size at ingress. Snapshot contains sensitive context references and instructions; it is not public wire or a portable credential.
- with_effect: revalidate current permission, time, exact Principal registration or task binding, input access, credentials, privacy, quota, and external transport/capacity conditions at the real effect boundary under serialization. For cancellation independently enforce the current control authorization and separate control deadline, never execution permission. For a start the persisted gate-entry UTC/monotonic deadlines are conservatively capped by every unresolved task's deadline at issue; enforce both at the actual gate, not just the earlier clock sample. These caps are not changes to the chosen task's runtime budget. Invoke the FnOnce operation at most once. Pending means a handoff, not a completed effect. Error after invocation is uncertain. No background dispatch, cached permit or hidden retry.
- verify_result: authenticate exact effect, source, scope and live disclosure consent, check real receipt/proof/worker or local invocation evidence and actual result bytes before accepting any result (including immediate responses and duplicates). Shape-valid fixture evidence is not authorization. Host must keep exact correlation with the original issue, including frozen Principal projection. A missing record/receipt never proves absence of effect.
- authorize_view: authorize disclosure of the actual public projection, including catalogue history, outputs and answer.

Execution exposes only the data relevant to its effect; delegate execution does not receive the full Principal conversation or preferences. Actual payload bytes are referenced by approved AI/Core contracts, not embedded in the coordinator journal. The host must map the public output references to authenticated private data, verify content digests/formats and obtain explicit permission before rendering result content to the Principal or providing it to another task. Results are not automatically granted as delegate inputs: allow_result_inputs must be set, and the Principal must select the exact references. Local isolation includes persistence, result materialization, the selected provider and transport; absence of actual local isolation must block execution. The library itself has no network or runtime adapter. No implicit egress, enrollment or credential acquisition.

## State, correlation and recovery

Effects transition Ready -> Issued -> Waiting/Resolved, or Blocked (known no invocation) / Unknown (possibly invoked). Every external effect, including Principal, discovery, status, mailbox and cancellation, has a durable intent before the callback. No effect key is a permit. Scope includes mission, owner and session; sequence identifies an exact effect. Outcome must bind to that effect and task; the engine compares the complete TaskRequest and exact profile/descriptor/parameters. Network running state binds the original hold. Network success requires exact hold, TerminalAck, SettlementReceipt and AI ResultReport.bind_success_ack; a receipt without the matching AI result cannot establish success. Failed/cancelled ACK must not carry a result. Never-dispatched requires a positive proof and receipt. Generic recovery proves physical cessation only; StoppedUnresolved carries no usable AI result or retry authority. Local completion requires host-verified original invocation, independent stop evidence and exact AI report, not a synthetic Grid receipt.

Unknown is never stop, release or re-admission. A new task needs an explicit Principal decision and positive closure of prior uncertainty. No-effect is an affirmative host-verified observation, not an inference from not found. Cancel/deadline blocks queued work or schedules a single control-plane stop signal for issued unresolved work; its return alone proves nothing about physical stop. Elapsed unresolved work becomes Unknown independently of signal deduplication, even if cancellation was denied, issued or queued. Expiry is revalidated before Principal scheduling, dispatch and applying a verified Principal decision, not dependent on tick delivery. A stop already queued/issued cannot be duplicated by a later explicit cancel. While the mission remains authorized and live, read-only status/result may still establish positive closure; an expired task cannot be started or receive further mailbox instructions. In the same durable CAS that records physical closure (including StoppedUnresolved or known absence of execution), never-issued Ready Stop/cancel_task effects for that task are locally Resolved with the exact task observation, no issue timestamp, callback, fabricated receipt or control outcome. A later explicit cancel on such a task likewise observes its existing state. This does not make StoppedUnresolved a successful result or authorize retry, and does not retire Issued/Waiting/Unknown controls; those retain their actual evidence and lifecycle. Public observations remain subject to the current disclosure gate. Host remains responsible for physical supervision, including when storage/gates are unavailable.

Persistence failure, ambiguous write or unwind after durable issue poisons the live engine. Reopening requires authenticated latest journal and validates historical bindings. Restore is deliberately RecoveryOnly: no new effects, replay, inferred completion or renewed execution authority; active tasks/effects become Unknown and terminal evidence remains historical. This also blocks reissuing queued effects. The approved external layers do not yet supply sufficient restart continuity and authorization to resume operations safely. Reconciliation after restart must occur in authorized external custody; this crate does not implement an operational resume path or release resources.

Bounds include 128 KiB decision, 64 KiB answer, 3 actions per turn, 16 tasks/turns, 128 effects and seen profiles, 8 MiB private snapshot, plus AI/Core canonical and task limits. At most one unfinished local invocation; no unlimited queue, polling or background threads. Store capacity or authorization failure fails closed; host must supervise already-issued work independently.

## Historical mapping and remaining integration gates

Read-only inventory: historical orchestration contracts, supervisor, loxi-chat-model, principal-provider, ui-mission, local-delegate-mailbox and ai-ui mission-client. V1 preserves their semantic distinction between native tools and explicit JSON, prior discovery, exact selection, async task/status/result/mailbox/cancel, parallel actions, and the Principal's evaluation/synthesis. It does not port legacy IDs/JWT trust, provider-specific reduced schemas, native-to-JSON switches, automatic corrective retries or local timeout-as-stop. Legacy web/search and other arbitrary tools have no approved coordinator effect here. No LangChain/LangGraph, UI/extension, provider HTTP, real inference, payments or deployment.

Approved AI Architect search/resume/prepare/submit/status/cancel/result are the integration boundary for network work. Its result path requires authorized data and settlement transport; the approved Grid does not expose the authenticated observation/hold lookup or receipt readback bridge needed by a real production adapter. Worker SDK and AI Worker retain ownership of physical lifecycle and staging; generic recovery is insufficient to prove AI storage disposition. Local launch/mailbox/instruction support needs a real authorized host runtime and transport; absence is Unsupported, never simulated as production success. A production Principal adapter must authenticate the selected registration, render the public view and exact result bytes with live data/credential protections, and normalize actual provider responses without altering semantics. Durable CAS/clock/anti-rollback, owner authentication, authorized catalogue and data access, actual receipts and real stop/recovery evidence are all external gates; no default permissive implementation is shipped.

## Offline verification

From the repository root, with the pre-existing local Cargo cache and installed WASM target/Node (no downloads):

```sh
export CARGO_HOME="$PWD/.local/cargo-home"
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$PWD/target"
cargo fmt --check --manifest-path coordinator/Cargo.toml
cargo check --offline --locked --manifest-path coordinator/Cargo.toml
cargo test --offline --locked --manifest-path coordinator/Cargo.toml
cargo check --offline --locked --target wasm32-unknown-unknown --manifest-path coordinator/Cargo.toml
cargo build --offline --locked --target wasm32-unknown-unknown --manifest-path coordinator/Cargo.toml --example coordinator_wasm_fixture
node coordinator/fixtures/check-wasm.cjs
cargo fmt --check
cargo check --offline --locked
cargo test --offline --locked
cargo check --offline --locked --target wasm32-unknown-unknown
cargo build --offline --locked --target wasm32-unknown-unknown --example wasm_fixture
node fixtures/check-wasm-v1.cjs
```

Coordinator tests use a synthetic in-memory CAS/host, controlled clock, exact synthetic evidence, and failure injection; the WASM fixture executes the same local native-tools and JSON scenarios in WebAssembly. These are evidence of portable logic and conservative transitions, not real provider, durable storage or remote execution QA. Root tests/golden fixtures remain the unchanged contract regression suite.
