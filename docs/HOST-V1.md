# Native Host V1 — LOXI-40 subphase A

## Scope and references

`host/` is the independent `loxi-ai-native-host` 1.0.0 crate, native Unix
only. It composes the actual approved Coordinator, not a second engine,
service, listener, IPC, provider, runtime, Worker or UI. Existing root and
coordinator crates, their source, contracts, fixtures and locks remain
byte-identical. No wire changes, new semantic decisions, fallback, retry,
router, server or automatic operational restore.

Base Coordinator commit 398aa9980e9279ef1d8cb963e4d1a2d4223e4c80,
tree 06d33d51473f81bd5608ccbdb7f4726c93fc9c00. Path dependencies
`../coordinator` and `..` bind the approved in-tree engine and AI contracts;
Core Git pin 9313bd761f96da1b609326ef77dedbc1bc24bbb5, tree
b1aa5a834e1fd338fe98ddc09c1f5070f3785fd0. Direct registry dependencies
libc 0.2.191, serde 1.0.228, serde_json 1.0.149, sha2 0.10.9 are exact
versions already in the Coordinator lock/cache. The host lock is separate,
with the same existing package identities, sources and checksums plus the
new crate. No new runtime/dependency downloads.

## Trusted composition

`NativeMission<A, P>` owns the pinned Engine and a private Host
implementation. Its only driver methods are explicit create, restore,
advance, ready, dispatch, receive, cancel, tick, inspect. No direct public
Host::persist or Host::with_effect API, caller-supplied snapshots, exported
permit or implicit execution loop. Rust composition code and injected
authorities are privileged, not deserialized or selected by a model/page.
The driver remains responsible for supervising outstanding work; no
background task or automatic recovery is started by this crate.

`Authority` is mandatory, with no allowing default:

* authorize_open authenticates owner, exact original session and the
  distinct create/history operation before opening custody. It also
  authorizes reading exact original private historical bytes; absence
  of a journal is never authorization to recreate.
* authorize authenticates immutable MissionSpec, fresh scoped access,
  revocation, explicit consent, locality and trusted UTC/monotonic clock.
  The host checks both clocks for regression in its lifetime. Regressions
  block execution. No restart continuity is inferred.
* with_snapshot serializes the independent custody/privacy permission
  at the actual commit, including the ability to record uncertainty even
  if execution rights have been revoked. The exact bytes, scope,
  expected/new revision are supplied. The callback must complete once;
  omission, failure or ambiguous completion is an error, not a queued
  successful commit. No unapproved persistence or disclosure.
* with_effect revalidates actual current effect authorization and privacy,
  scope, selection, exact task/input or original control correlation,
  under a serialized boundary covering the physical edge. Callback
  supplies the real Executor and a fresh trusted sample. Execution uses
  both exclusive deadlines from EffectView; control has its own fresh
  separate authority and deadlines, even after execution expiry.
  Cannot substitute an execution grant for control or vice versa.
* verify_result authenticates actual original effect source, result bytes,
  provenance, storage disposition, independent physical evidence or
  actual receipt where required, and current consent. Required even
  for duplicate and immediate responses. No structural shape, terminal,
  cancel or missing record is automatically evidence of cessation.
* authorize_view authenticates current disclosure of the exact Engine
  projection, including historical outputs. Raw storage, authority,
  secrets and result references are not a public UI protocol.

The host defensively parses a bounded subset of the pinned **private**
Coordinator snapshot representation only for correlation (not a new wire).
Checks version/revision/scope, immutable spec, bounded task/effect counts
and exact effect sequence/record, Issued state before callback, original
binding, TaskBinding, frozen Principal inputs/tasks/selection/context
and gate deadlines. The complete frozen projection (including prior tool
observations, catalogue/search and local profile projection) is generated
by the actual Engine, not by a host reimplementation or caller. The
private Host cannot be invoked directly by untrusted clients. Engine
retains full schema/history validation and owns all decisions.

Engine::dispatch persists Issued before calling Host::with_effect. Host
reads the authenticated current durable snapshot and compares the exact
view, then holds the anchor current-fence boundary. Before invoking the
independent policy gate, it re-reads the local snapshot under that
boundary, checking the held path/lock identities, absence of pending
state and exact byte commitment, without recursively acquiring the
anchor. Entry-check failure never invokes the operation and leaves the
store poisoned, even if the outer adapter suppresses the callback error.
Post-operation authenticated readback remains required. Engine's FnOnce
operation is called only inside this gate after the fresh UTC/monotonic
checks. Omitted callback cannot
become a successful effect. Errors after possible invocation remain
ambiguous. A returned Pending is a bounded, authenticated handoff, not
permission to buffer a future start without revalidation. Provider/
physical adapters must enforce the actual edge including internal
asynchronous prefill/launch and serialize with revocation/cancel; this
host cannot prove behavior of arbitrary privileged code or a remote
device. Results require fresh independent verification via Engine::receive
and no unverified output is accepted. Authority and anchor callbacks
must not reenter the driver or deadlock one another; their independent
serialized boundaries have to be composed consistently.

## Durable storage and independent anchor

One canonical private directory per owner+mission under an explicitly
provided existing trusted root. MissionKey is a length-delimited
domain-separated SHA-256 over canonical Core Owner and opaque mission;
session is deliberately **not** in the key. Exact scope commitment binds
key plus canonical session digest. Directory names are derived hex, never
untrusted path components. Explicit create requires positive independent
Virgin for the key and creation of a genuinely absent mission directory.
Existing empty directories, absent files, other sessions and alternate
roots do not establish virgin custody. History requires existing directory
and committed exact scope; no create-on-load, no reset.

Root/mission directories require uid-owned POSIX 0700; snapshot/pending/
lock regular uid-owned POSIX 0600, single link. Canonical absolute path,
no traversal/symlinks, root/current-uid-owned ancestors; writable shared
ancestors only if sticky. O_NOFOLLOW, O_NONBLOCK for files, directory
flags, inode/dev checks against held root/mission/lock descriptors and
nonblocking exclusive flock. The lock file is never removed by the store.
Checks repeat at reads/commit; file size/read bounds <=8 MiB. No snapshot
logging or error detail containing bytes/paths. Directory/lock creation
is explicitly synchronized. This is a POSIX filesystem model with trusted
OS, operator/current uid, mount and ancestors, no permissive ACLs,
untrusted same-uid concurrent mutation, hostile root/kernel or aliases
outside the trusted root. POSIX mode checks alone do not audit extended
ACLs or sandbox arbitrary local code. Native Unix filesystem semantics
for fsync/rename/flock are required; no HA/network filesystem guarantee,
hardware power-loss certification, encryption-at-rest or disk-loss
recovery is asserted.

The independent `Anchor` interface is a required trust boundary, **not**
implemented by a checksum, filesystem lock or adjacent file:

| Method | Required authoritative guarantee |
|---|---|
| acquire(key, scope, mode) | Authenticate current exclusive writer claim; monotonically increasing, nonzero generation bound to key+scope. Create only from positive Virgin, history only exact committed scope and independently fenced prior writer. No writer takeover by timeout/drop or unverified absence. Preserve unresolved physical custody. |
| current(fence) | Fresh authenticated exact fence and head; stale/lost/unavailable => error, never Virgin. |
| compare_exchange(fence, expected, next) | Atomically compare current generation + exact prior head; advance revision exactly one, bind scope/revision/byte count/digest of exact snapshot; durable authoritative commit before success. Ambiguous response may be committed. |
| with_current(fence, expected, FnOnce) | Hold serialized authenticated head/fence boundary throughout callback; no concurrent takeover/rollback/commit, at most once, no buffered permit. |

The real service must keep key namespace, head and generation
independently durable and authenticated across host/filesystem rollback,
including alternate roots and sessions; authenticate callers, fresh
responses, original custody and relevant authority. The constructor
requires this adapter; there is no local-file or permissive default.
The local lock cannot replace it. FixtureAnchor is an in-memory synthetic
authority only, not a real independent persistent anchor. Test rollback
is local-file rollback with synthetic latest authoritative head, not a
demonstration against jointly rolled-back authority+disk. No automatic
anchor release is attempted on Drop, error, timeout or cancellation.
Separate independently authorized writer fencing and historical acquisition
are required even after normal process exit.

Commit order:

1. Verify exact current authenticated anchor/head/fence and disk bytes;
   expected revision equals current; next = expected + 1 (Virgin -> 1);
   validate bounds and exact scope. Recheck under actual custody gate.
2. Create pending.v1 exclusively, write exact bytes, fsync file and
   directory. No overwrite of existing pending.
3. Authoritative CAS, require exact returned new commitment and fence,
   verify current head. No guessing/retry on lost acknowledgement.
4. Atomic rename pending -> snapshot.v1, fsync directory; verify
   actual bytes and digest against current independent anchor before
   success. Return only after this readback.

Failure after any possible effect poisons the current store; a conflicting
or stale write is not retried. Pending on any reopen is a hard blocker,
even if its digest happens to match the head. A missing/changed snapshot,
wrong scope/fence/revision, unsafe path/permissions, anchor mismatch or
unavailable anchor fail closed. No automatic roll-forward/rollback,
deleting pending, synthesizing a head, or adopting old bytes. The two
durability domains cannot be atomically committed together: a crash before
anchor CAS can leave pending with old/Virgin head; after CAS, pending with
new head; after rename, a lost directory sync can leave old/missing state.
In every mismatch retain evidence and block. Only an exact committed
snapshot with no pending, fresh authenticated head and independently
authorized new historical fence may reopen. Any future reconciliation
must authenticate both domains and original pending bytes/commitment,
prove which write committed and fence the prior writer, preserve every
uncertain execution/disposition, and obtain explicit recovery authority.
No reconciliation command is implemented here; without this evidence
the store stays blocked. No assumption that filesystem-only mechanisms
prevent rollback of the anchor or trusted OS.

Restore calls the actual Engine::restore, which persists RecoveryOnly,
marks open effects/nonterminal tasks Unknown per pinned semantics, and
cannot dispatch, receive, advance or cancel execution. History may retain
unresolved physical work; no release or operational continuation follows
from successful historical projection.

## Evidence and reproduction

Rust/Cargo 1.88.0, existing local cache and one build lane:

```sh
export CARGO_HOME="$PWD/.local/cargo-home"
export CARGO_TARGET_DIR="$PWD/host/target"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
cargo fmt --manifest-path host/Cargo.toml --check
cargo check --offline --locked --manifest-path host/Cargo.toml
cargo test --offline --locked --manifest-path host/Cargo.toml -- --test-threads=1
cargo tree --offline --locked --manifest-path host/Cargo.toml --edges normal --depth 1
```

Tests use real private temporary directories, filesystem write/fsync/rename/
readback, permissions, symlink/hardlink and lock inode checks. A real child
process attempts the conflicting OS writer lock; another exits 73 after
actual durable pending and before synthetic anchor CAS. Test fixtures
exercise CAS/duplicate/conflict/owner/session/alternate root, missing vs
virgin, local rollback/corruption, bounds, partial pending, unavailable
anchor, failures before/after synthetic CAS, wrong response/fence, and
guard failure before/after callback. Entry-fault fixtures corrupt the
snapshot or create pending state just inside the anchor fence: no
executor invocation is allowed. Repairing the bytes or removing the
injected pending file after the failed entry check does not unpoison
the live store. These checks do not eliminate faults occurring after
the final check or replace the physical-edge authorization. Real Engine integration proves
persisted Issued precedes synthetic invocation, separate actual edge clock
and control checks, result verification including duplicates, denial and
ambiguous effect, no replay and history-only. No actual model invocation,
network, worker or stop evidence. The fixture process crash is a local
filesystem experiment, not a power-loss or remote anchor crash proof.

## Gates beyond A

Independent real anchor/antirollback, real owner/session and authority
registry/revocation/clock, private payload/data/credential guards, quota
and immutable artifact verification, actual provider adapter and runtime
custody, real independent physical stop/disposition/recovery, transport,
receipt/data/lease authority and actual browser/UI integration remain
required. This crate cannot make the approved Grid supply absent live
observation/hold/ticket/receipt APIs. No claim of local model inference,
parity, distributed or production PASS. LOXI-40 provider+local-runtime
is a separate candidate with its own review/QA. Existing WebLLM
nonempty NativeTools incompatibility and Next SWC build gate unchanged.
