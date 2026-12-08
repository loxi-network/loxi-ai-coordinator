# Principal provider B1 (LOXI-40)

## Scope

This adds the OpenAI-compatible text Principal request/response adapter to
the native host. It does not implement a network client or a local runtime.
The approved Coordinator, AI/Core contracts, wire, durable storage, anchor,
and dependency locks remain unchanged. Base commit
5a08261a18aceed2443b70de2fdf5ca0fcf6209f, tree
6b06326f100a3392ea67e9211191565bd62d1848.

The privileged driver calls `NativeMission::create_with_principal_provider`
with the immutable MissionSpec, existing Anchor and Authority, a fixed
Registration, and a mandatory ProviderGate. Registration binds the exact
user-selected registration, locality, protocol and registered model to an
authenticated endpoint/custody commitment. The model and endpoint binding
are fixed for the lifetime of this mission instance. The gate must verify
the actual current registry mapping; a supplied digest is not authentication.
There is no model/page-supplied endpoint, URL, header, API key, configuration
loader, ambient proxy or credential lookup in B1. The real endpoint and its
credentials must remain in the gate's privileged custody. Neither is a model
message. B1 rejects local-only and local Principal selection before opening
storage. B2 is the separate local-runtime candidate.

## Execution and projection

The existing Engine persists Issued and the existing Host validates the
current durable snapshot, held fence and fresh clocks before entering its
Authority effect gate. Only inside that callback does the private B1 adapter
execute for a Principal effect. Non-Principal effects retain the existing
Authority executor; B1 cannot receive their delegated inputs or run them.
There is no public B1 executor constructor or dispatch function.

ProviderGate authorizes the exact call and frozen PrincipalView before reading
payloads. Context is materialized only from the Principal context references;
the exact schema, length and content digest are checked by the approved AI
contract. B1 supports text/plain UTF-8 context and disclosed result bytes.
Unsupported required context or disclosed nontext result fails closed; there
is no automatic conversion, omission of required context or multimodal claim.
A result reference returned from private custody must bind the exact original
report, task and current consent independently. The reader is not the source
of truth for the expected content digest. At the exact current Issued
revision, the host reads the private committed task records and their terminal
reports from its authenticated snapshot. The existing Store guard revalidates
that same commitment within the held anchor fence before the Authority callback;
the host derives the original output map only within that callback. It checks
the frozen task identity, target, state and full output projection; the report
must bind the original request/descriptor/parameters and terminal status.
Local results must match the original invocation; network reports must match
the original hold, success ACK and receipt. Prior tool observations are matched
to the committed effect, call and turn, and any historical output projection
must bind the same immutable terminal task. The private map is keyed by exact
task ID and output ID, not a global output ID lookup, and is borrowed only for
the current Principal effect. It is not persisted separately or exported as a
permit. A missing or inconsistent original blocks projection before exchange.

For disclosed bytes the host requires full equality of the returned PayloadRef
with the original report's PayloadRef (ID, content digest, schema and byte
length), and verifies the bytes against the original ResultOutput using the
approved contract. Equal public metadata plus a self-consistent replacement
digest is insufficient. Private content commitments, report provenance and
execution bindings are never included in model messages. The independent live
data/disclosure gate must still authenticate the actual custody source; exact
byte equality alone cannot prove provenance or grant consent. Explicitly
withheld result bytes are marked withheld. The delegated input grants expose
only the permitted public reference metadata for decisions, never their
private contents solely because of an input grant.

The request contains preferences, exact authorized context text, public local
profile and catalogue projections, aggregate evidence with provenance,
prior tool calls and observations, task state, allowed input metadata and
authorized result text. It includes the public pagination effect number
specified by the contract; it excludes private scope/session/owner,
snapshot/cursor, raw descriptors and artifacts, node/lease/invocation IDs
and credentials. Price is null (unknown). There is no ranking or semantic
decision by the adapter.

NativeTools (the Coordinator default) uses the full actual
`PrincipalView::contract()` schemas as native function tools. No tools are
sent when the contract contains none. Explicit Json instead includes the
complete actual JSON decision schema in the system instruction and requests
a JSON object response. No fallback, schema reduction, corrective retry,
model switch or quota-dependent changes. Both protocols use the same public
view; prior observations are structured data, not fabricated provider-role
history. No provider reasoning or other unapproved metadata becomes context.

Each request has a 512 KiB encoded body limit; context/result reads and
incremental projection are bounded, and the final JSON body must fit without
truncation. Responses have a 256 KiB body limit, with the Engine's existing
128 KiB decision and 3-call limits. Gate implementations must enforce the
limits before allocating/reading external data. Oversized returned data is
a gate contract failure, not a partial reply. Provider token/quota enforcement
requires the real authenticated gate; B1 does not invent a quota.

## Transport and result authority

The private adapter constructs a request correlation binding exact effect
(scope + sequence), turn, fixed registration/model/endpoint commitment,
protocol, both deadlines and domain-separated exact request-body digest.
Only the body belongs in model messages. A returned completion must match
the whole correlation. The gate must independently authenticate the actual
original response source and exact bytes/status, enforce current consent,
and reject private data or credential reflection in raw and decoded request
and response (including escaped argument strings). No sensitive error body,
URL, headers or provider metadata is exposed to the Engine. Shape and an
echoed correlation are not source authentication.

ProviderGate::exchange is an explicit seam only. It must revalidate the
physical egress boundary, fixed endpoint, actual TLS peer, credential
custody, permissions, quota, cancellation and both deadlines after
projection; no redirects, retry, buffering, implicit egress or detached
permit. Its B1 return is a bounded immediate completion; there is no
asynchronous submission/receive bridge in this candidate. NativeHost's
independent Authority::verify_result is still required for every immediate
outcome and duplicate, including exact original provenance. The Engine
remains the authoritative raw decision parser and owns all durable states.

The cache inventory at implementation contains only the approved host
dependencies (serde, serde_json, sha2, libc and transitive packages); no
approved Rust HTTP/TLS client or async transport. System curl exists but a
subprocess alone does not provide the required nonblocking handoff, secure
credential custody, serialized physical-edge authorization, both deadlines
and cancellation/recovery semantics. No subprocess transport, installation,
downloads or live network calls were attempted. A separately reviewed
transport implementation and authenticated nonblocking handoff/result bridge
are required to deliver real HTTP; B1 must not be wired to a blocking HTTP
client inside the serialized host callback. There is no built-in gate or
default permitting transport. Unavailable actual transport must fail closed.

## Response contract

The supported envelope is one HTTP 200 JSON object, exact registered model
echo, exactly one indexed choice (index zero), assistant message, and explicit
finish reason. If the object discriminator is present it must be the exact
string chat.completion; absence is allowed for compatible providers. Explicit
null, malformed or incompatible discriminators (including
chat.completion.chunk), duplicate object keys and any choice delta field are
rejected, even with a stop finish and otherwise valid message.
Relevant envelope fields are typed, with duplicate known keys
rejected; positional object arrays, legacy function_call, refusal, multiple
choices, unexpected types and protocol mismatch fail closed. Unknown
non-semantic provider metadata is discarded rather than projected. Native
tool-only replies may omit/null content only with explicit tool_calls finish
and nonempty calls; final answers require stop and nonempty content.
Native arguments are preserved as decoded strings, byte-for-byte, without
parsing and reserializing. Explicit JSON content is preserved the same way.
The Engine validates raw object shapes, duplicates, unknown actions,
permission, binding and decision semantics. No correction turn is emitted.

HTTP 429 maps to RateLimited, 401/403 to Unauthorized, other non-200 statuses
to Unavailable. Timeout, Uncertain and Unsupported are explicit transport
completion types; truncation (including length finish) has a distinct adapter
classification and maps to the existing InvalidResponse wire failure (there is
no new wire enum). Unknown finish/tool type is Unsupported; malformed response
is InvalidResponse. Gate errors/correlation failures after possible invocation
stay uncertain under the existing Engine rules. These errors do not prove
physical stop or authorize replay. Error body text is not retained.

## Reproduction and remaining gates

Rust/Cargo 1.88.0, existing CARGO_HOME and one build lane. No dependency
changes; Core pin 9313bd761f96da1b609326ef77dedbc1bc24bbb5, tree
b1aa5a834e1fd338fe98ddc09c1f5070f3785fd0. Host lock SHA-256
b3d71f28ca5bd21fd792dbe195c3971faf9747f43eb77efd080e588d341da0ed.

```sh
export CARGO_HOME="$PWD/.local/cargo-home"
export CARGO_TARGET_DIR="$PWD/.local/target-host-b1"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
cargo fmt --manifest-path host/Cargo.toml --check
cargo check --offline --locked --manifest-path host/Cargo.toml
cargo test --offline --locked --manifest-path host/Cargo.toml b1_ -- --test-threads=1
cargo test --offline --locked --manifest-path host/Cargo.toml -- --test-threads=1
```

B1 tests use real Engine and native filesystem host with clearly synthetic
registry, transport, authority, result evidence and delegated effects. They
exercise native/JSON exact full contract, durable Issued before exchange,
delegation without Principal context exposure, public discovery, explicit
authorized result rendering, withheld and corrupt result data, raw duplicate
keys, malformed/truncated response, unsupported and rate-limit/timeout/
uncertain failures, local-only/registration mismatch, gate denial, exact
correlation, bounded payloads and no replay. They are implementation tests,
not independent review/QA or real inference.

The independent durable authenticated anchor and actual custody/auth,
clock, data/privacy, credential registry, quota, real transport/provider,
nonblocking result delivery, native local runtime, physical stop,
transport recovery, and production evidence remain open. B1 does not
implement B2, UI or Grid. It does not change the existing host recovery
model or claim production, live inference or physical stop.
