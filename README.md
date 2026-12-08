# loxi-ai-coordinator

The root crate, `loxi-ai-contracts` 1.0.0 (LOXI-36), is the shared native/WASM-portable AI domain contract. Its public API, canonical wire format and golden fixtures remain unchanged.

LOXI-28 adds the separate `coordinator/` crate, `loxi-ai-coordinator` 1.0.0: a deterministic native/WASM mission state machine. The user-selected Principal owns decisions; the coordinator validates and tracks explicit actions and effects. Real provider calls, storage, identity, transport and execution require authorized host adapters.

See [AI Contracts V1](docs/AI-CONTRACTS-V1.md) and [AI Coordinator V1](docs/AI-COORDINATOR-V1.md). Build each crate separately with its own lockfile (the coordinator uses the root contracts through an explicit path dependency).

LOXI-40 subphase A adds the sibling `host/` crate, `loxi-ai-native-host`:
a native single-writer, durable filesystem CAS and in-process Engine host
composition. An independent authenticated anchor and privileged authorities
are mandatory; neither production authorities nor provider/runtime/network
adapters are implemented here. See [Host V1](docs/HOST-V1.md).

LOXI-40 B1 adds an optional privileged Principal provider adapter and bounded
request/response seam to the native host. No actual HTTP transport or local
runtime is included. See [Principal Provider V1](docs/PRINCIPAL-PROVIDER-V1.md).
