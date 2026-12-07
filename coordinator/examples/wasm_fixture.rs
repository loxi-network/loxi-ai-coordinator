// Actual WASM smoke of the same synthetic, in-memory host scenario.
#[path = "../tests/common/mod.rs"]
mod common;
use loxi_ai_coordinator::Protocol;

#[no_mangle]
pub extern "C" fn coordinator_fixture() -> u32 {
    common::portable_smoke(Protocol::NativeTools);
    common::portable_smoke(Protocol::Json);
    1
}
