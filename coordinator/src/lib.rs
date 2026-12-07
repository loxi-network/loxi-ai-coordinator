#![forbid(unsafe_code)]
//! Deterministic mission logic, with privileged host boundaries for every
//! external effect. No network, runtime, provider, timer or persistence driver.
pub use loxi_ai_contracts as ai;
pub use loxi_core as core;

mod engine;
mod schema;
mod wire;
pub use engine::*;
pub use schema::*;
pub use wire::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Limit,
    Correlation,
    Conflict,
    Unauthorized,
    Stale,
    Busy,
    Uncertain,
    Unsupported,
    RecoveryOnly,
    Persistence,
    Contract,
}
pub type Result<T> = std::result::Result<T, Error>;
impl From<core::Error> for Error {
    fn from(_: core::Error) -> Self {
        Self::Contract
    }
}
