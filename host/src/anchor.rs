use loxi_ai_coordinator::{parse_digest, Error, Result, Scope};
use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

/// Stable owner + mission key, deliberately independent of session and path.
/// Anchor implementations must use a single authoritative namespace across
/// all store roots, aliases, processes and sessions for this key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MissionKey(pub Hash);

pub(crate) fn digest(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

pub(crate) fn scope_keys(scope: &Scope) -> Result<(MissionKey, Hash)> {
    if scope.mission.is_empty()
        || scope.mission.len() > 128
        || !scope
            .mission
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    {
        return Err(Error::Invalid);
    }
    let owner = loxi_core::encode(&scope.owner.0)?;
    let session = parse_digest(&scope.session)?;
    // Require the exact canonical lower-case spelling, not multiple aliases
    // for the same authenticated session.
    if loxi_ai_coordinator::hex(&session.0) != scope.session {
        return Err(Error::Invalid);
    }
    let key = MissionKey(digest(&[
        b"LOXI-NATIVE-HOST-KEY-V1",
        &owner,
        scope.mission.as_bytes(),
    ]));
    Ok((
        key,
        digest(&[b"LOXI-NATIVE-HOST-SCOPE-V1", &key.0, &session.0]),
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OpenMode {
    Create,
    History,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Fence {
    pub key: MissionKey,
    pub scope: Hash,
    /// Nonzero, monotonically increasing, never reused across writer claims.
    pub generation: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Commitment {
    pub scope: Hash,
    pub revision: u64,
    pub bytes: u64,
    pub digest: Hash,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Head {
    /// Positive authoritative proof that this owner/mission has never been
    /// committed. Not a local file absence, timeout or unknown result.
    Virgin,
    Committed(Commitment),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Anchored {
    pub fence: Fence,
    pub head: Head,
}

/// Privileged independent authenticated CAS/antirollback authority.
///
/// Implementations MUST independently persist key, exact scope, monotonically
/// increasing writer generation and head across host/filesystem rollback.
/// Authenticate fresh responses and the caller; lost/unavailable/ambiguous
/// response is Err, never Virgin. No local-file/default implementation.
/// Acquire must not replace a still-active writer. History acquisition
/// requires independently authorized fencing of the prior writer, while
/// retaining every unresolved physical custody record (never a release).
/// No automatic release on Drop or timeout.
pub trait Anchor {
    fn acquire(&mut self, key: MissionKey, scope: Hash, mode: OpenMode) -> Result<Anchored>;
    fn current(&mut self, fence: Fence) -> Result<Anchored>;
    /// Atomic compare/exchange on the exact current fence + head. Create only
    /// from positive Virgin. Revision must advance by one. Ok only after
    /// durable authenticated commit. Err may mean commit escaped.
    fn compare_exchange(
        &mut self,
        fence: Fence,
        expected: Head,
        next: Commitment,
    ) -> Result<Anchored>;
    /// Hold a serialized authenticated current-fence/head boundary for
    /// the whole operation; no concurrent takeover, rollback or competing
    /// commit while the callback runs. At most once; never buffer it.
    /// For a live effect, composition must additionally enforce real policy
    /// and physical custody at its actual edge. This is not a signed permit
    /// to be used later. Missing guarantee => Err without callback.
    fn with_current<T>(
        &mut self,
        fence: Fence,
        expected: Commitment,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T>;
}
