use crate::anchor::*;
use loxi_ai_coordinator::{Error, Result, Scope, MAX_SNAPSHOT_BYTES};
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

const STATE: &str = "snapshot.v1";
const PENDING: &str = "pending.v1";
const LOCK: &str = "writer.lock";

fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Persistence)
}

fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or pointer access.
    unsafe { libc::geteuid() }
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn private_dir(m: &Metadata) -> Result<()> {
    if !m.is_dir() || m.uid() != uid() || m.mode() & 0o7777 != 0o700 {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

fn private_file(m: &Metadata) -> Result<()> {
    if !m.is_file() || m.uid() != uid() || m.mode() & 0o7777 != 0o600 || m.nlink() != 1 {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

fn absolute_no_links(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::Invalid);
    }
    // Reject noncanonical spellings (including /./), traversal, symlinks in
    // ancestors; callers must supply the actual trusted canonical path.
    if path
        .components()
        .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(Error::Invalid);
    }
    let canonical = io(fs::canonicalize(path))?;
    if canonical.as_os_str() != path.as_os_str() {
        return Err(Error::Unauthorized);
    }
    let mut cur = PathBuf::new();
    for c in path.components() {
        cur.push(c);
        let m = io(fs::symlink_metadata(&cur))?;
        if !m.is_dir() || m.file_type().is_symlink() {
            return Err(Error::Unauthorized);
        }
        // Only trusted root/current-uid ancestors; writable shared ancestors
        // must be sticky (e.g. the OS temporary directory). The private
        // root itself is always 0700. Same-uid/admin adversaries are outside
        // this filesystem threat model, not outside the anchor requirement.
        if (m.uid() != 0 && m.uid() != uid()) || (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0) {
            return Err(Error::Unauthorized);
        }
    }
    Ok(())
}

fn open_dir(path: &Path) -> Result<File> {
    absolute_no_links(path)?;
    let f = io(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path))?;
    let m = io(f.metadata())?;
    private_dir(&m)?;
    if !same(&m, &io(fs::symlink_metadata(path))?) {
        return Err(Error::Unauthorized);
    }
    Ok(f)
}

fn optional(path: &Path) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::Persistence),
    }
}

fn open_file(path: &Path, create: bool, write: bool) -> Result<File> {
    if !create {
        private_file(&io(fs::symlink_metadata(path))?)?;
    }
    let f = io(OpenOptions::new()
        .read(true)
        .write(write)
        .create_new(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path))?;
    let m = io(f.metadata())?;
    private_file(&m)?;
    if !same(&m, &io(fs::symlink_metadata(path))?) {
        return Err(Error::Unauthorized);
    }
    Ok(f)
}

struct Files {
    root: PathBuf,
    root_fd: File,
    dir: PathBuf,
    dir_fd: File,
    lock: File,
}

impl Files {
    fn open(root: &Path, key: MissionKey, mode: OpenMode) -> Result<Self> {
        let root_fd = open_dir(root)?;
        let dir = root.join(loxi_ai_coordinator::hex(&key.0));
        if mode == OpenMode::Create {
            // Existing directory is never adopted as a virgin store, even if
            // it appears empty or the anchor has not yet committed.
            io(DirBuilder::new().mode(0o700).create(&dir))?;
            io(root_fd.sync_all())?;
        }
        let dir_fd = open_dir(&dir)?;
        let lock = open_file(&dir.join(LOCK), mode == OpenMode::Create, true)?;
        // SAFETY: live owned fd, flock does not retain Rust pointers. The fd
        // is kept for the entire writer lifetime and released only on drop.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::Busy);
        }
        if mode == OpenMode::Create {
            io(lock.sync_all())?;
            io(dir_fd.sync_all())?;
        }
        let f = Self {
            root: root.to_path_buf(),
            root_fd,
            dir,
            dir_fd,
            lock,
        };
        f.check()?;
        Ok(f)
    }

    fn check(&self) -> Result<()> {
        for (path, fd) in [(&self.root, &self.root_fd), (&self.dir, &self.dir_fd)] {
            absolute_no_links(path)?;
            let m = io(fs::symlink_metadata(path))?;
            private_dir(&m)?;
            let opened = io(fd.metadata())?;
            private_dir(&opened)?;
            if !same(&m, &opened) {
                return Err(Error::Unauthorized);
            }
        }
        let m = io(fs::symlink_metadata(self.dir.join(LOCK)))?;
        let opened = io(self.lock.metadata())?;
        private_file(&m)?;
        private_file(&opened)?;
        if !same(&m, &opened) {
            return Err(Error::Unauthorized);
        }
        // No automatic recovery, cleanup or roll-forward of ambiguous pending.
        if optional(&self.dir.join(PENDING))?.is_some() {
            return Err(Error::Uncertain);
        }
        Ok(())
    }

    fn read(&self, max: usize) -> Result<Option<Vec<u8>>> {
        self.check()?;
        let path = self.dir.join(STATE);
        let Some(m) = optional(&path)? else {
            return Ok(None);
        };
        private_file(&m)?;
        let f = open_file(&path, false, false)?;
        let before = io(f.metadata())?;
        if before.len() == 0 || before.len() > max as u64 {
            return Err(Error::Limit);
        }
        let mut bytes = Vec::with_capacity(before.len() as usize);
        let mut reader = (&f).take(max as u64 + 1);
        io(reader.read_to_end(&mut bytes))?;
        let after = io(f.metadata())?;
        private_file(&after)?;
        if bytes.len() > max
            || bytes.len() as u64 != before.len()
            || before.len() != after.len()
            || !same(&after, &io(fs::symlink_metadata(&path))?)
        {
            return Err(Error::Persistence);
        }
        self.check()?;
        Ok(Some(bytes))
    }

    fn stage(&self, bytes: &[u8]) -> Result<()> {
        self.check()?;
        let mut pending = open_file(&self.dir.join(PENDING), true, true)?;
        io(pending.write_all(bytes))?;
        io(pending.sync_all())?;
        io(self.dir_fd.sync_all())?;
        Ok(())
    }

    fn publish(&self) -> Result<()> {
        // Pending exists by construction, not a recovered pending file. The
        // private directory/OS writer assumptions hold across this operation.
        io(fs::rename(self.dir.join(PENDING), self.dir.join(STATE)))?;
        io(self.dir_fd.sync_all())?;
        Ok(())
    }
}

fn commitment(scope: Hash, revision: u64, bytes: &[u8]) -> Commitment {
    Commitment {
        scope,
        revision,
        bytes: bytes.len() as u64,
        digest: digest(&[
            b"LOXI-NATIVE-HOST-SNAPSHOT-V1",
            &scope,
            &revision.to_be_bytes(),
            bytes,
        ]),
    }
}

pub(crate) struct Store<A> {
    files: Files,
    anchor: A,
    fence: Fence,
    head: Head,
    poisoned: bool,
}

impl<A: Anchor> Store<A> {
    pub(crate) fn open(root: &Path, scope: &Scope, mode: OpenMode, mut anchor: A) -> Result<Self> {
        let (key, scope_hash) = scope_keys(scope)?;
        // Validate trusted root before requesting a writer claim.
        open_dir(root)?;
        // Check existing path first for history; never create when missing.
        let historical = if mode == OpenMode::History {
            Some(Files::open(root, key, mode)?)
        } else {
            None
        };
        let a = anchor.acquire(key, scope_hash, mode)?;
        if a.fence.key != key || a.fence.scope != scope_hash || a.fence.generation == 0 {
            return Err(Error::Correlation);
        }
        match (mode, a.head) {
            (OpenMode::Create, Head::Virgin) => {}
            (OpenMode::History, Head::Committed(c))
                if c.scope == scope_hash
                    && c.revision > 0
                    && c.bytes > 0
                    && c.bytes <= MAX_SNAPSHOT_BYTES as u64 => {}
            _ => return Err(Error::Conflict),
        }
        let files = match historical {
            Some(f) => f,
            None => Files::open(root, key, mode)?,
        };
        let mut s = Self {
            files,
            anchor,
            fence: a.fence,
            head: a.head,
            poisoned: false,
        };
        s.checked(MAX_SNAPSHOT_BYTES)?;
        Ok(s)
    }

    fn check_anchor(&mut self) -> Result<()> {
        let current = self.anchor.current(self.fence)?;
        if current.fence != self.fence || current.head != self.head {
            return Err(Error::Uncertain);
        }
        Ok(())
    }

    fn read_checked(&mut self, max: usize) -> Result<Option<Vec<u8>>> {
        self.check_anchor()?;
        let bytes = self.files.read(max.min(MAX_SNAPSHOT_BYTES))?;
        match (self.head, &bytes) {
            (Head::Virgin, None) => {}
            (Head::Committed(c), Some(b)) if commitment(self.fence.scope, c.revision, b) == c => {}
            _ => return Err(Error::Uncertain),
        }
        self.check_anchor()?;
        Ok(bytes)
    }

    pub(crate) fn checked(&mut self, max: usize) -> Result<Option<Vec<u8>>> {
        if self.poisoned {
            return Err(Error::Persistence);
        }
        self.poisoned = true;
        let bytes = self.read_checked(max)?;
        self.poisoned = false;
        Ok(bytes)
    }

    pub(crate) fn revision(&self) -> Option<u64> {
        match self.head {
            Head::Virgin => None,
            Head::Committed(c) => Some(c.revision),
        }
    }

    pub(crate) fn persist(
        &mut self,
        scope: &Scope,
        expected: Option<u64>,
        revision: u64,
        bytes: &[u8],
    ) -> Result<()> {
        if self.poisoned {
            return Err(Error::Persistence);
        }
        self.poisoned = true;
        let (key, hash) = scope_keys(scope)?;
        if key != self.fence.key || hash != self.fence.scope {
            return Err(Error::Correlation);
        }
        if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(Error::Limit);
        }
        if self.revision() != expected || expected.unwrap_or(0).checked_add(1) != Some(revision) {
            return Err(Error::Conflict);
        }
        self.read_checked(MAX_SNAPSHOT_BYTES)?;
        let next = commitment(hash, revision, bytes);
        self.files.stage(bytes)?;
        let response = self.anchor.compare_exchange(self.fence, self.head, next)?;
        if response.fence != self.fence || response.head != Head::Committed(next) {
            return Err(Error::Uncertain);
        }
        self.head = Head::Committed(next);
        self.check_anchor()?;
        self.files.publish()?;
        let actual = self
            .read_checked(MAX_SNAPSHOT_BYTES)?
            .ok_or(Error::Persistence)?;
        if actual != bytes {
            return Err(Error::Persistence);
        }
        self.poisoned = false;
        Ok(())
    }

    /// Call only after checking the exact persisted snapshot. No detached
    /// permit, and no claim that a local mutex is an independent anchor.
    pub(crate) fn guard<T>(&mut self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        if self.poisoned {
            return Err(Error::Persistence);
        }
        let Head::Committed(c) = self.head else {
            return Err(Error::Unauthorized);
        };
        self.poisoned = true;
        let mut invoked = false;
        let mut result = None;
        let files = &self.files;
        self.anchor.with_current(self.fence, c, || {
            // Revalidate the exact local commitment *inside* the current
            // fence, before the privileged operation. Files::read also
            // checks the held directory/lock identities and absence of
            // pending state. Do not reacquire the anchor in this callback.
            let bytes = files.read(MAX_SNAPSHOT_BYTES)?.ok_or(Error::Uncertain)?;
            if commitment(c.scope, c.revision, &bytes) != c {
                return Err(Error::Uncertain);
            }
            invoked = true;
            result = Some(operation());
            Ok(())
        })?;
        // Even an outer adapter that suppresses the entry-check error
        // cannot clear poison or report a successful operation.
        if !invoked {
            return Err(Error::Uncertain);
        }
        self.read_checked(MAX_SNAPSHOT_BYTES)?;
        self.poisoned = false;
        result.ok_or(Error::Uncertain)?
    }
}
