//! Cross-OS low-level file locking, shared mmap, process guard, and filesystem primitives.

use std::fmt;
use std::path::{Path, PathBuf};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use unix as imp;
#[cfg(windows)]
use windows as imp;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum LockApi {
    Flock,
    PosixFcntl,
    OfdFcntl,
    BsdOpenLock,
    WinLockFileEx,
}

impl LockApi {
    pub fn as_str(self) -> &'static str {
        match self {
            LockApi::Flock => "flock",
            LockApi::PosixFcntl => "fcntl_posix",
            LockApi::OfdFcntl => "fcntl_ofd",
            LockApi::BsdOpenLock => "bsd_open_lock",
            LockApi::WinLockFileEx => "win_lockfileex",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            LockApi::Flock => "flock(2)",
            LockApi::PosixFcntl => "fcntl(F_SETLK)",
            LockApi::OfdFcntl => "fcntl(F_OFD_SETLK)",
            LockApi::BsdOpenLock => "open(O_EXLOCK)",
            LockApi::WinLockFileEx => "LockFileEx",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "flock" => Some(LockApi::Flock),
            "fcntl_posix" | "fcntl" | "posix" => Some(LockApi::PosixFcntl),
            "fcntl_ofd" | "ofd" => Some(LockApi::OfdFcntl),
            "bsd_open_lock" | "open_lock" => Some(LockApi::BsdOpenLock),
            "win_lockfileex" | "lockfileex" => Some(LockApi::WinLockFileEx),
            _ => None,
        }
    }

    pub fn supports_byte_ranges(self) -> bool {
        matches!(
            self,
            LockApi::PosixFcntl | LockApi::OfdFcntl | LockApi::WinLockFileEx
        )
    }
}

impl fmt::Display for LockApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub fn supported_lock_apis() -> Vec<LockApi> {
    imp::supported_lock_apis()
}

pub fn primary_byte_range_api() -> LockApi {
    #[cfg(windows)]
    {
        LockApi::WinLockFileEx
    }
    #[cfg(unix)]
    {
        LockApi::PosixFcntl
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LockMode {
    Shared,
    Exclusive,
}

impl LockMode {
    pub fn as_str(self) -> &'static str {
        match self {
            LockMode::Shared => "sh",
            LockMode::Exclusive => "ex",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "sh" | "shared" => Some(LockMode::Shared),
            "ex" | "exclusive" => Some(LockMode::Exclusive),
            _ => None,
        }
    }
}

/// Byte range for file locking. `len == 0` means "to EOF / infinity".
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LockRange {
    pub offset: u64,
    pub len: u64,
}

impl LockRange {
    pub const WHOLE_FILE: LockRange = LockRange { offset: 0, len: 0 };

    pub const fn new(offset: u64, len: u64) -> Self {
        Self { offset, len }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ShareMode {
    pub read: bool,
    pub write: bool,
    pub delete: bool,
}

impl ShareMode {
    pub const ALL: ShareMode = ShareMode {
        read: true,
        write: true,
        delete: true,
    };
    pub const NONE: ShareMode = ShareMode {
        read: false,
        write: false,
        delete: false,
    };
    pub const READ_WRITE_NO_DELETE: ShareMode = ShareMode {
        read: true,
        write: true,
        delete: false,
    };

    pub fn encode(self) -> u8 {
        (self.read as u8) | ((self.write as u8) << 1) | ((self.delete as u8) << 2)
    }

    pub fn decode(bits: u8) -> Self {
        Self {
            read: (bits & 1) != 0,
            write: (bits & 2) != 0,
            delete: (bits & 4) != 0,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OpenFlags {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub create_new: bool,
    pub truncate: bool,
    pub no_follow: bool,
    pub share: ShareMode,
    pub open_lock: Option<LockMode>,
}

impl OpenFlags {
    pub fn read_write_create() -> Self {
        Self {
            read: true,
            write: true,
            create: true,
            create_new: false,
            truncate: false,
            no_follow: true,
            share: ShareMode::ALL,
            open_lock: None,
        }
    }

    pub fn create_exclusive() -> Self {
        Self {
            read: true,
            write: true,
            create: true,
            create_new: true,
            truncate: false,
            no_follow: true,
            share: ShareMode::ALL,
            open_lock: None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LockErrKind {
    WouldBlock,
    SharingViolation,
    Deadlock,
    NoLocks,
    Unsupported,
    ReadOnlyFs,
    AlreadyExists,
    NotFound,
    AccessDenied,
    Interrupted,
    Other,
}

impl LockErrKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LockErrKind::WouldBlock => "WOULD_BLOCK",
            LockErrKind::SharingViolation => "SHARING_VIOLATION",
            LockErrKind::Deadlock => "DEADLOCK",
            LockErrKind::NoLocks => "NO_LOCKS",
            LockErrKind::Unsupported => "UNSUPPORTED",
            LockErrKind::ReadOnlyFs => "READ_ONLY_FS",
            LockErrKind::AlreadyExists => "ALREADY_EXISTS",
            LockErrKind::NotFound => "NOT_FOUND",
            LockErrKind::AccessDenied => "ACCESS_DENIED",
            LockErrKind::Interrupted => "INTERRUPTED",
            LockErrKind::Other => "OTHER",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "WOULD_BLOCK" => LockErrKind::WouldBlock,
            "SHARING_VIOLATION" => LockErrKind::SharingViolation,
            "DEADLOCK" => LockErrKind::Deadlock,
            "NO_LOCKS" => LockErrKind::NoLocks,
            "UNSUPPORTED" => LockErrKind::Unsupported,
            "READ_ONLY_FS" => LockErrKind::ReadOnlyFs,
            "ALREADY_EXISTS" => LockErrKind::AlreadyExists,
            "NOT_FOUND" => LockErrKind::NotFound,
            "ACCESS_DENIED" => LockErrKind::AccessDenied,
            "INTERRUPTED" => LockErrKind::Interrupted,
            _ => LockErrKind::Other,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SysError {
    pub kind: LockErrKind,
    pub raw_code: i32,
    pub message: String,
}

impl SysError {
    pub fn unsupported(msg: impl Into<String>) -> Self {
        Self {
            kind: LockErrKind::Unsupported,
            raw_code: 0,
            message: msg.into(),
        }
    }

    pub fn new(kind: LockErrKind, raw_code: i32, message: impl Into<String>) -> Self {
        Self {
            kind,
            raw_code,
            message: message.into(),
        }
    }
}

impl fmt::Display for SysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (code={}): {}",
            self.kind.as_str(),
            self.raw_code,
            self.message
        )
    }
}

pub struct NativeFile {
    inner: imp::NativeFileInner,
}

impl NativeFile {
    pub fn open(path: &Path, flags: OpenFlags) -> Result<Self, SysError> {
        Ok(Self {
            inner: imp::NativeFileInner::open(path, flags)?,
        })
    }

    pub fn lock(
        &self,
        api: LockApi,
        mode: LockMode,
        range: LockRange,
        blocking: bool,
    ) -> Result<(), SysError> {
        self.inner.lock(api, mode, range, blocking)
    }

    pub fn unlock(&self, api: LockApi, range: LockRange) -> Result<(), SysError> {
        self.inner.unlock(api, range)
    }

    pub fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, SysError> {
        self.inner.read_at(offset, len)
    }

    pub fn write_at(&self, offset: u64, data: &[u8], do_fsync: bool) -> Result<usize, SysError> {
        self.inner.write_at(offset, data, do_fsync)
    }

    pub fn file_id(&self) -> Result<(u64, u64), SysError> {
        self.inner.file_id()
    }

    pub fn set_len(&self, len: u64) -> Result<(), SysError> {
        self.inner.set_len(len)
    }
}

pub struct SharedMmap {
    inner: imp::SharedMmapInner,
}

impl SharedMmap {
    pub fn map(path: &Path, len: usize) -> Result<Self, SysError> {
        Ok(Self {
            inner: imp::SharedMmapInner::map(path, len)?,
        })
    }

    pub fn write_u64(&self, offset: usize, val: u64) -> Result<(), SysError> {
        self.inner.write_u64(offset, val)
    }

    pub fn read_u64(&self, offset: usize) -> Result<u64, SysError> {
        self.inner.read_u64(offset)
    }
}

/// Ensures spawned local workers die immediately when the parent exits or panics.
pub struct ProcessGroupGuard {
    inner: imp::ProcessGroupGuardInner,
}

impl ProcessGroupGuard {
    pub fn new() -> Result<Self, SysError> {
        Ok(Self {
            inner: imp::ProcessGroupGuardInner::new()?,
        })
    }

    pub fn attach(&self, child: &std::process::Child) -> Result<(), SysError> {
        self.inner.attach(child)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ForkOutcome {
    ChildInheritedLock,
    ChildLostLock,
    Unsupported,
}

pub fn fork_lock_probe(path: &Path, api: LockApi) -> Result<ForkOutcome, SysError> {
    imp::fork_lock_probe(path, api)
}

pub fn hard_kill_pid(pid: u32) -> Result<(), SysError> {
    imp::hard_kill_pid(pid)
}

pub fn check_free_space_bytes(dir: &Path) -> Result<u64, SysError> {
    imp::check_free_space_bytes(dir)
}

pub fn atomic_rename(src: &Path, dst: &Path) -> Result<(), SysError> {
    imp::atomic_rename(src, dst)
}

pub fn unlink_path(path: &Path) -> Result<(), SysError> {
    imp::unlink_path(path)
}

pub fn install_worker_parent_death_guard() {
    imp::install_worker_parent_death_guard();
}

pub fn register_cleanup_dir(dir: PathBuf) {
    imp::register_cleanup_dir(dir);
}

pub fn unregister_cleanup_dir(dir: &Path) {
    imp::unregister_cleanup_dir(dir);
}

pub fn stdout_is_tty() -> bool {
    imp::stdout_is_tty()
}
