//! Unix (Linux & macOS) native syscall bindings (`flock`, `fcntl(F_SETLK/F_OFD_SETLK)`,
//! `open(O_EXLOCK)`, async-signal-safe self-pipe cleanup, raw-syscall `fork`, `fstat`, `mmap`,
//! `prctl(PR_SET_PDEATHSIG)`, `statvfs`). Zero external crates.

use std::ffi::{CString, c_char, c_int, c_short, c_ulong, c_void};
use std::mem::ManuallyDrop;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, OnceLock};

use super::{ForkOutcome, LockApi, LockErrKind, LockMode, LockRange, OpenFlags, SysError};

const O_RDONLY: c_int = 0;
const O_WRONLY: c_int = 1;
const O_RDWR: c_int = 2;

#[cfg(target_os = "linux")]
const O_CREAT: c_int = 0x0040;
#[cfg(target_os = "linux")]
const O_EXCL: c_int = 0x0080;
#[cfg(target_os = "linux")]
const O_TRUNC: c_int = 0x0200;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW: c_int = 0x10000;
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
const O_NOFOLLOW: c_int = 0x20000;

#[cfg(target_os = "macos")]
const O_CREAT: c_int = 0x0200;
#[cfg(target_os = "macos")]
const O_EXCL: c_int = 0x0800;
#[cfg(target_os = "macos")]
const O_TRUNC: c_int = 0x0400;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: c_int = 0x0100;
#[cfg(target_os = "macos")]
const O_SHLOCK: c_int = 0x0010;
#[cfg(target_os = "macos")]
const O_EXLOCK: c_int = 0x0020;
#[cfg(target_os = "macos")]
const O_NONBLOCK: c_int = 0x0004;

const LOCK_SH: c_int = 1;
const LOCK_EX: c_int = 2;
const LOCK_NB: c_int = 4;
const LOCK_UN: c_int = 8;

const SEEK_SET: c_short = 0;

#[cfg(target_os = "linux")]
const F_SETLK: c_int = 6;
#[cfg(target_os = "linux")]
const F_SETLKW: c_int = 7;
#[cfg(target_os = "linux")]
const F_OFD_SETLK: c_int = 37;
#[cfg(target_os = "linux")]
const F_OFD_SETLKW: c_int = 38;
#[cfg(target_os = "linux")]
const F_RDLCK: c_short = 0;
#[cfg(target_os = "linux")]
const F_WRLCK: c_short = 1;
#[cfg(target_os = "linux")]
const F_UNLCK: c_short = 2;

#[cfg(target_os = "macos")]
const F_SETLK: c_int = 8;
#[cfg(target_os = "macos")]
const F_SETLKW: c_int = 9;
#[cfg(target_os = "macos")]
const F_RDLCK: c_short = 1;
#[cfg(target_os = "macos")]
const F_UNLCK: c_short = 2;
#[cfg(target_os = "macos")]
const F_WRLCK: c_short = 3;

const PROT_READ: c_int = 0x1;
const PROT_WRITE: c_int = 0x2;
const MAP_SHARED: c_int = 0x1;
const MS_SYNC: c_int = 4;
const SIGKILL: c_int = 9;
const SIGINT: c_int = 2;
const SIGTERM: c_int = 15;

#[cfg(target_os = "linux")]
const PR_SET_PDEATHSIG: c_int = 1;

#[cfg(target_os = "linux")]
#[repr(C)]
struct FlockStruct {
    l_type: c_short,
    l_whence: c_short,
    l_start: i64,
    l_len: i64,
    l_pid: i32,
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct FlockStruct {
    l_start: i64,
    l_len: i64,
    l_pid: i32,
    l_type: c_short,
    l_whence: c_short,
}

#[repr(C)]
#[derive(Default)]
struct StatVfs {
    f_bsize: c_ulong,
    f_frsize: c_ulong,
    #[cfg(target_os = "linux")]
    f_blocks: u64,
    #[cfg(target_os = "linux")]
    f_bfree: u64,
    #[cfg(target_os = "linux")]
    f_bavail: u64,
    #[cfg(target_os = "macos")]
    f_blocks: u32,
    #[cfg(target_os = "macos")]
    f_bfree: u32,
    #[cfg(target_os = "macos")]
    f_bavail: u32,
    _pad: [u64; 16],
}

unsafe extern "C" {
    fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn pipe(fds: *mut c_int) -> c_int;
    fn flock(fd: c_int, op: c_int) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn pread(fd: c_int, buf: *mut c_void, count: usize, offset: i64) -> isize;
    fn pwrite(fd: c_int, buf: *const c_void, count: usize, offset: i64) -> isize;
    fn fsync(fd: c_int) -> c_int;
    fn ftruncate(fd: c_int, len: i64) -> c_int;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
    fn msync(addr: *mut c_void, length: usize, flags: c_int) -> c_int;
    fn fork() -> i32;
    fn _exit(status: c_int) -> !;
    fn waitpid(pid: i32, status: *mut c_int, options: c_int) -> i32;
    fn kill(pid: i32, sig: c_int) -> c_int;
    fn unlink(path: *const c_char) -> c_int;
    fn rename(old: *const c_char, new: *const c_char) -> c_int;
    fn statvfs(path: *const c_char, buf: *mut StatVfs) -> c_int;
    fn isatty(fd: c_int) -> c_int;
    fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
    #[cfg(target_os = "linux")]
    fn prctl(option: c_int, arg2: c_ulong, arg3: c_ulong, arg4: c_ulong, arg5: c_ulong) -> c_int;
    fn getppid() -> i32;
}

fn c_path(p: &Path) -> Result<CString, SysError> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| SysError::new(LockErrKind::Other, 0, "path contains NUL byte"))
}

fn classify_errno(code: i32, op: &str) -> SysError {
    #[cfg(target_os = "linux")]
    let kind = match code {
        11 => LockErrKind::WouldBlock,
        35 => LockErrKind::Deadlock,
        37 => LockErrKind::NoLocks,
        38 | 95 | 22 => LockErrKind::Unsupported,
        30 => LockErrKind::ReadOnlyFs,
        17 => LockErrKind::AlreadyExists,
        2 => LockErrKind::NotFound,
        13 | 40 => LockErrKind::AccessDenied, // EACCES / ELOOP
        4 => LockErrKind::Interrupted,
        _ => LockErrKind::Other,
    };
    #[cfg(target_os = "macos")]
    let kind = match code {
        35 => LockErrKind::WouldBlock,
        11 => LockErrKind::Deadlock,
        77 => LockErrKind::NoLocks,
        78 | 102 | 22 => LockErrKind::Unsupported,
        30 => LockErrKind::ReadOnlyFs,
        17 => LockErrKind::AlreadyExists,
        2 => LockErrKind::NotFound,
        13 | 62 => LockErrKind::AccessDenied, // EACCES / ELOOP
        4 => LockErrKind::Interrupted,
        _ => LockErrKind::Other,
    };
    let os_msg = std::io::Error::from_raw_os_error(code).to_string();
    SysError::new(kind, code, format!("{op}: {os_msg}"))
}

fn last_errno(op: &str) -> SysError {
    let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    classify_errno(code, op)
}

pub fn supported_lock_apis() -> Vec<LockApi> {
    #[cfg(target_os = "linux")]
    {
        vec![LockApi::PosixFcntl, LockApi::Flock, LockApi::OfdFcntl]
    }
    #[cfg(target_os = "macos")]
    {
        vec![LockApi::PosixFcntl, LockApi::Flock, LockApi::BsdOpenLock]
    }
}

pub struct NativeFileInner {
    fd: c_int,
}

impl NativeFileInner {
    pub fn open(path: &Path, flags: OpenFlags) -> Result<Self, SysError> {
        let cp = c_path(path)?;
        let mut oflag = match (flags.read, flags.write) {
            (true, true) => O_RDWR,
            (false, true) => O_WRONLY,
            _ => O_RDONLY,
        };
        if flags.create {
            oflag |= O_CREAT;
        }
        if flags.create_new {
            oflag |= O_CREAT | O_EXCL;
        }
        if flags.truncate {
            oflag |= O_TRUNC;
        }
        if flags.no_follow {
            oflag |= O_NOFOLLOW;
        }
        if let Some(mode) = flags.open_lock {
            #[cfg(target_os = "macos")]
            {
                oflag |= O_NONBLOCK;
                oflag |= match mode {
                    LockMode::Shared => O_SHLOCK,
                    LockMode::Exclusive => O_EXLOCK,
                };
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = mode;
                return Err(SysError::unsupported(
                    "open(O_EXLOCK/O_SHLOCK) is only supported on macOS/BSD",
                ));
            }
        }
        let fd = unsafe { open(cp.as_ptr(), oflag, 0o600 as c_int) };
        if fd < 0 {
            Err(last_errno("open"))
        } else {
            Ok(Self { fd })
        }
    }

    pub fn lock(
        &self,
        api: LockApi,
        mode: LockMode,
        range: LockRange,
        blocking: bool,
    ) -> Result<(), SysError> {
        match api {
            LockApi::Flock => {
                let mut op = match mode {
                    LockMode::Shared => LOCK_SH,
                    LockMode::Exclusive => LOCK_EX,
                };
                if !blocking {
                    op |= LOCK_NB;
                }
                if unsafe { flock(self.fd, op) } < 0 {
                    Err(last_errno("flock"))
                } else {
                    Ok(())
                }
            }
            LockApi::PosixFcntl => {
                let l_type = match mode {
                    LockMode::Shared => F_RDLCK,
                    LockMode::Exclusive => F_WRLCK,
                };
                let mut fl = FlockStruct {
                    l_type,
                    l_whence: SEEK_SET,
                    l_start: range.offset as i64,
                    l_len: range.len as i64,
                    l_pid: 0,
                };
                let cmd = if blocking { F_SETLKW } else { F_SETLK };
                if unsafe { fcntl(self.fd, cmd, &mut fl) } < 0 {
                    Err(last_errno("fcntl(POSIX)"))
                } else {
                    Ok(())
                }
            }
            LockApi::OfdFcntl => {
                #[cfg(target_os = "linux")]
                {
                    let l_type = match mode {
                        LockMode::Shared => F_RDLCK,
                        LockMode::Exclusive => F_WRLCK,
                    };
                    let mut fl = FlockStruct {
                        l_type,
                        l_whence: SEEK_SET,
                        l_start: range.offset as i64,
                        l_len: range.len as i64,
                        l_pid: 0,
                    };
                    let cmd = if blocking { F_OFD_SETLKW } else { F_OFD_SETLK };
                    if unsafe { fcntl(self.fd, cmd, &mut fl) } < 0 {
                        Err(last_errno("fcntl(OFD)"))
                    } else {
                        Ok(())
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (mode, range, blocking);
                    Err(SysError::unsupported(
                        "fcntl(F_OFD_SETLK) is Linux-specific",
                    ))
                }
            }
            LockApi::BsdOpenLock => Ok(()),
            LockApi::WinLockFileEx => Err(SysError::unsupported("LockFileEx is Windows-only")),
        }
    }

    pub fn unlock(&self, api: LockApi, range: LockRange) -> Result<(), SysError> {
        match api {
            LockApi::Flock | LockApi::BsdOpenLock => {
                if unsafe { flock(self.fd, LOCK_UN) } < 0 {
                    Err(last_errno("flock(LOCK_UN)"))
                } else {
                    Ok(())
                }
            }
            LockApi::PosixFcntl => {
                let mut fl = FlockStruct {
                    l_type: F_UNLCK,
                    l_whence: SEEK_SET,
                    l_start: range.offset as i64,
                    l_len: range.len as i64,
                    l_pid: 0,
                };
                if unsafe { fcntl(self.fd, F_SETLK, &mut fl) } < 0 {
                    Err(last_errno("fcntl(POSIX unlock)"))
                } else {
                    Ok(())
                }
            }
            LockApi::OfdFcntl => {
                #[cfg(target_os = "linux")]
                {
                    let mut fl = FlockStruct {
                        l_type: F_UNLCK,
                        l_whence: SEEK_SET,
                        l_start: range.offset as i64,
                        l_len: range.len as i64,
                        l_pid: 0,
                    };
                    if unsafe { fcntl(self.fd, F_OFD_SETLK, &mut fl) } < 0 {
                        Err(last_errno("fcntl(OFD unlock)"))
                    } else {
                        Ok(())
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = range;
                    Err(SysError::unsupported("OFD unlock not supported"))
                }
            }
            LockApi::WinLockFileEx => Err(SysError::unsupported("LockFileEx is Windows-only")),
        }
    }

    pub fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, SysError> {
        let mut buf = vec![0u8; len];
        let n = unsafe { pread(self.fd, buf.as_mut_ptr() as *mut c_void, len, offset as i64) };
        if n < 0 {
            return Err(last_errno("pread"));
        }
        buf.truncate(n as usize);
        Ok(buf)
    }

    pub fn write_at(&self, offset: u64, data: &[u8], do_fsync: bool) -> Result<usize, SysError> {
        let n = unsafe {
            pwrite(
                self.fd,
                data.as_ptr() as *const c_void,
                data.len(),
                offset as i64,
            )
        };
        if n < 0 {
            return Err(last_errno("pwrite"));
        }
        if do_fsync && unsafe { fsync(self.fd) } < 0 {
            return Err(last_errno("fsync"));
        }
        Ok(n as usize)
    }

    /// Queries `(dev, ino)` directly on the open file descriptor via `fstat(2)`,
    /// remaining accurate even if the path is unlinked or renamed while held.
    pub fn file_id(&self) -> Result<(u64, u64), SysError> {
        let borrowed = ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(self.fd) });
        let meta = borrowed.metadata().map_err(|e| {
            SysError::new(
                LockErrKind::Other,
                e.raw_os_error().unwrap_or(0),
                e.to_string(),
            )
        })?;
        Ok((meta.dev(), meta.ino()))
    }

    pub fn set_len(&self, len: u64) -> Result<(), SysError> {
        if unsafe { ftruncate(self.fd, len as i64) } < 0 {
            Err(last_errno("ftruncate"))
        } else {
            Ok(())
        }
    }
}

impl Drop for NativeFileInner {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { close(self.fd) };
        }
    }
}

pub struct SharedMmapInner {
    _file: NativeFileInner,
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for SharedMmapInner {}

impl SharedMmapInner {
    pub fn map(path: &Path, len: usize) -> Result<Self, SysError> {
        let file = NativeFileInner::open(path, OpenFlags::read_write_create())?;
        file.set_len(len as u64)?;
        let ptr = unsafe {
            mmap(
                core::ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                file.fd,
                0,
            )
        };
        if ptr == (-1isize as *mut c_void) {
            return Err(last_errno("mmap"));
        }
        Ok(Self {
            _file: file,
            ptr: ptr as *mut u8,
            len,
        })
    }

    pub fn write_u64(&self, offset: usize, val: u64) -> Result<(), SysError> {
        if offset + 8 > self.len {
            return Err(SysError::new(
                LockErrKind::Other,
                0,
                "mmap write out of bounds",
            ));
        }
        let bytes = val.to_le_bytes();
        unsafe {
            for (i, &b) in bytes.iter().enumerate() {
                core::ptr::write_volatile(self.ptr.add(offset + i), b);
            }
            let _ = msync(self.ptr as *mut c_void, self.len, MS_SYNC);
        }
        Ok(())
    }

    pub fn read_u64(&self, offset: usize) -> Result<u64, SysError> {
        if offset + 8 > self.len {
            return Err(SysError::new(
                LockErrKind::Other,
                0,
                "mmap read out of bounds",
            ));
        }
        let mut bytes = [0u8; 8];
        unsafe {
            for (i, slot) in bytes.iter_mut().enumerate() {
                *slot = core::ptr::read_volatile(self.ptr.add(offset + i));
            }
        }
        Ok(u64::from_le_bytes(bytes))
    }
}

impl Drop for SharedMmapInner {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { munmap(self.ptr as *mut c_void, self.len) };
        }
    }
}

pub struct ProcessGroupGuardInner;

impl ProcessGroupGuardInner {
    pub fn new() -> Result<Self, SysError> {
        Ok(Self)
    }

    pub fn attach(&self, _child: &std::process::Child) -> Result<(), SysError> {
        Ok(())
    }
}

/// Async-signal-safe raw syscall lock/unlock helper invoked inside the `fork()` child.
/// Performs ZERO heap allocations or mutex acquisitions.
unsafe fn raw_try_lock_ex(fd: c_int, api: LockApi) -> bool {
    match api {
        LockApi::Flock => unsafe { flock(fd, LOCK_EX | LOCK_NB) == 0 },
        LockApi::PosixFcntl => {
            let mut fl = FlockStruct {
                l_type: F_WRLCK,
                l_whence: SEEK_SET,
                l_start: 0,
                l_len: 16,
                l_pid: 0,
            };
            unsafe { fcntl(fd, F_SETLK, &mut fl) == 0 }
        }
        LockApi::OfdFcntl => {
            #[cfg(target_os = "linux")]
            {
                let mut fl = FlockStruct {
                    l_type: F_WRLCK,
                    l_whence: SEEK_SET,
                    l_start: 0,
                    l_len: 16,
                    l_pid: 0,
                };
                unsafe { fcntl(fd, F_OFD_SETLK, &mut fl) == 0 }
            }
            #[cfg(not(target_os = "linux"))]
            {
                false
            }
        }
        _ => false,
    }
}

unsafe fn raw_unlock(fd: c_int, api: LockApi) {
    match api {
        LockApi::Flock => {
            let _ = unsafe { flock(fd, LOCK_UN) };
        }
        LockApi::PosixFcntl => {
            let mut fl = FlockStruct {
                l_type: F_UNLCK,
                l_whence: SEEK_SET,
                l_start: 0,
                l_len: 16,
                l_pid: 0,
            };
            let _ = unsafe { fcntl(fd, F_SETLK, &mut fl) };
        }
        LockApi::OfdFcntl => {
            #[cfg(target_os = "linux")]
            {
                let mut fl = FlockStruct {
                    l_type: F_UNLCK,
                    l_whence: SEEK_SET,
                    l_start: 0,
                    l_len: 16,
                    l_pid: 0,
                };
                let _ = unsafe { fcntl(fd, F_OFD_SETLK, &mut fl) };
            }
        }
        _ => {}
    }
}

/// Tests `fork(2)` lock inheritance safely even inside a multi-threaded process:
/// all allocations (`CString`) occur strictly BEFORE `fork()`; the child executes ONLY
/// async-signal-safe syscalls (`open`, `fcntl`/`flock`, `close`, `_exit`).
pub fn fork_lock_probe(path: &Path, api: LockApi) -> Result<ForkOutcome, SysError> {
    let cp = c_path(path)?;
    let cp_ptr = cp.as_ptr();
    let f = NativeFileInner::open(path, OpenFlags::read_write_create())?;
    f.lock(api, LockMode::Exclusive, LockRange::new(0, 16), false)?;
    let inherited_fd = f.fd;

    let pid = unsafe { fork() };
    if pid < 0 {
        return Err(last_errno("fork"));
    }
    if pid == 0 {
        let fresh_fd = unsafe { open(cp_ptr, O_RDWR | O_CREAT | O_NOFOLLOW, 0o600 as c_int) };
        if fresh_fd < 0 {
            unsafe { _exit(31) };
        }
        let code = if unsafe { raw_try_lock_ex(fresh_fd, api) } {
            10 // Child acquired fresh lock -> parent lock NOT blocking child
        } else {
            unsafe { raw_unlock(inherited_fd, api) };
            if unsafe { raw_try_lock_ex(fresh_fd, api) } {
                20 // Inherited OFD lock shared with child
            } else {
                21 // Child did NOT inherit lock (POSIX fcntl)
            }
        };
        unsafe {
            close(fresh_fd);
            _exit(code);
        }
    }

    let mut status: c_int = 0;
    unsafe { waitpid(pid, &mut status, 0) };
    drop(cp);
    drop(f);
    if (status & 0x7f) != 0 {
        let sig = status & 0x7f;
        return Err(SysError::new(
            LockErrKind::Other,
            sig,
            format!("fork probe child killed by signal {sig}"),
        ));
    }
    let exit_code = (status >> 8) & 0xff;
    match exit_code {
        20 => Ok(ForkOutcome::ChildInheritedLock),
        21 | 10 => Ok(ForkOutcome::ChildLostLock),
        _ => Err(SysError::new(
            LockErrKind::Other,
            exit_code,
            "fork probe child failed",
        )),
    }
}

pub fn hard_kill_pid(pid: u32) -> Result<(), SysError> {
    if unsafe { kill(pid as i32, SIGKILL) } < 0 {
        Err(last_errno("kill(SIGKILL)"))
    } else {
        Ok(())
    }
}

#[allow(clippy::unnecessary_cast)]
pub fn check_free_space_bytes(dir: &Path) -> Result<u64, SysError> {
    let cp = c_path(dir)?;
    let mut sv = StatVfs::default();
    if unsafe { statvfs(cp.as_ptr(), &mut sv) } < 0 {
        return Err(last_errno("statvfs"));
    }
    let frsize = if sv.f_frsize > 0 {
        sv.f_frsize
    } else {
        sv.f_bsize
    } as u64;
    Ok((sv.f_bavail as u64).saturating_mul(frsize))
}

pub fn atomic_rename(src: &Path, dst: &Path) -> Result<(), SysError> {
    let s = c_path(src)?;
    let d = c_path(dst)?;
    if unsafe { rename(s.as_ptr(), d.as_ptr()) } < 0 {
        Err(last_errno("rename"))
    } else {
        Ok(())
    }
}

pub fn unlink_path(path: &Path) -> Result<(), SysError> {
    let cp = c_path(path)?;
    if unsafe { unlink(cp.as_ptr()) } < 0 {
        Err(last_errno("unlink"))
    } else {
        Ok(())
    }
}

pub fn install_worker_parent_death_guard() {
    #[cfg(target_os = "linux")]
    unsafe {
        let ppid = getppid();
        let _ = prctl(PR_SET_PDEATHSIG, SIGKILL as c_ulong, 0, 0, 0);
        if ppid == 1 || getppid() != ppid {
            _exit(1);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let initial_ppid = unsafe { getppid() };
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_millis(250));
            let cur = unsafe { getppid() };
            if cur == 1 || cur != initial_ppid {
                unsafe { _exit(1) };
            }
        });
    }
}

// Async-signal-safe self-pipe cleanup: signal handler ONLY writes 1 byte to `SIG_PIPE_WR`.
// A dedicated normal thread reads that byte, deletes registered ephemeral dirs, and exits.
static CLEANUP_DIRS: OnceLock<Mutex<Vec<PathBuf>>> = OnceLock::new();
static HANDLER_INSTALLED: OnceLock<()> = OnceLock::new();
static SIG_PIPE_WR: AtomicI32 = AtomicI32::new(-1);

extern "C" fn unix_sig_handler(sig: c_int) {
    let fd = SIG_PIPE_WR.load(Ordering::Relaxed);
    if fd >= 0 {
        let b = (sig & 0xff) as u8;
        let _ = unsafe { write(fd, &b as *const u8 as *const c_void, 1) };
    } else {
        unsafe { _exit(128 + sig) };
    }
}

pub fn register_cleanup_dir(dir: PathBuf) {
    HANDLER_INSTALLED.get_or_init(|| {
        let mut fds = [-1 as c_int; 2];
        if unsafe { pipe(fds.as_mut_ptr()) } == 0 {
            let rd = fds[0];
            let wr = fds[1];
            SIG_PIPE_WR.store(wr, Ordering::Release);
            std::thread::spawn(move || {
                let mut sig_byte = 0u8;
                let n = unsafe { read(rd, &mut sig_byte as *mut u8 as *mut c_void, 1) };
                if n > 0 {
                    if let Some(lock) = CLEANUP_DIRS.get()
                        && let Ok(dirs) = lock.lock()
                    {
                        for d in dirs.iter() {
                            let _ = std::fs::remove_dir_all(d);
                        }
                    }
                    unsafe { _exit(128 + (sig_byte as c_int)) };
                }
            });
            unsafe {
                let _ = signal(SIGINT, unix_sig_handler);
                let _ = signal(SIGTERM, unix_sig_handler);
            }
        }
    });
    let list = CLEANUP_DIRS.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut guard) = list.lock() {
        guard.push(dir);
    }
}

pub fn unregister_cleanup_dir(dir: &Path) {
    if let Some(list) = CLEANUP_DIRS.get()
        && let Ok(mut guard) = list.lock()
    {
        guard.retain(|p| p != dir);
    }
}

pub fn stdout_is_tty() -> bool {
    unsafe { isatty(1) != 0 }
}
