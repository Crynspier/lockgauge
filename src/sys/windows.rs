//! Windows native syscall bindings (`CreateFileW`, `LockFileEx`, `UnlockFileEx`,
//! `CreateFileMappingW`, `Job Objects`, `TerminateProcess`, `SetConsoleCtrlHandler`).
//! Zero external crates.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use super::{ForkOutcome, LockApi, LockErrKind, LockMode, LockRange, OpenFlags, SysError};

type Handle = *mut c_void;
type Bool = i32;

const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;

const CREATE_NEW: u32 = 1;
const CREATE_ALWAYS: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const OPEN_ALWAYS: u32 = 4;
const TRUNCATE_EXISTING: u32 = 5;

const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;

const FILE_BEGIN: u32 = 0;

const PAGE_READWRITE: u32 = 0x04;
const FILE_MAP_READ: u32 = 0x04;
const FILE_MAP_WRITE: u32 = 0x02;

const PROCESS_TERMINATE: u32 = 0x0001;

const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

const MOVEFILE_REPLACE_EXISTING: u32 = 0x01;
const MOVEFILE_WRITE_THROUGH: u32 = 0x08;

const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_WRITE_PROTECT: u32 = 19;
const ERROR_SHARING_VIOLATION: u32 = 32;
const ERROR_LOCK_VIOLATION: u32 = 33;
const ERROR_FILE_EXISTS: u32 = 80;
const ERROR_NOT_LOCKED: u32 = 158;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_POSSIBLE_DEADLOCK: u32 = 1131;

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: Handle,
}

#[repr(C)]
#[derive(Default)]
struct Filetime {
    low: u32,
    high: u32,
}

#[repr(C)]
#[derive(Default)]
struct ByHandleFileInformation {
    dw_file_attributes: u32,
    ft_creation_time: Filetime,
    ft_last_access_time: Filetime,
    ft_last_write_time: Filetime,
    dw_volume_serial_number: u32,
    n_file_size_high: u32,
    n_file_size_low: u32,
    n_number_of_links: u32,
    n_file_index_high: u32,
    n_file_index_low: u32,
}

#[repr(C)]
#[derive(Default)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Default)]
struct IoCounters {
    read_op: u64,
    write_op: u64,
    other_op: u64,
    read_bytes: u64,
    write_bytes: u64,
    other_bytes: u64,
}

#[repr(C)]
#[derive(Default)]
struct JobObjectExtendedLimitInformation {
    basic: JobObjectBasicLimitInformation,
    io: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    fn CloseHandle(h: Handle) -> Bool;
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const c_void,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: Handle,
    ) -> Handle;
    fn LockFileEx(
        hFile: Handle,
        dwFlags: u32,
        dwReserved: u32,
        nNumberOfBytesToLockLow: u32,
        nNumberOfBytesToLockHigh: u32,
        lpOverlapped: *mut Overlapped,
    ) -> Bool;
    fn UnlockFileEx(
        hFile: Handle,
        dwReserved: u32,
        nNumberOfBytesToUnlockLow: u32,
        nNumberOfBytesToUnlockHigh: u32,
        lpOverlapped: *mut Overlapped,
    ) -> Bool;
    fn SetFilePointerEx(
        hFile: Handle,
        liDistanceToMove: i64,
        lpNewFilePointer: *mut i64,
        dwMoveMethod: u32,
    ) -> Bool;
    fn SetEndOfFile(hFile: Handle) -> Bool;
    fn ReadFile(
        hFile: Handle,
        lpBuffer: *mut c_void,
        nNumberOfBytesToRead: u32,
        lpNumberOfBytesRead: *mut u32,
        lpOverlapped: *mut Overlapped,
    ) -> Bool;
    fn WriteFile(
        hFile: Handle,
        lpBuffer: *const c_void,
        nNumberOfBytesToWrite: u32,
        lpNumberOfBytesWritten: *mut u32,
        lpOverlapped: *mut Overlapped,
    ) -> Bool;
    fn FlushFileBuffers(hFile: Handle) -> Bool;
    fn GetFileInformationByHandle(
        hFile: Handle,
        lpFileInformation: *mut ByHandleFileInformation,
    ) -> Bool;
    fn CreateFileMappingW(
        hFile: Handle,
        lpFileMappingAttributes: *const c_void,
        flProtect: u32,
        dwMaximumSizeHigh: u32,
        dwMaximumSizeLow: u32,
        lpName: *const u16,
    ) -> Handle;
    fn MapViewOfFile(
        hFileMappingObject: Handle,
        dwDesiredAccess: u32,
        dwFileOffsetHigh: u32,
        dwFileOffsetLow: u32,
        dwNumberOfBytesToMap: usize,
    ) -> *mut c_void;
    fn FlushViewOfFile(lpBaseAddress: *const c_void, dwNumberOfBytesToFlush: usize) -> Bool;
    fn UnmapViewOfFile(lpBaseAddress: *const c_void) -> Bool;
    fn CreateJobObjectW(lpJobAttributes: *const c_void, lpName: *const u16) -> Handle;
    fn SetInformationJobObject(
        hJob: Handle,
        JobObjectInformationClass: i32,
        lpJobObjectInformation: *const c_void,
        cbJobObjectInformationLength: u32,
    ) -> Bool;
    fn AssignProcessToJobObject(hJob: Handle, hProcess: Handle) -> Bool;
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: Bool, dwProcessId: u32) -> Handle;
    fn TerminateProcess(hProcess: Handle, uExitCode: u32) -> Bool;
    fn GetDiskFreeSpaceExW(
        lpDirectoryName: *const u16,
        lpFreeBytesAvailableToCaller: *mut u64,
        lpTotalNumberOfBytes: *mut u64,
        lpTotalNumberOfFreeBytes: *mut u64,
    ) -> Bool;
    fn MoveFileExW(
        lpExistingFileName: *const u16,
        lpNewFileName: *const u16,
        dwFlags: u32,
    ) -> Bool;
    fn DeleteFileW(lpFileName: *const u16) -> Bool;
    fn SetConsoleCtrlHandler(
        HandlerRoutine: Option<unsafe extern "system" fn(u32) -> Bool>,
        Add: Bool,
    ) -> Bool;
    fn GetStdHandle(nStdHandle: u32) -> Handle;
    fn GetConsoleMode(hConsoleHandle: Handle, lpMode: *mut u32) -> Bool;
}

fn to_wide(p: &Path) -> Vec<u16> {
    let mut v: Vec<u16> = p.as_os_str().encode_wide().collect();
    v.push(0);
    v
}

fn classify_win_error(code: u32, op: &str) -> SysError {
    let kind = match code {
        ERROR_LOCK_VIOLATION => LockErrKind::WouldBlock,
        ERROR_SHARING_VIOLATION => LockErrKind::SharingViolation,
        ERROR_POSSIBLE_DEADLOCK => LockErrKind::Deadlock,
        ERROR_WRITE_PROTECT => LockErrKind::ReadOnlyFs,
        ERROR_FILE_EXISTS | ERROR_ALREADY_EXISTS => LockErrKind::AlreadyExists,
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => LockErrKind::NotFound,
        ERROR_ACCESS_DENIED => LockErrKind::AccessDenied,
        ERROR_NOT_LOCKED => LockErrKind::Other,
        _ => LockErrKind::Other,
    };
    let os_msg = std::io::Error::from_raw_os_error(code as i32).to_string();
    SysError::new(kind, code as i32, format!("{op}: {os_msg}"))
}

fn last_error(op: &str) -> SysError {
    let code = unsafe { GetLastError() };
    classify_win_error(code, op)
}

pub fn supported_lock_apis() -> Vec<LockApi> {
    vec![LockApi::WinLockFileEx]
}

pub struct NativeFileInner {
    handle: Handle,
}

unsafe impl Send for NativeFileInner {}

impl NativeFileInner {
    pub fn open(path: &Path, flags: OpenFlags) -> Result<Self, SysError> {
        if flags.open_lock.is_some() {
            return Err(SysError::unsupported(
                "BSD open(O_EXLOCK/O_SHLOCK) is not supported on Windows",
            ));
        }
        let wide = to_wide(path);
        let mut access = 0u32;
        if flags.read {
            access |= GENERIC_READ;
        }
        if flags.write {
            access |= GENERIC_WRITE;
        }
        let mut share = 0u32;
        if flags.share.read {
            share |= FILE_SHARE_READ;
        }
        if flags.share.write {
            share |= FILE_SHARE_WRITE;
        }
        if flags.share.delete {
            share |= FILE_SHARE_DELETE;
        }
        let disp = if flags.create_new {
            CREATE_NEW
        } else if flags.create && flags.truncate {
            CREATE_ALWAYS
        } else if flags.create {
            OPEN_ALWAYS
        } else if flags.truncate {
            TRUNCATE_EXISTING
        } else {
            OPEN_EXISTING
        };
        let mut attrs = FILE_ATTRIBUTE_NORMAL;
        if flags.no_follow {
            attrs |= FILE_FLAG_OPEN_REPARSE_POINT;
        }

        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                share,
                core::ptr::null(),
                disp,
                attrs,
                core::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(last_error("CreateFileW"));
        }

        if flags.no_follow {
            let mut info = ByHandleFileInformation::default();
            let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
            if ok != 0 && (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                unsafe { CloseHandle(handle) };
                return Err(SysError::new(
                    LockErrKind::AccessDenied,
                    ERROR_ACCESS_DENIED as i32,
                    "refused to follow symlink/reparse point",
                ));
            }
        }

        Ok(Self { handle })
    }

    pub fn lock(
        &self,
        api: LockApi,
        mode: LockMode,
        range: LockRange,
        blocking: bool,
    ) -> Result<(), SysError> {
        if api != LockApi::WinLockFileEx {
            return Err(SysError::unsupported(format!(
                "{} is not supported on Windows",
                api.display_name()
            )));
        }
        let mut flags = 0u32;
        if !blocking {
            flags |= LOCKFILE_FAIL_IMMEDIATELY;
        }
        if mode == LockMode::Exclusive {
            flags |= LOCKFILE_EXCLUSIVE_LOCK;
        }
        let win_len = if range.len == 0 {
            u64::MAX.saturating_sub(range.offset)
        } else {
            range.len
        };
        let mut ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: (range.offset & 0xFFFF_FFFF) as u32,
            offset_high: (range.offset >> 32) as u32,
            h_event: core::ptr::null_mut(),
        };
        let ok = unsafe {
            LockFileEx(
                self.handle,
                flags,
                0,
                (win_len & 0xFFFF_FFFF) as u32,
                (win_len >> 32) as u32,
                &mut ov,
            )
        };
        if ok == 0 {
            Err(last_error("LockFileEx"))
        } else {
            Ok(())
        }
    }

    pub fn unlock(&self, api: LockApi, range: LockRange) -> Result<(), SysError> {
        if api != LockApi::WinLockFileEx {
            return Err(SysError::unsupported(format!(
                "{} is not supported on Windows",
                api.display_name()
            )));
        }
        let win_len = if range.len == 0 {
            u64::MAX.saturating_sub(range.offset)
        } else {
            range.len
        };
        let mut ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: (range.offset & 0xFFFF_FFFF) as u32,
            offset_high: (range.offset >> 32) as u32,
            h_event: core::ptr::null_mut(),
        };
        let ok = unsafe {
            UnlockFileEx(
                self.handle,
                0,
                (win_len & 0xFFFF_FFFF) as u32,
                (win_len >> 32) as u32,
                &mut ov,
            )
        };
        if ok == 0 {
            Err(last_error("UnlockFileEx"))
        } else {
            Ok(())
        }
    }

    pub fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, SysError> {
        let mut new_pos = 0i64;
        if unsafe { SetFilePointerEx(self.handle, offset as i64, &mut new_pos, FILE_BEGIN) } == 0 {
            return Err(last_error("SetFilePointerEx(read)"));
        }
        let mut buf = vec![0u8; len];
        let mut read_bytes = 0u32;
        if unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr() as *mut c_void,
                len as u32,
                &mut read_bytes,
                core::ptr::null_mut(),
            )
        } == 0
        {
            return Err(last_error("ReadFile"));
        }
        buf.truncate(read_bytes as usize);
        Ok(buf)
    }

    pub fn write_at(&self, offset: u64, data: &[u8], do_fsync: bool) -> Result<usize, SysError> {
        let mut new_pos = 0i64;
        if unsafe { SetFilePointerEx(self.handle, offset as i64, &mut new_pos, FILE_BEGIN) } == 0 {
            return Err(last_error("SetFilePointerEx(write)"));
        }
        let mut written = 0u32;
        if unsafe {
            WriteFile(
                self.handle,
                data.as_ptr() as *const c_void,
                data.len() as u32,
                &mut written,
                core::ptr::null_mut(),
            )
        } == 0
        {
            return Err(last_error("WriteFile"));
        }
        if do_fsync && unsafe { FlushFileBuffers(self.handle) } == 0 {
            return Err(last_error("FlushFileBuffers"));
        }
        Ok(written as usize)
    }

    pub fn file_id(&self) -> Result<(u64, u64), SysError> {
        let mut info = ByHandleFileInformation::default();
        if unsafe { GetFileInformationByHandle(self.handle, &mut info) } == 0 {
            return Err(last_error("GetFileInformationByHandle"));
        }
        let file_index = ((info.n_file_index_high as u64) << 32) | (info.n_file_index_low as u64);
        Ok((info.dw_volume_serial_number as u64, file_index))
    }

    pub fn set_len(&self, len: u64) -> Result<(), SysError> {
        let mut new_pos = 0i64;
        if unsafe { SetFilePointerEx(self.handle, len as i64, &mut new_pos, FILE_BEGIN) } == 0 {
            return Err(last_error("SetFilePointerEx(set_len)"));
        }
        if unsafe { SetEndOfFile(self.handle) } == 0 {
            return Err(last_error("SetEndOfFile"));
        }
        Ok(())
    }
}

impl Drop for NativeFileInner {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

pub struct SharedMmapInner {
    _file: NativeFileInner,
    mapping: Handle,
    view: *mut u8,
    len: usize,
}

unsafe impl Send for SharedMmapInner {}

impl SharedMmapInner {
    pub fn map(path: &Path, len: usize) -> Result<Self, SysError> {
        let file = NativeFileInner::open(path, OpenFlags::read_write_create())?;
        file.set_len(len as u64)?;
        let mapping = unsafe {
            CreateFileMappingW(
                file.handle,
                core::ptr::null(),
                PAGE_READWRITE,
                ((len as u64) >> 32) as u32,
                (len as u64 & 0xFFFF_FFFF) as u32,
                core::ptr::null(),
            )
        };
        if mapping.is_null() {
            return Err(last_error("CreateFileMappingW"));
        }
        let view = unsafe { MapViewOfFile(mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, len) };
        if view.is_null() {
            let err = last_error("MapViewOfFile");
            unsafe { CloseHandle(mapping) };
            return Err(err);
        }
        Ok(Self {
            _file: file,
            mapping,
            view: view as *mut u8,
            len,
        })
    }

    pub fn write_u64(&self, offset: usize, val: u64) -> Result<(), SysError> {
        if offset + 8 > self.len {
            return Err(SysError::new(LockErrKind::Other, 0, "mmap write out of bounds"));
        }
        let bytes = val.to_le_bytes();
        unsafe {
            for (i, &b) in bytes.iter().enumerate() {
                core::ptr::write_volatile(self.view.add(offset + i), b);
            }
            let _ = FlushViewOfFile(self.view.add(offset) as *const c_void, 8);
        }
        Ok(())
    }

    pub fn read_u64(&self, offset: usize) -> Result<u64, SysError> {
        if offset + 8 > self.len {
            return Err(SysError::new(LockErrKind::Other, 0, "mmap read out of bounds"));
        }
        let mut bytes = [0u8; 8];
        unsafe {
            for (i, slot) in bytes.iter_mut().enumerate() {
                *slot = core::ptr::read_volatile(self.view.add(offset + i));
            }
        }
        Ok(u64::from_le_bytes(bytes))
    }
}

impl Drop for SharedMmapInner {
    fn drop(&mut self) {
        if !self.view.is_null() {
            unsafe { UnmapViewOfFile(self.view as *const c_void) };
        }
        if !self.mapping.is_null() {
            unsafe { CloseHandle(self.mapping) };
        }
    }
}

pub struct ProcessGroupGuardInner {
    job: Handle,
}

unsafe impl Send for ProcessGroupGuardInner {}

impl ProcessGroupGuardInner {
    pub fn new() -> Result<Self, SysError> {
        let job = unsafe { CreateJobObjectW(core::ptr::null(), core::ptr::null()) };
        if job.is_null() {
            return Err(last_error("CreateJobObjectW"));
        }
        let mut info = JobObjectExtendedLimitInformation::default();
        info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                &info as *const _ as *const c_void,
                core::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            )
        };
        if ok == 0 {
            let err = last_error("SetInformationJobObject");
            unsafe { CloseHandle(job) };
            return Err(err);
        }
        Ok(Self { job })
    }

    pub fn attach(&self, child: &std::process::Child) -> Result<(), SysError> {
        let proc_handle = child.as_raw_handle() as Handle;
        let ok = unsafe { AssignProcessToJobObject(self.job, proc_handle) };
        if ok == 0 {
            // If running inside an existing nested job without breakaway on older Windows,
            // don't abort the entire probe; surface diagnostic error cleanly.
            Err(last_error("AssignProcessToJobObject"))
        } else {
            Ok(())
        }
    }
}

impl Drop for ProcessGroupGuardInner {
    fn drop(&mut self) {
        if !self.job.is_null() {
            unsafe { CloseHandle(self.job) };
        }
    }
}

pub fn fork_lock_probe(_path: &Path, _api: LockApi) -> Result<ForkOutcome, SysError> {
    Ok(ForkOutcome::Unsupported)
}

pub fn hard_kill_pid(pid: u32) -> Result<(), SysError> {
    let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if h.is_null() {
        return Err(last_error("OpenProcess(PROCESS_TERMINATE)"));
    }
    let ok = unsafe { TerminateProcess(h, 137) };
    unsafe { CloseHandle(h) };
    if ok == 0 {
        Err(last_error("TerminateProcess"))
    } else {
        Ok(())
    }
}

pub fn check_free_space_bytes(dir: &Path) -> Result<u64, SysError> {
    let wide = to_wide(dir);
    let mut avail = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) };
    if ok == 0 {
        Err(last_error("GetDiskFreeSpaceExW"))
    } else {
        Ok(avail)
    }
}

pub fn atomic_rename(src: &Path, dst: &Path) -> Result<(), SysError> {
    let s = to_wide(src);
    let d = to_wide(dst);
    let ok = unsafe {
        MoveFileExW(
            s.as_ptr(),
            d.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(last_error("MoveFileExW"))
    } else {
        Ok(())
    }
}

pub fn unlink_path(path: &Path) -> Result<(), SysError> {
    let wide = to_wide(path);
    let ok = unsafe { DeleteFileW(wide.as_ptr()) };
    if ok == 0 {
        Err(last_error("DeleteFileW"))
    } else {
        Ok(())
    }
}

pub fn install_worker_parent_death_guard() {
    // On Windows, parent attaches local worker to a KILL_ON_JOB_CLOSE Job Object.
    // Additionally, the worker's stdin read loop exits immediately upon pipe EOF.
}

static CLEANUP_DIRS: OnceLock<Mutex<Vec<PathBuf>>> = OnceLock::new();
static HANDLER_INSTALLED: OnceLock<()> = OnceLock::new();

unsafe extern "system" fn ctrl_handler(_ctrl_type: u32) -> Bool {
    if let Some(lock) = CLEANUP_DIRS.get()
        && let Ok(dirs) = lock.lock()
    {
        for dir in dirs.iter() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    0 // Let default handler terminate process after cleanup
}

pub fn register_cleanup_dir(dir: PathBuf) {
    HANDLER_INSTALLED.get_or_init(|| unsafe {
        let _ = SetConsoleCtrlHandler(Some(ctrl_handler), 1);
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
    let h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return false;
    }
    let mut mode = 0u32;
    unsafe { GetConsoleMode(h, &mut mode) != 0 }
}
