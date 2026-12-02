//! macOS environment fingerprinting (`statfs` fstypename/mount flags + `uname` kernel release).
//! Properly handles both `x86_64-apple-darwin` (`statfs$INODE64`) and `aarch64-apple-darwin` (`statfs`).

use std::ffi::{CStr, CString, c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::EnvFingerprint;

const MNT_RDONLY: u32 = 0x0000_0001;
const MNT_SYNCHRONOUS: u32 = 0x0000_0002;
const MNT_LOCAL: u32 = 0x0000_1000;

#[repr(C)]
struct StatFsMac {
    f_bsize: u32,
    f_iosize: i32,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_fsid: [i32; 2],
    f_owner: u32,
    f_type: u32,
    f_flags: u32,
    f_fssubtype: u32,
    f_fstypename: [c_char; 16],
    f_mntonname: [c_char; 1024],
    f_mntfromname: [c_char; 1024],
    f_flags_ext: u32,
    f_reserved: [u32; 7],
}

#[repr(C)]
struct UtsNameMac {
    sysname: [c_char; 256],
    nodename: [c_char; 256], // intentionally never exported (PII redaction)
    release: [c_char; 256],
    version: [c_char; 256],
    machine: [c_char; 256],
}

unsafe extern "C" {
    #[cfg_attr(target_arch = "x86_64", link_name = "statfs$INODE64")]
    fn statfs(path: *const c_char, buf: *mut StatFsMac) -> c_int;
    fn uname(buf: *mut UtsNameMac) -> c_int;
}

pub fn collect(dir: &Path) -> EnvFingerprint {
    let mut fs_type = "unknown".to_string();
    let mut opts = Vec::new();
    let mut is_local = true;

    if let Ok(cp) = CString::new(dir.as_os_str().as_bytes()) {
        let mut st: StatFsMac = unsafe { core::mem::zeroed() };
        if unsafe { statfs(cp.as_ptr(), &mut st) } == 0 {
            let name = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) };
            fs_type = name.to_string_lossy().into_owned();
            if (st.f_flags & MNT_RDONLY) != 0 {
                opts.push("ro".to_string());
            } else {
                opts.push("rw".to_string());
            }
            if (st.f_flags & MNT_SYNCHRONOUS) != 0 {
                opts.push("sync".to_string());
            }
            is_local = (st.f_flags & MNT_LOCAL) != 0;
            if !is_local {
                opts.push("remote_mount".to_string());
            }
        }
    }

    let (os_version, kernel_release) = query_uname();

    let protocol_dialect = if is_local {
        format!("local_{fs_type}")
    } else {
        format!("remote_{fs_type}")
    };

    EnvFingerprint {
        os: "macos".to_string(),
        os_version,
        kernel_release,
        arch: std::env::consts::ARCH.to_string(),
        fs_type,
        protocol_dialect,
        virtualization_hint: "native".to_string(),
        lock_relevant_options: opts,
        supported_apis: Vec::new(),
        redacted: true,
        local_target_path: None,
    }
}

fn query_uname() -> (String, String) {
    let mut u: UtsNameMac = unsafe { core::mem::zeroed() };
    if unsafe { uname(&mut u) } == 0 {
        let rel = unsafe { CStr::from_ptr(u.release.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        (format!("macOS (Darwin {rel})"), rel)
    } else {
        ("macOS".to_string(), "darwin".to_string())
    }
}
