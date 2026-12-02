//! Windows environment fingerprinting (`RtlGetVersion`, `GetVolumeInformationW`,
//! `GetDriveTypeW`, and `NtQueryVolumeInformationFile(FileFsRemoteProtocolInformation)`).

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use super::EnvFingerprint;

type Handle = *mut c_void;
const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
const DRIVE_REMOTE: u32 = 4;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_WRITE: u32 = 2;
const FILE_SHARE_DELETE: u32 = 4;
const OPEN_EXISTING: u32 = 3;
const FILE_FS_REMOTE_PROTOCOL_INFORMATION: i32 = 13;

#[repr(C)]
struct RtlOsVersionInfoW {
    dw_os_version_info_size: u32,
    dw_major_version: u32,
    dw_minor_version: u32,
    dw_build_number: u32,
    dw_platform_id: u32,
    sz_csd_version: [u16; 128],
}

#[repr(C)]
#[derive(Default)]
struct IoStatusBlock {
    status: usize,
    information: usize,
}

#[repr(C)]
#[derive(Default)]
struct FileRemoteProtocolInfo {
    structure_version: u16,
    structure_size: u16,
    protocol: u32,
    protocol_major_version: u16,
    protocol_minor_version: u16,
    protocol_revision: u16,
    reserved: u16,
    flags: u32,
    generic_reserved: [u32; 8],
    protocol_specific_reserved: [u32; 16],
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetVersion(lpVersionInformation: *mut RtlOsVersionInfoW) -> i32;
    fn NtQueryVolumeInformationFile(
        FileHandle: Handle,
        IoStatusBlock: *mut IoStatusBlock,
        FsInformation: *mut c_void,
        Length: u32,
        FsInformationClass: i32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetVolumePathNameW(
        lpszFileName: *const u16,
        lpszVolumePathName: *mut u16,
        cchBufferLength: u32,
    ) -> i32;
    fn GetVolumeInformationW(
        lpRootPathName: *const u16,
        lpVolumeNameBuffer: *mut u16,
        nVolumeNameSize: u32,
        lpVolumeSerialNumber: *mut u32,
        lpMaximumComponentLength: *mut u32,
        lpFileSystemFlags: *mut u32,
        lpFileSystemNameBuffer: *mut u16,
        nFileSystemNameSize: u32,
    ) -> i32;
    fn GetDriveTypeW(lpRootPathName: *const u16) -> u32;
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const c_void,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: Handle,
    ) -> Handle;
    fn CloseHandle(h: Handle) -> i32;
}

fn to_wide(p: &Path) -> Vec<u16> {
    let mut v: Vec<u16> = p.as_os_str().encode_wide().collect();
    v.push(0);
    v
}

fn wide_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

pub fn collect(dir: &Path) -> EnvFingerprint {
    let (os_version, kernel_release) = query_os_version();
    let (fs_type, is_remote, mut lock_opts) = query_volume_info(dir);
    let protocol_dialect = query_remote_protocol(dir, is_remote, &fs_type);
    if is_remote {
        lock_opts.push("remote_drive".to_string());
    }

    let dir_lower = dir.to_string_lossy().to_ascii_lowercase();
    let virt_hint = if dir_lower.starts_with("\\\\wsl") || dir_lower.starts_with("\\\\?\\unc\\wsl")
    {
        "wsl2_unc".to_string()
    } else if std::env::var_os("CONTAINER").is_some() {
        "windows_container".to_string()
    } else {
        "native".to_string()
    };

    EnvFingerprint {
        os: "windows".to_string(),
        os_version,
        kernel_release,
        arch: std::env::consts::ARCH.to_string(),
        fs_type,
        protocol_dialect,
        virtualization_hint: virt_hint,
        lock_relevant_options: lock_opts,
        supported_apis: Vec::new(),
        redacted: true,
        local_target_path: None,
    }
}

fn query_os_version() -> (String, String) {
    let mut info = RtlOsVersionInfoW {
        dw_os_version_info_size: core::mem::size_of::<RtlOsVersionInfoW>() as u32,
        dw_major_version: 0,
        dw_minor_version: 0,
        dw_build_number: 0,
        dw_platform_id: 0,
        sz_csd_version: [0; 128],
    };
    let st = unsafe { RtlGetVersion(&mut info) };
    if st == 0 {
        let friendly = if info.dw_major_version == 10 && info.dw_build_number >= 22000 {
            format!("Windows 11 (build {})", info.dw_build_number)
        } else {
            format!(
                "Windows {}.{} (build {})",
                info.dw_major_version, info.dw_minor_version, info.dw_build_number
            )
        };
        let kernel = format!(
            "{}.{}.{}",
            info.dw_major_version, info.dw_minor_version, info.dw_build_number
        );
        (friendly, kernel)
    } else {
        ("Windows".to_string(), "unknown".to_string())
    }
}

fn query_volume_info(dir: &Path) -> (String, bool, Vec<String>) {
    let wide = to_wide(dir);
    let mut root_buf = [0u16; 512];
    let got_root = unsafe {
        GetVolumePathNameW(wide.as_ptr(), root_buf.as_mut_ptr(), root_buf.len() as u32) != 0
    };
    let root_ptr = if got_root {
        root_buf.as_ptr()
    } else {
        wide.as_ptr()
    };

    let drive_type = unsafe { GetDriveTypeW(root_ptr) };
    let is_remote = drive_type == DRIVE_REMOTE;

    let mut fs_buf = [0u16; 64];
    let mut fs_flags = 0u32;
    let ok = unsafe {
        GetVolumeInformationW(
            root_ptr,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &mut fs_flags,
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        )
    };
    let fs_type = if ok != 0 {
        wide_to_string(&fs_buf)
    } else {
        "unknown".to_string()
    };

    let mut opts = Vec::new();
    const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;
    const FILE_SUPPORTS_REPARSE_POINTS: u32 = 0x0000_0080;
    const FILE_CASE_SENSITIVE_SEARCH: u32 = 0x0000_0001;
    if (fs_flags & FILE_READ_ONLY_VOLUME) != 0 {
        opts.push("ro".to_string());
    } else {
        opts.push("rw".to_string());
    }
    if (fs_flags & FILE_SUPPORTS_REPARSE_POINTS) != 0 {
        opts.push("reparse_points".to_string());
    }
    if (fs_flags & FILE_CASE_SENSITIVE_SEARCH) != 0 {
        opts.push("case_sensitive_search".to_string());
    }
    (fs_type, is_remote, opts)
}

fn query_remote_protocol(dir: &Path, is_remote: bool, fs_type: &str) -> String {
    if !is_remote && !dir.to_string_lossy().starts_with("\\\\") {
        return format!("local_{}", fs_type.to_ascii_lowercase());
    }

    let wide = to_wide(dir);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0, // metadata-only query
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            core::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            core::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return "remote_unknown".to_string();
    }

    let mut iosb = IoStatusBlock::default();
    let mut info = FileRemoteProtocolInfo::default();
    let status = unsafe {
        NtQueryVolumeInformationFile(
            handle,
            &mut iosb,
            &mut info as *mut _ as *mut c_void,
            core::mem::size_of::<FileRemoteProtocolInfo>() as u32,
            FILE_FS_REMOTE_PROTOCOL_INFORMATION,
        )
    };
    unsafe { CloseHandle(handle) };

    if status != 0 {
        return "remote_unknown".to_string();
    }

    // WNNC_NET_LANMAN = 0x00020000 (SMB/CIFS), WNNC_NET_9P = 0x00480000 (WSL 9p)
    const WNNC_NET_LANMAN: u32 = 0x0002_0000;
    const WNNC_NET_9P: u32 = 0x0048_0000;
    const WNNC_NET_NFS: u32 = 0x0042_0000;
    match info.protocol {
        WNNC_NET_LANMAN => format!(
            "SMB {}.{}.{}",
            info.protocol_major_version, info.protocol_minor_version, info.protocol_revision
        ),
        WNNC_NET_9P => format!(
            "9P {}.{}",
            info.protocol_major_version, info.protocol_minor_version
        ),
        WNNC_NET_NFS => format!(
            "NFS {}.{}",
            info.protocol_major_version, info.protocol_minor_version
        ),
        other => format!("remote_proto_0x{other:08x}"),
    }
}
