//! Deep, privacy-redacted environment & mount-option fingerprinting across Linux, macOS, and Windows.

use std::path::Path;

use crate::json::JsonValue;
use crate::sys::{LockApi, supported_lock_apis};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[derive(Clone, Debug)]
pub struct EnvFingerprint {
    pub os: String,
    pub os_version: String,
    pub kernel_release: String,
    pub arch: String,
    pub fs_type: String,
    pub protocol_dialect: String,
    pub virtualization_hint: String,
    pub lock_relevant_options: Vec<String>,
    pub supported_apis: Vec<String>,
    pub redacted: bool,
    pub local_target_path: Option<String>,
}

impl EnvFingerprint {
    pub fn collect(dir: &Path, include_local_meta: bool) -> Self {
        #[cfg(windows)]
        let mut fp = windows::collect(dir);
        #[cfg(target_os = "linux")]
        let mut fp = linux::collect(dir);
        #[cfg(target_os = "macos")]
        let mut fp = macos::collect(dir);

        fp.supported_apis = supported_lock_apis()
            .into_iter()
            .map(|a| a.as_str().to_string())
            .collect();
        fp.redacted = !include_local_meta;
        if include_local_meta {
            fp.local_target_path = Some(dir.display().to_string());
        } else {
            fp.local_target_path = None;
        }
        fp
    }

    pub fn is_network_or_vm_fs(&self) -> bool {
        let f = self.fs_type.to_ascii_lowercase();
        let d = self.protocol_dialect.to_ascii_lowercase();
        f.contains("nfs")
            || f.contains("cifs")
            || f.contains("smb")
            || f.contains("9p")
            || f.contains("virtiofs")
            || f.contains("fuse")
            || f.contains("sshfs")
            || f.contains("drvfs")
            || f.contains("ceph")
            || d.contains("smb")
            || d.contains("nfs")
            || d.contains("remote")
    }

    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("os", JsonValue::str_val(&self.os)),
            ("os_version", JsonValue::str_val(&self.os_version)),
            ("kernel_release", JsonValue::str_val(&self.kernel_release)),
            ("arch", JsonValue::str_val(&self.arch)),
            ("fs_type", JsonValue::str_val(&self.fs_type)),
            ("protocol_dialect", JsonValue::str_val(&self.protocol_dialect)),
            ("virtualization_hint", JsonValue::str_val(&self.virtualization_hint)),
            (
                "lock_relevant_options",
                JsonValue::Array(
                    self.lock_relevant_options
                        .iter()
                        .map(JsonValue::str_val)
                        .collect(),
                ),
            ),
            (
                "supported_apis",
                JsonValue::Array(
                    self.supported_apis
                        .iter()
                        .map(JsonValue::str_val)
                        .collect(),
                ),
            ),
            ("redacted", JsonValue::Bool(self.redacted)),
        ];
        if let Some(ref p) = self.local_target_path {
            fields.push(("local_target_path", JsonValue::str_val(p)));
        }
        JsonValue::obj(fields)
    }
}

/// Strict allowlist for mount options so credentials, usernames, IP addresses, or UNC shares
/// can NEVER leak into exported JSON reports.
pub fn filter_lock_relevant_options<'a>(opts: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out = Vec::new();
    for raw in opts {
        let opt = raw.trim();
        let lower = opt.to_ascii_lowercase();
        let allowed = matches!(
            lower.as_str(),
            "nolock"
                | "lock"
                | "nobrl"
                | "brl"
                | "ac"
                | "noac"
                | "sync"
                | "async"
                | "mand"
                | "nomand"
                | "ro"
                | "rw"
                | "noatime"
                | "relatime"
                | "posix"
                | "noposix"
                | "mfsymlinks"
                | "directio"
        ) || lower.starts_with("local_lock=")
            || lower.starts_with("cache=")
            || lower.starts_with("actimeo=")
            || lower.starts_with("acregmin=")
            || lower.starts_with("acdirmin=")
            || lower.starts_with("vers=")
            || lower.starts_with("sec=")
            || lower.starts_with("lookupcache=")
            || lower.starts_with("trans=");
        if allowed && !out.iter().any(|x| x == opt) {
            out.push(opt.to_string());
        }
    }
    out
}

#[allow(dead_code)]
fn _keep_api_import(_: LockApi) {}
