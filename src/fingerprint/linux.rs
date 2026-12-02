//! Linux environment fingerprinting (`/proc/self/mountinfo`, `/proc/version`, container hints).

use std::fs;
use std::path::Path;

use super::{EnvFingerprint, filter_lock_relevant_options};

pub fn collect(dir: &Path) -> EnvFingerprint {
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let proc_version = fs::read_to_string("/proc/version").unwrap_or_default();
    let virt_hint = detect_virtualization(&proc_version);

    let canonical = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let (fs_type, opts) = parse_mountinfo(&canonical);
    let protocol_dialect = infer_dialect(&fs_type, &opts);

    EnvFingerprint {
        os: "linux".to_string(),
        os_version: format!("Linux {kernel_release}"),
        kernel_release,
        arch: std::env::consts::ARCH.to_string(),
        fs_type,
        protocol_dialect,
        virtualization_hint: virt_hint,
        lock_relevant_options: opts,
        supported_apis: Vec::new(),
        redacted: true,
        local_target_path: None,
    }
}

fn detect_virtualization(proc_version: &str) -> String {
    let lower = proc_version.to_ascii_lowercase();
    if lower.contains("wsl2") || lower.contains("microsoft") {
        return "wsl2".to_string();
    }
    if Path::new("/.dockerenv").exists() {
        return "docker".to_string();
    }
    if Path::new("/run/.containerenv").exists() {
        return "podman".to_string();
    }
    if let Ok(cg) = fs::read_to_string("/proc/1/cgroup") {
        if cg.contains("kubepods") {
            return "kubernetes".to_string();
        }
        if cg.contains("docker") || cg.contains("containerd") {
            return "container".to_string();
        }
    }
    "native".to_string()
}

fn parse_mountinfo(target: &Path) -> (String, Vec<String>) {
    let Ok(content) = fs::read_to_string("/proc/self/mountinfo") else {
        return ("unknown".to_string(), Vec::new());
    };
    let target_str = target.to_string_lossy();
    let mut best_len = 0usize;
    let mut best_fs = "unknown".to_string();
    let mut best_opts: Vec<String> = Vec::new();

    for line in content.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let lfields: Vec<&str> = left.split_whitespace().collect();
        let rfields: Vec<&str> = right.split_whitespace().collect();
        if lfields.len() < 6 || rfields.len() < 3 {
            continue;
        }
        let mount_point = lfields[4].replace("\\040", " ");
        let matches_prefix = if mount_point == "/" {
            target_str.starts_with('/')
        } else {
            target_str == mount_point
                || target_str
                    .strip_prefix(&mount_point)
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        if matches_prefix && mount_point.len() >= best_len {
            best_len = mount_point.len();
            best_fs = rfields[0].to_string();
            let all_opts = lfields[5].split(',').chain(rfields[2].split(','));
            best_opts = filter_lock_relevant_options(all_opts);
        }
    }

    (best_fs, best_opts)
}

fn infer_dialect(fs_type: &str, opts: &[String]) -> String {
    if let Some(vers) = opts.iter().find(|o| o.to_ascii_lowercase().starts_with("vers=")) {
        return format!("{fs_type} ({vers})");
    }
    format!("linux_{fs_type}")
}
