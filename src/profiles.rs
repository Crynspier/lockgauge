//! Actionable Workload Compatibility Profiles (6 real-world storage engines & tools)
//! plus mount-specific remediation hints.

use crate::fingerprint::EnvFingerprint;
use crate::json::JsonValue;
use crate::probes::{Observed, ProbeResult, Verdict};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProfileStatus {
    Safe,
    Degraded,
    Unsafe,
}

impl ProfileStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ProfileStatus::Safe => "SAFE",
            ProfileStatus::Degraded => "DEGRADED",
            ProfileStatus::Unsafe => "UNSAFE",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProfileEvaluation {
    pub id: String,
    pub name: String,
    pub status: ProfileStatus,
    pub summary: String,
    pub failing_probes: Vec<String>,
    pub warning_probes: Vec<String>,
}

impl ProfileEvaluation {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("id", JsonValue::str_val(&self.id)),
            ("name", JsonValue::str_val(&self.name)),
            ("status", JsonValue::str_val(self.status.as_str())),
            ("summary", JsonValue::str_val(&self.summary)),
            (
                "failing_probes",
                JsonValue::Array(self.failing_probes.iter().map(JsonValue::str_val).collect()),
            ),
            (
                "warning_probes",
                JsonValue::Array(self.warning_probes.iter().map(JsonValue::str_val).collect()),
            ),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct RemediationHint {
    pub severity: String,
    pub trigger: String,
    pub recommendation: String,
}

impl RemediationHint {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("severity", JsonValue::str_val(&self.severity)),
            ("trigger", JsonValue::str_val(&self.trigger)),
            ("recommendation", JsonValue::str_val(&self.recommendation)),
        ])
    }
}

pub const ALL_PROFILE_IDS: &[&str] = &[
    "sqlite-rollback",
    "sqlite-wal",
    "flock-daemon",
    "lmdb-bolt",
    "git-atomic",
    "multithread-service",
];

pub fn evaluate_all_profiles(
    fp: &EnvFingerprint,
    probes: &[ProbeResult],
    cross_boundary: bool,
) -> Vec<ProfileEvaluation> {
    vec![
        eval_sqlite_rollback(fp, probes, cross_boundary),
        eval_sqlite_wal(fp, probes, cross_boundary),
        eval_flock_daemon(probes),
        eval_lmdb_bolt(fp, probes, cross_boundary),
        eval_git_atomic(probes),
        eval_multithread_service(probes),
    ]
}

fn find<'a>(probes: &'a [ProbeResult], id: &str) -> Option<&'a ProbeResult> {
    probes.iter().find(|p| p.id == id)
}

fn is_broken(p: Option<&ProbeResult>) -> bool {
    matches!(p.map(|r| r.verdict), Some(Verdict::BrokenDangerous))
}

fn is_warn(p: Option<&ProbeResult>) -> bool {
    matches!(p.map(|r| r.verdict), Some(Verdict::QuirkWarn))
}

fn eval_sqlite_rollback(
    fp: &EnvFingerprint,
    probes: &[ProbeResult],
    cross_boundary: bool,
) -> ProfileEvaluation {
    let required = [
        "core.ex_vs_ex",
        "core.sh_vs_sh",
        "core.sh_vs_ex",
        "range.non_overlap",
        "range.partial_overlap",
        "range.high_offset_sqlite",
        "coherence.lock_handoff_data",
        "cross.stress_lost_update",
    ];
    let mut failing = Vec::new();
    let mut warning = Vec::new();

    for id in required {
        let p = find(probes, id);
        if is_broken(p) {
            failing.push(id.to_string());
        } else if is_warn(p) {
            warning.push(id.to_string());
        }
    }
    if let Some(crash) = find(probes, "lifecycle.hard_crash_release") {
        if crash.verdict == Verdict::BrokenDangerous {
            failing.push(crash.id.clone());
        } else if crash.verdict == Verdict::QuirkWarn {
            warning.push(crash.id.clone());
        }
    }
    if cross_boundary && is_broken(find(probes, "cross.bidir_api_matrix")) {
        failing.push("cross.bidir_api_matrix".to_string());
    }

    let (status, summary) = if !failing.is_empty() {
        (
            ProfileStatus::Unsafe,
            format!(
                "UNSAFE for SQLite rollback-journal mode: critical failures in {}.",
                failing.join(", ")
            ),
        )
    } else if !warning.is_empty() || fp.is_network_or_vm_fs() {
        (
            ProfileStatus::Degraded,
            "Works for single-writer or cautious use, but mount quirks/network caching require strict busy_timeout & synchronous=FULL.".to_string(),
        )
    } else {
        (
            ProfileStatus::Safe,
            "All SQLite rollback-journal byte-range, high-offset (0x40000000), crash-release, and coherence guarantees verified.".to_string(),
        )
    };

    ProfileEvaluation {
        id: "sqlite-rollback".into(),
        name: "SQLite (Rollback Journal)".into(),
        status,
        summary,
        failing_probes: failing,
        warning_probes: warning,
    }
}

fn eval_sqlite_wal(
    fp: &EnvFingerprint,
    probes: &[ProbeResult],
    cross_boundary: bool,
) -> ProfileEvaluation {
    let rb = eval_sqlite_rollback(fp, probes, cross_boundary);
    let mut failing = rb.failing_probes;
    let mut warning = rb.warning_probes;

    let mmap = find(probes, "coherence.shared_mmap_visibility");
    if is_broken(mmap) || matches!(mmap.map(|m| m.observed), Some(Observed::Unsupported | Observed::Stale)) {
        failing.push("coherence.shared_mmap_visibility".to_string());
    } else if is_warn(mmap) {
        warning.push("coherence.shared_mmap_visibility".to_string());
    }

    // SQLite WAL -shm requires kernel-coherent local shared memory on a single host!
    if (cross_boundary || fp.is_network_or_vm_fs())
        && !failing.contains(&"coherence.shared_mmap_visibility".to_string())
    {
        failing.push("boundary.shared_memory_required".to_string());
    }

    let (status, summary) = if !failing.is_empty() {
        (
            ProfileStatus::Unsafe,
            "UNSAFE for SQLite WAL mode: requires kernel-coherent local shared mmap (-shm) + byte-range locks on a single host.".to_string(),
        )
    } else if !warning.is_empty() {
        (
            ProfileStatus::Degraded,
            "SQLite WAL mostly supported, but non-critical quirks were detected.".to_string(),
        )
    } else {
        (
            ProfileStatus::Safe,
            "Safe for multi-process SQLite WAL mode (shared mmap + byte-range locks + coherence verified).".to_string(),
        )
    };

    ProfileEvaluation {
        id: "sqlite-wal".into(),
        name: "SQLite (WAL Mode)".into(),
        status,
        summary,
        failing_probes: failing,
        warning_probes: warning,
    }
}

fn eval_flock_daemon(probes: &[ProbeResult]) -> ProfileEvaluation {
    let mut failing = Vec::new();
    let mut warning = Vec::new();

    for id in ["core.ex_vs_ex", "core.sh_vs_ex", "lifecycle.hard_crash_release"] {
        let p = find(probes, id);
        if is_broken(p) {
            failing.push(id.to_string());
        } else if is_warn(p) {
            warning.push(id.to_string());
        }
    }

    let (status, summary) = if !failing.is_empty() {
        (
            ProfileStatus::Unsafe,
            format!("UNSAFE for lockfile daemons (Cargo/npm/systemd): failed {}.", failing.join(", ")),
        )
    } else if !warning.is_empty() {
        (
            ProfileStatus::Degraded,
            "Usable for lockfile daemons; avoid unlinking lockfiles while held (or verify inode equality after locking).".to_string(),
        )
    } else {
        (
            ProfileStatus::Safe,
            "Safe for flock/LockFileEx daemon & package-manager lockfiles.".to_string(),
        )
    };

    ProfileEvaluation {
        id: "flock-daemon".into(),
        name: "Daemon / Cargo / npm Lockfiles".into(),
        status,
        summary,
        failing_probes: failing,
        warning_probes: warning,
    }
}

fn eval_lmdb_bolt(
    fp: &EnvFingerprint,
    probes: &[ProbeResult],
    cross_boundary: bool,
) -> ProfileEvaluation {
    let mut failing = Vec::new();
    let mut warning = Vec::new();
    for id in [
        "core.ex_vs_ex",
        "coherence.lock_handoff_data",
        "coherence.shared_mmap_visibility",
        "lifecycle.hard_crash_release",
    ] {
        let p = find(probes, id);
        if is_broken(p) {
            failing.push(id.to_string());
        } else if is_warn(p) {
            warning.push(id.to_string());
        }
    }
    if cross_boundary || fp.is_network_or_vm_fs() {
        failing.push("boundary.local_mmap_required".to_string());
    }

    let (status, summary) = if !failing.is_empty() {
        (
            ProfileStatus::Unsafe,
            "UNSAFE for LMDB / BoltDB / redb: embedded mmap KV stores require local coherent mmap and reliable exclusive locking.".to_string(),
        )
    } else if !warning.is_empty() {
        (
            ProfileStatus::Degraded,
            "Embedded mmap KV store usable with caveats (check warning probes).".to_string(),
        )
    } else {
        (
            ProfileStatus::Safe,
            "Safe for LMDB / BoltDB / redb (exclusion, shared mmap, and data coherence verified).".to_string(),
        )
    };

    ProfileEvaluation {
        id: "lmdb-bolt".into(),
        name: "LMDB / BoltDB / redb".into(),
        status,
        summary,
        failing_probes: failing,
        warning_probes: warning,
    }
}

fn eval_git_atomic(probes: &[ProbeResult]) -> ProfileEvaluation {
    let mut failing = Vec::new();
    let mut warning = Vec::new();
    for id in ["coherence.atomic_o_excl_and_rename", "coherence.lock_handoff_data"] {
        let p = find(probes, id);
        if is_broken(p) {
            failing.push(id.to_string());
        } else if is_warn(p) {
            warning.push(id.to_string());
        }
    }

    let (status, summary) = if !failing.is_empty() {
        (
            ProfileStatus::Unsafe,
            "UNSAFE for Git / O_CREAT|O_EXCL atomic lockfiles (lock creation or rename atomicity failed).".to_string(),
        )
    } else if !warning.is_empty() {
        (
            ProfileStatus::Degraded,
            "O_CREAT|O_EXCL works, but rename or write-back coherence showed quirks.".to_string(),
        )
    } else {
        (
            ProfileStatus::Safe,
            "Safe for Git and atomic O_CREAT|O_EXCL + rename() lockfile protocols.".to_string(),
        )
    };

    ProfileEvaluation {
        id: "git-atomic".into(),
        name: "Git / Atomic Lockfiles".into(),
        status,
        summary,
        failing_probes: failing,
        warning_probes: warning,
    }
}

fn eval_multithread_service(probes: &[ProbeResult]) -> ProfileEvaluation {
    let mut failing = Vec::new();
    let mut warning = Vec::new();

    if let Some(c) = find(probes, "lifecycle.close_any_fd") {
        if c.observed == Observed::Released {
            warning.push(c.id.clone());
        } else if c.verdict == Verdict::BrokenDangerous {
            failing.push(c.id.clone());
        }
    }
    if let Some(t) = find(probes, "lifecycle.same_process_threads")
        && t.observed == Observed::Allowed
    {
        warning.push(t.id.clone());
    }

    let (status, summary) = if !failing.is_empty() {
        (
            ProfileStatus::Unsafe,
            "UNSAFE for multi-threaded services: lock isolation broke unexpectedly.".to_string(),
        )
    } else if !warning.is_empty() {
        (
            ProfileStatus::Degraded,
            "Primary API is process-scoped POSIX fcntl (close-any-FD releases locks & threads share locks); use F_OFD_SETLK (Linux), flock(2), or an in-process Mutex.".to_string(),
        )
    } else {
        (
            ProfileStatus::Safe,
            "Primary lock API is handle/OFD-scoped: threads are isolated and closing unrelated handles does not drop locks.".to_string(),
        )
    };

    ProfileEvaluation {
        id: "multithread-service".into(),
        name: "Multi-Threaded In-Process Services".into(),
        status,
        summary,
        failing_probes: failing,
        warning_probes: warning,
    }
}

pub fn generate_remediations(
    fp: &EnvFingerprint,
    probes: &[ProbeResult],
    av_hits: u64,
) -> Vec<RemediationHint> {
    let mut hints = Vec::new();
    let fs_lower = fp.fs_type.to_ascii_lowercase();

    if fp.lock_relevant_options.iter().any(|o| o.eq_ignore_ascii_case("nolock") || o.starts_with("local_lock=")) {
        hints.push(RemediationHint {
            severity: "CRITICAL".into(),
            trigger: format!("Mount options include {:?}", fp.lock_relevant_options),
            recommendation: "Remove `nolock` / `local_lock=all` from NFS mount options and use NFSv4.2 or enable rpc.statd/lockd.".into(),
        });
    }
    if fp.lock_relevant_options.iter().any(|o| o.eq_ignore_ascii_case("nobrl")) {
        hints.push(RemediationHint {
            severity: "CRITICAL".into(),
            trigger: "CIFS/SMB mounted with `nobrl`".into(),
            recommendation: "Remove `nobrl` from mount options so SMB byte-range locks are sent to the server.".into(),
        });
    }
    if fs_lower.contains("9p") || fp.virtualization_hint == "wsl2_unc" {
        hints.push(RemediationHint {
            severity: "WARNING".into(),
            trigger: format!("9p / WSL cross-OS filesystem ({})", fp.fs_type),
            recommendation: "Do not place SQLite/LMDB databases on `/mnt/c` or `\\\\wsl$` if accessed across Windows & WSL2; store DB files on native ext4 (`~/`) or native NTFS.".into(),
        });
    }
    if is_broken(find(probes, "core.ex_vs_ex")) {
        hints.push(RemediationHint {
            severity: "CRITICAL".into(),
            trigger: "core.ex_vs_ex failed (silent no-op lock)".into(),
            recommendation: "Never run embedded databases or lockfile daemons on this mount. Switch to a lock-capable volume or coordinate externally (Redis/etcd/Postgres advisory locks).".into(),
        });
    }
    if is_broken(find(probes, "coherence.lock_handoff_data")) || is_warn(find(probes, "coherence.lock_handoff_data")) {
        hints.push(RemediationHint {
            severity: "WARNING".into(),
            trigger: "coherence.lock_handoff_data stale read detected".into(),
            recommendation: "Always call fsync() before unlocking on network/FUSE mounts, or mount with strict cache coherence (`cache=strict` / `noac`).".into(),
        });
    }
    if let Some(c) = find(probes, "lifecycle.close_any_fd")
        && c.observed == Observed::Released
    {
        hints.push(RemediationHint {
            severity: "INFO".into(),
            trigger: "POSIX fcntl close-any-FD release".into(),
            recommendation: "In multi-threaded/multi-FD services on Linux, prefer `fcntl(F_OFD_SETLK)` or `flock(2)`, or centralize all opens/closes behind a descriptor table.".into(),
        });
    }
    if let Some(u) = find(probes, "lifecycle.unlink_while_locked")
        && u.observed == Observed::Allowed
    {
        hints.push(RemediationHint {
            severity: "INFO".into(),
            trigger: "Unlink-while-locked split-brain possible".into(),
            recommendation: "Never unlink() a lockfile during unlock; leave it on disk or verify file ID / inode equality after acquiring the lock.".into(),
        });
    }
    if av_hits > 0 {
        hints.push(RemediationHint {
            severity: "WARNING".into(),
            trigger: format!("External file scanner interfered {av_hits} time(s) with ERROR_SHARING_VIOLATION"),
            recommendation: "Exclude database/lock directories from real-time antivirus scanning (e.g., Windows Defender) and Windows Search Indexing.".into(),
        });
    }

    hints
}
