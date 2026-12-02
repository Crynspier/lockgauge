//! Category D: Cross-API & Mandatory Lock Semantics (4 probes).

use std::time::Instant;

use crate::json::JsonValue;
use crate::probes::{Observed, ProbeContext, ProbeResult, Verdict};
use crate::sys::{self, LockApi, LockErrKind, LockMode, LockRange, OpenFlags, ShareMode};
use crate::transport::RpcError;

pub fn run_all(ctx: &mut ProbeContext<'_>) -> Vec<ProbeResult> {
    vec![
        probe_advisory_vs_mandatory_rw(ctx),
        probe_win_share_mode_vs_lockfileex(ctx),
        probe_flock_vs_posix(ctx),
        probe_posix_vs_ofd(ctx),
    ]
}

fn d_err(id: &str, title: &str, api: &str, t0: Instant, msg: String) -> ProbeResult {
    ProbeResult {
        id: id.into(),
        category: "D".into(),
        title: title.into(),
        api: api.into(),
        observed: Observed::Error,
        verdict: Verdict::QuirkWarn,
        latency_us: t0.elapsed().as_micros() as u64,
        raw_error: Some(msg.clone()),
        summary: format!("Probe error: {msg}"),
        metrics: vec![],
    }
}

fn probe_advisory_vs_mandatory_rw(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 18u8;
    let api_label = ctx.local_api.display_name().to_string();
    if let Err(e) = ctx.ws.init_slot(slot, b"0123456789abcdef0123456789abcdef") {
        return d_err("interop.advisory_vs_mandatory_rw", "Advisory vs Mandatory Read/Write", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return d_err("interop.advisory_vs_mandatory_rw", "Advisory vs Mandatory Read/Write", &api_label, t0, e.to_string()),
    };
    let range = LockRange::new(0, 32);
    if let Err(e) = holder.lock(ctx.local_api, LockMode::Exclusive, range, false) {
        return d_err("interop.advisory_vs_mandatory_rw", "Advisory vs Mandatory Read/Write", &api_label, t0, e.to_string());
    }
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return d_err("interop.advisory_vs_mandatory_rw", "Advisory vs Mandatory Read/Write", &api_label, t0, e.to_string()),
    };
    let read_res = ctx.rpc.read_at(rfd, 0, 16);
    let write_res = ctx.rpc.write_at(rfd, 0, b"XXXX", false);
    ctx.reset_peer();
    drop(holder);

    let read_blocked = matches!(read_res, Err(RpcError::RemoteSys(_)));
    let write_blocked = matches!(write_res, Err(RpcError::RemoteSys(_)));

    let (observed, summary) = match (read_blocked, write_blocked) {
        (true, true) => (
            Observed::Blocked,
            "MANDATORY locking: unlocked peer was blocked from both read() and write().".to_string(),
        ),
        (false, true) => (
            Observed::Blocked,
            "SEMI-MANDATORY locking: unlocked read() allowed, write() blocked.".to_string(),
        ),
        (false, false) => (
            Observed::Allowed,
            "ADVISORY locking: unlocked peer can read() and write() (standard POSIX; all writers must cooperate).".to_string(),
        ),
        (true, false) => (
            Observed::Blocked,
            "Unusual asymmetric mandatory lock: read() blocked, write() allowed.".to_string(),
        ),
    };

    ProbeResult {
        id: "interop.advisory_vs_mandatory_rw".into(),
        category: "D".into(),
        title: "Advisory vs Mandatory Read/Write".into(),
        api: api_label,
        observed,
        verdict: Verdict::SemanticInfo,
        latency_us: t0.elapsed().as_micros() as u64,
        raw_error: None,
        summary,
        metrics: vec![
            ("read_blocked".into(), JsonValue::Bool(read_blocked)),
            ("write_blocked".into(), JsonValue::Bool(write_blocked)),
        ],
    }
}

fn probe_win_share_mode_vs_lockfileex(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    if cfg!(not(windows)) {
        return ProbeResult {
            id: "interop.win_share_mode_vs_lockfileex".into(),
            category: "D".into(),
            title: "Windows Share-Mode vs LockFileEx Separation".into(),
            api: "CreateFileW".into(),
            observed: Observed::Unsupported,
            verdict: Verdict::SemanticInfo,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Windows-specific probe (Unix does not enforce open-time share modes).".into(),
            metrics: vec![],
        };
    }

    let slot = 19u8;
    if let Err(e) = ctx.ws.init_slot(slot, b"win-share-mode") {
        return d_err("interop.win_share_mode_vs_lockfileex", "Windows Share-Mode vs LockFileEx Separation", "CreateFileW", t0, e.to_string());
    }
    let mut exclusive_share_flags = OpenFlags::read_write_create();
    exclusive_share_flags.share = ShareMode::NONE;
    let holder = match ctx.ws.open_slot(slot, exclusive_share_flags) {
        Ok(f) => f,
        Err(e) => return d_err("interop.win_share_mode_vs_lockfileex", "Windows Share-Mode vs LockFileEx Separation", "CreateFileW", t0, e.to_string()),
    };

    let open_res = ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None);
    ctx.reset_peer();
    drop(holder);

    let peer_is_windows = ctx.peer_info.os == "windows";
    match open_res {
        Err(RpcError::RemoteSys(e)) if e.kind == LockErrKind::SharingViolation => ProbeResult {
            id: "interop.win_share_mode_vs_lockfileex".into(),
            category: "D".into(),
            title: "Windows Share-Mode vs LockFileEx Separation".into(),
            api: "CreateFileW(dwShareMode=0)".into(),
            observed: Observed::Blocked,
            verdict: Verdict::Pass,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: "dwShareMode=0 cleanly produced ERROR_SHARING_VIOLATION (32), distinct from LockFileEx ERROR_LOCK_VIOLATION (33).".into(),
            metrics: vec![("raw_win_err".into(), JsonValue::Int(e.raw_code as i64))],
        },
        Err(RpcError::RemoteSys(e))
            if !peer_is_windows
                && matches!(e.kind, LockErrKind::AccessDenied | LockErrKind::WouldBlock) =>
        {
            ProbeResult {
                id: "interop.win_share_mode_vs_lockfileex".into(),
                category: "D".into(),
                title: "Windows Share-Mode vs LockFileEx Separation".into(),
                api: "CreateFileW(dwShareMode=0)".into(),
                observed: Observed::Blocked,
                verdict: Verdict::Pass,
                latency_us: t0.elapsed().as_micros() as u64,
                raw_error: Some(e.to_string()),
                summary: format!(
                    "Windows dwShareMode=0 blocked non-Windows peer ({}) cleanly across the mount boundary.",
                    e.kind.as_str()
                ),
                metrics: vec![("raw_peer_err".into(), JsonValue::Int(e.raw_code as i64))],
            }
        }
        Ok(_) => ProbeResult {
            id: "interop.win_share_mode_vs_lockfileex".into(),
            category: "D".into(),
            title: "Windows Share-Mode vs LockFileEx Separation".into(),
            api: "CreateFileW(dwShareMode=0)".into(),
            observed: Observed::Allowed,
            verdict: Verdict::QuirkWarn,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Peer opened file despite dwShareMode=0 (mount ignores Windows share modes).".into(),
            metrics: vec![],
        },
        Err(e) => d_err("interop.win_share_mode_vs_lockfileex", "Windows Share-Mode vs LockFileEx Separation", "CreateFileW", t0, e.to_string()),
    }
}

fn probe_flock_vs_posix(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let local_apis = sys::supported_lock_apis();
    if !local_apis.contains(&LockApi::Flock) || !ctx.peer_info.apis.contains(&LockApi::PosixFcntl) {
        return ProbeResult {
            id: "interop.flock_vs_posix".into(),
            category: "D".into(),
            title: "flock(2) <-> fcntl(POSIX) Interop".into(),
            api: "flock<->fcntl".into(),
            observed: Observed::Unsupported,
            verdict: Verdict::SemanticInfo,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Requires Unix peers supporting both flock(2) and fcntl(F_SETLK).".into(),
            metrics: vec![],
        };
    }

    let slot = 20u8;
    if let Err(e) = ctx.ws.init_slot(slot, b"flock-vs-posix") {
        return d_err("interop.flock_vs_posix", "flock(2) <-> fcntl(POSIX) Interop", "flock<->fcntl", t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return d_err("interop.flock_vs_posix", "flock(2) <-> fcntl(POSIX) Interop", "flock<->fcntl", t0, e.to_string()),
    };
    if let Err(e) = holder.lock(LockApi::Flock, LockMode::Exclusive, LockRange::WHOLE_FILE, false) {
        return d_err("interop.flock_vs_posix", "flock(2) <-> fcntl(POSIX) Interop", "flock<->fcntl", t0, e.to_string());
    }
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return d_err("interop.flock_vs_posix", "flock(2) <-> fcntl(POSIX) Interop", "flock<->fcntl", t0, e.to_string()),
    };
    let res = ctx.rpc.lock(rfd, LockApi::PosixFcntl, LockMode::Exclusive, LockRange::WHOLE_FILE, false);
    ctx.reset_peer();
    drop(holder);

    match res {
        Err(RpcError::RemoteSys(e)) if e.kind == LockErrKind::WouldBlock => ProbeResult {
            id: "interop.flock_vs_posix".into(),
            category: "D".into(),
            title: "flock(2) <-> fcntl(POSIX) Interop".into(),
            api: "flock<->fcntl".into(),
            observed: Observed::Blocked,
            verdict: Verdict::SemanticInfo,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "UNIFIED: flock(2) blocked fcntl(F_SETLK) on this mount (common on NFS/some macOS mounts).".into(),
            metrics: vec![("unified".into(), JsonValue::Bool(true))],
        },
        Ok(()) => ProbeResult {
            id: "interop.flock_vs_posix".into(),
            category: "D".into(),
            title: "flock(2) <-> fcntl(POSIX) Interop".into(),
            api: "flock<->fcntl".into(),
            observed: Observed::Allowed,
            verdict: Verdict::SemanticInfo,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "SEPARATE: flock(2) and fcntl(F_SETLK) do NOT see each other (standard Linux/macOS local VFS).".into(),
            metrics: vec![("unified".into(), JsonValue::Bool(false))],
        },
        Err(e) => d_err("interop.flock_vs_posix", "flock(2) <-> fcntl(POSIX) Interop", "flock<->fcntl", t0, e.to_string()),
    }
}

fn probe_posix_vs_ofd(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let local_apis = sys::supported_lock_apis();
    if !local_apis.contains(&LockApi::OfdFcntl) || !ctx.peer_info.apis.contains(&LockApi::OfdFcntl) {
        return ProbeResult {
            id: "interop.posix_vs_ofd".into(),
            category: "D".into(),
            title: "fcntl(POSIX) <-> fcntl(OFD) Interop".into(),
            api: "fcntl<->ofd".into(),
            observed: Observed::Unsupported,
            verdict: Verdict::SemanticInfo,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Linux F_OFD_SETLK not supported on this OS.".into(),
            metrics: vec![],
        };
    }

    let slot = 21u8;
    if let Err(e) = ctx.ws.init_slot(slot, b"posix-vs-ofd") {
        return d_err("interop.posix_vs_ofd", "fcntl(POSIX) <-> fcntl(OFD) Interop", "fcntl<->ofd", t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return d_err("interop.posix_vs_ofd", "fcntl(POSIX) <-> fcntl(OFD) Interop", "fcntl<->ofd", t0, e.to_string()),
    };
    let range = LockRange::new(0, 16);
    if let Err(e) = holder.lock(LockApi::PosixFcntl, LockMode::Exclusive, range, false) {
        return d_err("interop.posix_vs_ofd", "fcntl(POSIX) <-> fcntl(OFD) Interop", "fcntl<->ofd", t0, e.to_string());
    }
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return d_err("interop.posix_vs_ofd", "fcntl(POSIX) <-> fcntl(OFD) Interop", "fcntl<->ofd", t0, e.to_string()),
    };
    let res = ctx.rpc.lock(rfd, LockApi::OfdFcntl, LockMode::Exclusive, range, false);
    ctx.reset_peer();
    drop(holder);

    match res {
        Err(RpcError::RemoteSys(e)) if e.kind == LockErrKind::WouldBlock => ProbeResult {
            id: "interop.posix_vs_ofd".into(),
            category: "D".into(),
            title: "fcntl(POSIX) <-> fcntl(OFD) Interop".into(),
            api: "fcntl<->ofd".into(),
            observed: Observed::Blocked,
            verdict: Verdict::Pass,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "POSIX fcntl and Linux OFD locks properly conflict with each other.".into(),
            metrics: vec![],
        },
        Ok(()) => ProbeResult {
            id: "interop.posix_vs_ofd".into(),
            category: "D".into(),
            title: "fcntl(POSIX) <-> fcntl(OFD) Interop".into(),
            api: "fcntl<->ofd".into(),
            observed: Observed::Allowed,
            verdict: Verdict::BrokenDangerous,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "CRITICAL: Linux OFD lock ignored POSIX fcntl lock!".into(),
            metrics: vec![],
        },
        Err(e) => d_err("interop.posix_vs_ofd", "fcntl(POSIX) <-> fcntl(OFD) Interop", "fcntl<->ofd", t0, e.to_string()),
    }
}
