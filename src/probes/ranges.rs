//! Category B: Byte-Range & 64-bit Offset Mechanics (5 probes).

use std::time::Instant;

use crate::json::JsonValue;
use crate::probes::{Observed, ProbeContext, ProbeResult, Verdict};
use crate::sys::{LockApi, LockErrKind, LockMode, LockRange, OpenFlags, ShareMode};
use crate::transport::RpcError;

pub fn run_all(ctx: &mut ProbeContext<'_>) -> Vec<ProbeResult> {
    vec![
        probe_non_overlap(ctx),
        probe_partial_overlap(ctx),
        probe_high_offset_sqlite(ctx),
        probe_eof_zero_len(ctx),
        probe_middle_unlock_split(ctx),
    ]
}

fn b_err(id: &str, title: &str, api: &str, t0: Instant, msg: String) -> ProbeResult {
    ProbeResult {
        id: id.into(),
        category: "B".into(),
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

fn probe_non_overlap(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 6u8;
    let api_label = ctx.local_api.display_name().to_string();
    if let Err(e) = ctx.ws.init_slot(slot, &[0u8; 64]) {
        return b_err("range.non_overlap", "Non-Overlapping Byte-Range Isolation", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return b_err("range.non_overlap", "Non-Overlapping Byte-Range Isolation", &api_label, t0, e.to_string()),
    };
    if let Err(e) = holder.lock(ctx.local_api, LockMode::Exclusive, LockRange::new(0, 10), false) {
        return b_err("range.non_overlap", "Non-Overlapping Byte-Range Isolation", &api_label, t0, e.to_string());
    }
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return b_err("range.non_overlap", "Non-Overlapping Byte-Range Isolation", &api_label, t0, e.to_string()),
    };
    let res = ctx
        .rpc
        .lock(rfd, ctx.remote_api, LockMode::Exclusive, LockRange::new(10, 10), false);
    ctx.reset_peer();
    drop(holder);

    match res {
        Ok(()) => ProbeResult {
            id: "range.non_overlap".into(),
            category: "B".into(),
            title: "Non-Overlapping Byte-Range Isolation".into(),
            api: api_label,
            observed: Observed::Allowed,
            verdict: Verdict::Pass,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Disjoint ranges [0..10] and [10..20] coexisted cleanly.".into(),
            metrics: vec![],
        },
        Err(RpcError::RemoteSys(e)) if e.kind == LockErrKind::WouldBlock => ProbeResult {
            id: "range.non_overlap".into(),
            category: "B".into(),
            title: "Non-Overlapping Byte-Range Isolation".into(),
            api: api_label,
            observed: Observed::Blocked,
            verdict: Verdict::QuirkWarn,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: "Disjoint range [10..20] blocked by [0..10] (mount collapses byte-range locks to whole-file).".into(),
            metrics: vec![],
        },
        Err(e) => b_err("range.non_overlap", "Non-Overlapping Byte-Range Isolation", &api_label, t0, e.to_string()),
    }
}

fn probe_partial_overlap(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 7u8;
    let api_label = ctx.local_api.display_name().to_string();
    if let Err(e) = ctx.ws.init_slot(slot, &[0u8; 64]) {
        return b_err("range.partial_overlap", "Partial Overlap Rejection", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return b_err("range.partial_overlap", "Partial Overlap Rejection", &api_label, t0, e.to_string()),
    };
    if let Err(e) = holder.lock(ctx.local_api, LockMode::Exclusive, LockRange::new(0, 20), false) {
        return b_err("range.partial_overlap", "Partial Overlap Rejection", &api_label, t0, e.to_string());
    }
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return b_err("range.partial_overlap", "Partial Overlap Rejection", &api_label, t0, e.to_string()),
    };
    let res = ctx
        .rpc
        .lock(rfd, ctx.remote_api, LockMode::Exclusive, LockRange::new(10, 20), false);
    ctx.reset_peer();
    drop(holder);

    match res {
        Err(RpcError::RemoteSys(e)) if e.kind == LockErrKind::WouldBlock => ProbeResult {
            id: "range.partial_overlap".into(),
            category: "B".into(),
            title: "Partial Overlap Rejection".into(),
            api: api_label,
            observed: Observed::Blocked,
            verdict: Verdict::Pass,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: "Partially overlapping range [10..30] properly rejected against [0..20].".into(),
            metrics: vec![],
        },
        Ok(()) => ProbeResult {
            id: "range.partial_overlap".into(),
            category: "B".into(),
            title: "Partial Overlap Rejection".into(),
            api: api_label,
            observed: Observed::Allowed,
            verdict: Verdict::BrokenDangerous,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "CRITICAL: Overlapping byte range [10..30] acquired despite lock on [0..20].".into(),
            metrics: vec![],
        },
        Err(e) => b_err("range.partial_overlap", "Partial Overlap Rejection", &api_label, t0, e.to_string()),
    }
}

fn probe_high_offset_sqlite(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 8u8;
    let api_label = ctx.local_api.display_name().to_string();
    if let Err(e) = ctx.ws.init_slot(slot, b"sqlite-high-offset") {
        return b_err("range.high_offset_sqlite", "High-Offset 64-bit / SQLite 0x40000000", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return b_err("range.high_offset_sqlite", "High-Offset 64-bit / SQLite 0x40000000", &api_label, t0, e.to_string()),
    };

    // SQLite PENDING_BYTE (0x4000_0000) + SHARED_FIRST (0x4000_0002..+510) AND 64-bit >4GiB offset
    let sqlite_range = LockRange::new(0x4000_0000, 512);
    let hi64_range = LockRange::new(0x1_0000_0000, 16);

    let r1 = holder.lock(ctx.local_api, LockMode::Exclusive, sqlite_range, false);
    let r2 = holder.lock(ctx.local_api, LockMode::Exclusive, hi64_range, false);
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return b_err("range.high_offset_sqlite", "High-Offset 64-bit / SQLite 0x40000000", &api_label, t0, e.to_string()),
    };

    let sqlite_blocked = r1.is_ok()
        && matches!(
            ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Exclusive, sqlite_range, false),
            Err(RpcError::RemoteSys(ref e)) if e.kind == LockErrKind::WouldBlock
        );
    let hi64_blocked = r2.is_ok()
        && matches!(
            ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Exclusive, hi64_range, false),
            Err(RpcError::RemoteSys(ref e)) if e.kind == LockErrKind::WouldBlock
        );

    ctx.reset_peer();
    drop(holder);

    let (observed, verdict, summary) = match (sqlite_blocked, hi64_blocked) {
        (true, true) => (
            Observed::Blocked,
            Verdict::Pass,
            "Both SQLite 0x40000000 and >4GiB (0x100000000) byte-range locks enforced cleanly.".to_string(),
        ),
        (true, false) => (
            Observed::Blocked,
            Verdict::QuirkWarn,
            "SQLite 0x40000000 enforced, but >4GiB 64-bit offset failed (possible 32-bit off_t truncation).".to_string(),
        ),
        (false, _) => (
            Observed::Allowed,
            Verdict::BrokenDangerous,
            "CRITICAL: SQLite 0x40000000 high-offset byte-range lock NOT enforced beyond EOF!".to_string(),
        ),
    };

    ProbeResult {
        id: "range.high_offset_sqlite".into(),
        category: "B".into(),
        title: "High-Offset 64-bit / SQLite 0x40000000".into(),
        api: api_label,
        observed,
        verdict,
        latency_us: t0.elapsed().as_micros() as u64,
        raw_error: None,
        summary,
        metrics: vec![
            ("sqlite_0x40000000_enforced".into(), JsonValue::Bool(sqlite_blocked)),
            ("offset_4gib_enforced".into(), JsonValue::Bool(hi64_blocked)),
        ],
    }
}

fn probe_eof_zero_len(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 9u8;
    let api_label = ctx.local_api.display_name().to_string();
    if let Err(e) = ctx.ws.init_slot(slot, b"eof-lock") {
        return b_err("range.eof_zero_len", "EOF / Zero-Length Whole-File Range", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return b_err("range.eof_zero_len", "EOF / Zero-Length Whole-File Range", &api_label, t0, e.to_string()),
    };
    if let Err(e) = holder.lock(ctx.local_api, LockMode::Exclusive, LockRange::WHOLE_FILE, false) {
        return b_err("range.eof_zero_len", "EOF / Zero-Length Whole-File Range", &api_label, t0, e.to_string());
    }
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return b_err("range.eof_zero_len", "EOF / Zero-Length Whole-File Range", &api_label, t0, e.to_string()),
    };
    let far_range = LockRange::new(1_048_576, 64);
    let res = ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Exclusive, far_range, false);
    ctx.reset_peer();
    drop(holder);

    match res {
        Err(RpcError::RemoteSys(e)) if e.kind == LockErrKind::WouldBlock => ProbeResult {
            id: "range.eof_zero_len".into(),
            category: "B".into(),
            title: "EOF / Zero-Length Whole-File Range".into(),
            api: api_label,
            observed: Observed::Blocked,
            verdict: Verdict::Pass,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: "Whole-file [0..EOF] lock cleanly blocked remote acquisition at offset 1 MiB.".into(),
            metrics: vec![],
        },
        Ok(()) => ProbeResult {
            id: "range.eof_zero_len".into(),
            category: "B".into(),
            title: "EOF / Zero-Length Whole-File Range".into(),
            api: api_label,
            observed: Observed::Allowed,
            verdict: Verdict::BrokenDangerous,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "CRITICAL: [0..EOF] lock failed to cover offsets past current file size!".into(),
            metrics: vec![],
        },
        Err(e) => b_err("range.eof_zero_len", "EOF / Zero-Length Whole-File Range", &api_label, t0, e.to_string()),
    }
}

fn probe_middle_unlock_split(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 10u8;
    let api_label = ctx.local_api.display_name().to_string();
    if let Err(e) = ctx.ws.init_slot(slot, &[0u8; 128]) {
        return b_err("range.middle_unlock_split", "Middle-Range Unlock Splitting", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return b_err("range.middle_unlock_split", "Middle-Range Unlock Splitting", &api_label, t0, e.to_string()),
    };
    if let Err(e) = holder.lock(ctx.local_api, LockMode::Exclusive, LockRange::new(0, 100), false) {
        return b_err("range.middle_unlock_split", "Middle-Range Unlock Splitting", &api_label, t0, e.to_string());
    }

    let split_res = holder.unlock(ctx.local_api, LockRange::new(25, 50));
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return b_err("range.middle_unlock_split", "Middle-Range Unlock Splitting", &api_label, t0, e.to_string()),
    };

    match split_res {
        Ok(()) => {
            let left_blocked = matches!(
                ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Exclusive, LockRange::new(0, 25), false),
                Err(RpcError::RemoteSys(ref e)) if e.kind == LockErrKind::WouldBlock
            );
            let mid_allowed = ctx
                .rpc
                .lock(rfd, ctx.remote_api, LockMode::Exclusive, LockRange::new(25, 50), false)
                .is_ok();
            let right_blocked = matches!(
                ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Exclusive, LockRange::new(75, 25), false),
                Err(RpcError::RemoteSys(ref e)) if e.kind == LockErrKind::WouldBlock
            );
            ctx.reset_peer();
            drop(holder);

            if left_blocked && mid_allowed && right_blocked {
                ProbeResult {
                    id: "range.middle_unlock_split".into(),
                    category: "B".into(),
                    title: "Middle-Range Unlock Splitting".into(),
                    api: api_label,
                    observed: Observed::Split,
                    verdict: Verdict::Pass,
                    latency_us: t0.elapsed().as_micros() as u64,
                    raw_error: None,
                    summary: "Unlocking [25..75] cleanly split [0..100] into [0..25] + [75..100].".into(),
                    metrics: vec![],
                }
            } else {
                ProbeResult {
                    id: "range.middle_unlock_split".into(),
                    category: "B".into(),
                    title: "Middle-Range Unlock Splitting".into(),
                    api: api_label,
                    observed: Observed::NoSplit,
                    verdict: Verdict::QuirkWarn,
                    latency_us: t0.elapsed().as_micros() as u64,
                    raw_error: None,
                    summary: format!(
                        "Unexpected split state: left_blocked={left_blocked}, mid_allowed={mid_allowed}, right_blocked={right_blocked}."
                    ),
                    metrics: vec![],
                }
            }
        }
        Err(e) => {
            ctx.reset_peer();
            drop(holder);
            let is_win = ctx.local_api == LockApi::WinLockFileEx;
            ProbeResult {
                id: "range.middle_unlock_split".into(),
                category: "B".into(),
                title: "Middle-Range Unlock Splitting".into(),
                api: api_label,
                observed: Observed::NoSplit,
                verdict: if is_win { Verdict::SemanticInfo } else { Verdict::QuirkWarn },
                latency_us: t0.elapsed().as_micros() as u64,
                raw_error: Some(e.to_string()),
                summary: if is_win {
                    "Windows UnlockFileEx requires exact offset+length match (cannot split ranges; expected OS rule).".into()
                } else {
                    format!("POSIX unlock split rejected unexpectedly: {e}")
                },
                metrics: vec![],
            }
        }
    }
}
