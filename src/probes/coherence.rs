//! Category E: Lock-Protected Data Coherence, Atomic Lockfiles & Shared Mmap (3 probes).

use std::time::Instant;

use crate::json::JsonValue;
use crate::probes::{Observed, ProbeContext, ProbeResult, Verdict};
use crate::sys::{LockErrKind, LockMode, LockRange, OpenFlags, ShareMode, SharedMmap};
use crate::transport::RpcError;

pub fn run_all(ctx: &mut ProbeContext<'_>) -> Vec<ProbeResult> {
    vec![
        probe_lock_handoff_cache_coherence(ctx),
        probe_atomic_o_excl_and_rename(ctx),
        probe_shared_mmap_visibility(ctx),
    ]
}

fn e_err(id: &str, title: &str, api: &str, t0: Instant, msg: String) -> ProbeResult {
    ProbeResult {
        id: id.into(),
        category: "E".into(),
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

fn probe_lock_handoff_cache_coherence(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 22u8;
    let api_label = ctx.local_api.display_name().to_string();
    if let Err(e) = ctx.ws.init_slot(slot, &[0u8; 16]) {
        return e_err("coherence.lock_handoff_data", "Lock-Handoff Data Cache Coherence", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return e_err("coherence.lock_handoff_data", "Lock-Handoff Data Cache Coherence", &api_label, t0, e.to_string()),
    };
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return e_err("coherence.lock_handoff_data", "Lock-Handoff Data Cache Coherence", &api_label, t0, e.to_string()),
    };

    let range = LockRange::new(0, 16);
    let mut coherent_with_fsync = true;
    let mut coherent_no_fsync = true;

    for (round, do_fsync) in [(1u64, true), (2u64, false)] {
        let magic_a: u64 = 0x51C0_0000_0000_0000 | round;
        let magic_b: u64 = 0xBEEF_0000_0000_0000 | round;

        if holder.lock(ctx.local_api, LockMode::Exclusive, range, false).is_err()
            || holder.write_at(0, &magic_a.to_le_bytes(), do_fsync).is_err()
            || holder.unlock(ctx.local_api, range).is_err()
        {
            if do_fsync {
                coherent_with_fsync = false;
            } else {
                coherent_no_fsync = false;
            }
            continue;
        }

        let peer_ok = (|| -> Result<bool, RpcError> {
            ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Exclusive, range, false)?;
            let got = ctx.rpc.read_at(rfd, 0, 8)?;
            let ok = got == magic_a.to_le_bytes();
            ctx.rpc.write_at(rfd, 0, &magic_b.to_le_bytes(), do_fsync)?;
            ctx.rpc.unlock(rfd, ctx.remote_api, range)?;
            Ok(ok)
        })();

        let back_ok = (|| -> bool {
            if holder.lock(ctx.local_api, LockMode::Exclusive, range, false).is_err() {
                return false;
            }
            let got = holder.read_at(0, 8).unwrap_or_default();
            let _ = holder.unlock(ctx.local_api, range);
            got == magic_b.to_le_bytes()
        })();

        let round_ok = matches!(peer_ok, Ok(true)) && back_ok;
        if do_fsync {
            coherent_with_fsync = round_ok;
        } else {
            coherent_no_fsync = round_ok;
        }
    }

    ctx.reset_peer();
    drop(holder);

    let (observed, verdict, summary) = match (coherent_with_fsync, coherent_no_fsync) {
        (true, true) => (
            Observed::Coherent,
            Verdict::Pass,
            "Immediate bi-directional data visibility across lock handoff (both with and without fsync).".into(),
        ),
        (true, false) => (
            Observed::Stale,
            Verdict::QuirkWarn,
            "Coherent with fsync(), but STALE reads occurred without fsync() (client write-back caching).".into(),
        ),
        (false, _) => (
            Observed::Stale,
            Verdict::BrokenDangerous,
            "CRITICAL: Stale data read after lock handoff even WITH fsync() (cache coherence broken)!".into(),
        ),
    };

    ProbeResult {
        id: "coherence.lock_handoff_data".into(),
        category: "E".into(),
        title: "Lock-Handoff Data Cache Coherence".into(),
        api: api_label,
        observed,
        verdict,
        latency_us: t0.elapsed().as_micros() as u64,
        raw_error: None,
        summary,
        metrics: vec![
            ("coherent_with_fsync".into(), JsonValue::Bool(coherent_with_fsync)),
            ("coherent_without_fsync".into(), JsonValue::Bool(coherent_no_fsync)),
        ],
    }
}

fn probe_atomic_o_excl_and_rename(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let lock_slot = 23u8;
    let src_slot = 24u8;
    let dst_slot = 25u8;
    let _ = ctx.ws.unlink_slot(lock_slot);
    let _ = ctx.ws.unlink_slot(src_slot);
    let _ = ctx.ws.unlink_slot(dst_slot);

    // 1. Atomic O_CREAT | O_EXCL (CREATE_NEW) exclusion
    let first = ctx.ws.open_slot(lock_slot, OpenFlags::create_exclusive());
    let second = ctx.rpc.open_slot(lock_slot, true, true, ShareMode::ALL, None);
    let excl_ok = first.is_ok()
        && matches!(second, Err(RpcError::RemoteSys(ref e)) if e.kind == LockErrKind::AlreadyExists);
    drop(first);
    let _ = ctx.ws.unlink_slot(lock_slot);

    // 2. Atomic rename overwrite visibility
    let rename_ok = (|| -> bool {
        if ctx.ws.init_slot(dst_slot, b"OLD_DATA").is_err() {
            return false;
        }
        if ctx.ws.init_slot(src_slot, b"NEW_DATA").is_err() {
            return false;
        }
        if ctx.ws.rename_slot(src_slot, dst_slot).is_err() {
            return false;
        }
        let Ok((rfd, _, _)) = ctx.rpc.open_slot(dst_slot, false, false, ShareMode::ALL, None) else {
            return false;
        };
        let bytes = ctx.rpc.read_at(rfd, 0, 8).unwrap_or_default();
        ctx.reset_peer();
        bytes == b"NEW_DATA"
    })();
    let _ = ctx.ws.unlink_slot(src_slot);
    let _ = ctx.ws.unlink_slot(dst_slot);

    let (observed, verdict, summary) = match (excl_ok, rename_ok) {
        (true, true) => (
            Observed::Verified,
            Verdict::Pass,
            "Atomic O_CREAT|O_EXCL lockfile creation and atomic rename overwrite both verified.".into(),
        ),
        (false, _) => (
            Observed::Allowed,
            Verdict::BrokenDangerous,
            "CRITICAL: O_CREAT|O_EXCL (CREATE_NEW) allowed duplicate creation (Git/Cargo lockfiles unsafe)!".into(),
        ),
        (true, false) => (
            Observed::Error,
            Verdict::QuirkWarn,
            "O_CREAT|O_EXCL passed, but atomic rename-replace failed or was not visible to peer.".into(),
        ),
    };

    ProbeResult {
        id: "coherence.atomic_o_excl_and_rename".into(),
        category: "E".into(),
        title: "Atomic O_CREAT|O_EXCL & Rename Overwrite".into(),
        api: "O_EXCL/rename".into(),
        observed,
        verdict,
        latency_us: t0.elapsed().as_micros() as u64,
        raw_error: None,
        summary,
        metrics: vec![
            ("o_excl_atomic".into(), JsonValue::Bool(excl_ok)),
            ("rename_replace_atomic".into(), JsonValue::Bool(rename_ok)),
        ],
    }
}

fn probe_shared_mmap_visibility(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 26u8;
    let path = match ctx.ws.init_slot(slot, &[0u8; 4096]) {
        Ok(p) => p,
        Err(e) => return e_err("coherence.shared_mmap_visibility", "Shared mmap Cross-Process Coherence", "mmap", t0, e.to_string()),
    };

    let local_map = match SharedMmap::map(&path, 4096) {
        Ok(m) => m,
        Err(e) => {
            return ProbeResult {
                id: "coherence.shared_mmap_visibility".into(),
                category: "E".into(),
                title: "Shared mmap Cross-Process Coherence".into(),
                api: "mmap".into(),
                observed: Observed::Unsupported,
                verdict: Verdict::QuirkWarn,
                latency_us: t0.elapsed().as_micros() as u64,
                raw_error: Some(e.to_string()),
                summary: format!("Shared memory mapping unsupported on this mount ({e}); SQLite WAL / LMDB unsafe."),
                metrics: vec![],
            };
        }
    };
    let remote_map = match ctx.rpc.mmap_open(slot, 4096) {
        Ok(id) => id,
        Err(e) => {
            drop(local_map);
            return ProbeResult {
                id: "coherence.shared_mmap_visibility".into(),
                category: "E".into(),
                title: "Shared mmap Cross-Process Coherence".into(),
                api: "mmap".into(),
                observed: Observed::Unsupported,
                verdict: Verdict::QuirkWarn,
                latency_us: t0.elapsed().as_micros() as u64,
                raw_error: Some(e.to_string()),
                summary: format!("Peer failed to map shared file ({e}); SQLite WAL / LMDB unsafe."),
                metrics: vec![],
            };
        }
    };

    let v1: u64 = 0x1122_3344_5566_7788;
    let v2: u64 = 0x99AA_BBCC_DDEE_FF01;
    let _ = local_map.write_u64(0, v1);
    let peer_saw = ctx.rpc.mmap_read(remote_map, 0).ok();
    let _ = ctx.rpc.mmap_write(remote_map, 8, v2);
    let local_saw = local_map.read_u64(8).ok();

    let _ = ctx.rpc.mmap_close(remote_map);
    drop(local_map);

    let coherent = peer_saw == Some(v1) && local_saw == Some(v2);
    ProbeResult {
        id: "coherence.shared_mmap_visibility".into(),
        category: "E".into(),
        title: "Shared mmap Cross-Process Coherence".into(),
        api: "mmap(MAP_SHARED)".into(),
        observed: if coherent { Observed::Coherent } else { Observed::Stale },
        verdict: if coherent {
            if ctx.opts.cross_boundary {
                Verdict::QuirkWarn
            } else {
                Verdict::Pass
            }
        } else {
            Verdict::BrokenDangerous
        },
        latency_us: t0.elapsed().as_micros() as u64,
        raw_error: None,
        summary: if coherent && !ctx.opts.cross_boundary {
            "Bi-directional shared mmap writes immediately visible across processes (SQLite WAL -shm compatible).".into()
        } else if coherent {
            "Mmap writes converged across boundary via flush, but cross-VM/network shared mmap is NOT atomic for SQLite WAL.".into()
        } else {
            "CRITICAL: Shared mmap writes NOT visible across processes (SQLite WAL & LMDB will corrupt)!".into()
        },
        metrics: vec![
            ("a_to_b_visible".into(), JsonValue::Bool(peer_saw == Some(v1))),
            ("b_to_a_visible".into(), JsonValue::Bool(local_saw == Some(v2))),
        ],
    }
}
