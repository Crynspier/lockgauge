//! Category F: Cross-Boundary Storage Canary, Bi-Directional Cross-API Matrix,
//! Latency Percentiles, and Concurrent Stress Lost-Update Detector (4 probes).

use std::time::{Duration, Instant};

use crate::crypto;
use crate::json::JsonValue;
use crate::probes::{Observed, ProbeContext, ProbeResult, Verdict};
use crate::sys::{self, LockErrKind, LockMode, LockRange, NativeFile, OpenFlags, ShareMode};
use crate::transport::RpcError;

pub fn probe_canary_mount_identity(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    let nonce_a = crypto::random_hex(16).unwrap_or_else(|_| "00112233445566778899aabbccddeeff".into());
    let nonce_b = crypto::random_hex(16).unwrap_or_else(|_| "ffeeddccbbaa99887766554433221100".into());

    let canary_path = ctx.ws.canary_path();
    let local_file = match NativeFile::open(&canary_path, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => {
            return ProbeResult {
                id: "cross.canary_mount_identity".into(),
                category: "F".into(),
                title: "Canary Storage-Identity Handshake".into(),
                api: ctx.opts.transport_name.clone(),
                observed: Observed::Error,
                verdict: Verdict::BrokenDangerous,
                latency_us: t0.elapsed().as_micros() as u64,
                raw_error: Some(e.to_string()),
                summary: format!("Failed to create canary file: {e}"),
                metrics: vec![],
            };
        }
    };
    let _ = local_file.set_len(nonce_a.len() as u64);
    if let Err(e) = local_file.write_at(0, nonce_a.as_bytes(), true) {
        return ProbeResult {
            id: "cross.canary_mount_identity".into(),
            category: "F".into(),
            title: "Canary Storage-Identity Handshake".into(),
            api: ctx.opts.transport_name.clone(),
            observed: Observed::Error,
            verdict: Verdict::BrokenDangerous,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: format!("Failed to write canary nonce: {e}"),
            metrics: vec![],
        };
    }
    let (local_dev, local_ino) = local_file.file_id().unwrap_or((0, 0));

    let read_back = ctx.rpc.canary_read();
    match read_back {
        Ok((bytes, remote_dev, remote_ino)) if bytes == nonce_a.as_bytes() => {
            // Verify reverse direction B -> A
            let rev_ok = ctx.rpc.canary_write(nonce_b.as_bytes()).is_ok()
                && local_file.read_at(0, nonce_b.len()).ok().as_deref() == Some(nonce_b.as_bytes());
            if rev_ok {
                let same_file_id = local_dev == remote_dev && local_ino == remote_ino && local_ino != 0;
                ProbeResult {
                    id: "cross.canary_mount_identity".into(),
                    category: "F".into(),
                    title: "Canary Storage-Identity Handshake".into(),
                    api: ctx.opts.transport_name.clone(),
                    observed: Observed::Verified,
                    verdict: Verdict::Pass,
                    latency_us: t0.elapsed().as_micros() as u64,
                    raw_error: None,
                    summary: if same_file_id {
                        "Verified both peers share the exact same underlying storage & file ID.".into()
                    } else {
                        "Verified bi-directional nonce visibility across shared storage boundary.".into()
                    },
                    metrics: vec![
                        ("same_file_id".into(), JsonValue::Bool(same_file_id)),
                        ("peer_os".into(), JsonValue::str_val(&ctx.peer_info.os)),
                    ],
                }
            } else {
                ProbeResult {
                    id: "cross.canary_mount_identity".into(),
                    category: "F".into(),
                    title: "Canary Storage-Identity Handshake".into(),
                    api: ctx.opts.transport_name.clone(),
                    observed: Observed::Mismatch,
                    verdict: Verdict::BrokenDangerous,
                    latency_us: t0.elapsed().as_micros() as u64,
                    raw_error: None,
                    summary: "Peer read A->B canary, but B->A write-back was NOT visible (one-way/read-only mount or stale cache).".into(),
                    metrics: vec![],
                }
            }
        }
        Ok(_) => ProbeResult {
            id: "cross.canary_mount_identity".into(),
            category: "F".into(),
            title: "Canary Storage-Identity Handshake".into(),
            api: ctx.opts.transport_name.clone(),
            observed: Observed::Mismatch,
            verdict: Verdict::BrokenDangerous,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Canary nonce mismatch! Peers are pointing at DIFFERENT directories/mounts.".into(),
            metrics: vec![],
        },
        Err(e) => ProbeResult {
            id: "cross.canary_mount_identity".into(),
            category: "F".into(),
            title: "Canary Storage-Identity Handshake".into(),
            api: ctx.opts.transport_name.clone(),
            observed: Observed::Mismatch,
            verdict: Verdict::BrokenDangerous,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: format!("Peer could not read canary file (likely different directories/mounts): {e}"),
            metrics: vec![],
        },
    }
}

pub fn run_remaining(ctx: &mut ProbeContext<'_>) -> Vec<ProbeResult> {
    vec![
        probe_bidir_api_matrix(ctx),
        probe_latency_percentiles(ctx),
        probe_stress_lost_update(ctx),
    ]
}

fn probe_bidir_api_matrix(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 27u8;
    if let Err(e) = ctx.ws.init_slot(slot, b"bidir-matrix") {
        return ProbeResult {
            id: "cross.bidir_api_matrix".into(),
            category: "F".into(),
            title: "Bi-Directional Cross-API Exclusion Matrix".into(),
            api: "multi".into(),
            observed: Observed::Error,
            verdict: Verdict::QuirkWarn,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: format!("Probe error: {e}"),
            metrics: vec![],
        };
    }

    let local_apis = sys::supported_lock_apis();
    let remote_apis = ctx.peer_info.apis.clone();
    let range = LockRange::new(0, 16);

    let mut pairs = Vec::new();
    let mut same_api_broken = false;
    let mut cross_os_any_blocked = false;
    let mut cross_os_pairs = 0usize;

    for &la in &local_apis {
        for &ra in &remote_apis {
            // Handle macOS open(O_EXLOCK) open-time lock API explicitly when both sides support it.
            if la == sys::LockApi::BsdOpenLock || ra == sys::LockApi::BsdOpenLock {
                if la == sys::LockApi::BsdOpenLock && ra == sys::LockApi::BsdOpenLock {
                    let mut flags = OpenFlags::read_write_create();
                    flags.open_lock = Some(LockMode::Exclusive);
                    let ab = match ctx.ws.open_slot(slot, flags) {
                        Ok(_h) => {
                            let blocked = matches!(
                                ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, Some(LockMode::Exclusive)),
                                Err(RpcError::RemoteSys(ref e)) if e.kind == LockErrKind::WouldBlock
                            );
                            ctx.reset_peer();
                            blocked
                        }
                        Err(_) => false,
                    };
                    let key = "bsd_open_lock<->bsd_open_lock".to_string();
                    pairs.push((
                        key,
                        JsonValue::str_val(if ab { "BOTH_BLOCKED" } else { "NONE_BLOCKED" }),
                    ));
                    if !ab {
                        same_api_broken = true;
                    }
                }
                continue;
            }
            // A -> B
            let ab = (|| -> bool {
                let Ok(h) = ctx.ws.open_slot(slot, OpenFlags::read_write_create()) else {
                    return false;
                };
                if h.lock(la, LockMode::Exclusive, range, false).is_err() {
                    return false;
                }
                let Ok((rfd, _, _)) = ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) else {
                    return false;
                };
                let blocked = matches!(
                    ctx.rpc.lock(rfd, ra, LockMode::Exclusive, range, false),
                    Err(RpcError::RemoteSys(ref e)) if e.kind == LockErrKind::WouldBlock
                );
                ctx.reset_peer();
                blocked
            })();

            // B -> A
            let ba = (|| -> bool {
                let Ok((rfd, _, _)) = ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) else {
                    return false;
                };
                if ctx.rpc.lock(rfd, ra, LockMode::Exclusive, range, false).is_err() {
                    ctx.reset_peer();
                    return false;
                }
                let Ok(h) = ctx.ws.open_slot(slot, OpenFlags::read_write_create()) else {
                    ctx.reset_peer();
                    return false;
                };
                let blocked = matches!(
                    h.lock(la, LockMode::Exclusive, range, false),
                    Err(ref e) if e.kind == LockErrKind::WouldBlock
                );
                ctx.reset_peer();
                blocked
            })();

            if la == ra && !(ab && ba) {
                same_api_broken = true;
            }
            if ctx.opts.cross_boundary {
                cross_os_pairs += 1;
                if ab && ba {
                    cross_os_any_blocked = true;
                }
            }
            let key = format!("{}<->{}", la.as_str(), ra.as_str());
            let state = match (ab, ba) {
                (true, true) => "BOTH_BLOCKED",
                (true, false) => "A_TO_B_ONLY",
                (false, true) => "B_TO_A_ONLY",
                (false, false) => "NONE_BLOCKED",
            };
            pairs.push((key, JsonValue::str_val(state)));
        }
    }

    let (observed, verdict, summary) = if same_api_broken {
        (
            Observed::Allowed,
            Verdict::BrokenDangerous,
            "CRITICAL: Same-API bi-directional exclusion failed in at least one direction!".into(),
        )
    } else if ctx.opts.cross_boundary && cross_os_pairs > 0 && !cross_os_any_blocked {
        (
            Observed::Allowed,
            Verdict::BrokenDangerous,
            "CRITICAL: Zero lock API pairs enforced exclusion across the OS/VM boundary!".into(),
        )
    } else {
        (
            Observed::Blocked,
            Verdict::Pass,
            format!(
                "Bi-directional API matrix verified across {} pair(s).",
                pairs.len()
            ),
        )
    };

    ProbeResult {
        id: "cross.bidir_api_matrix".into(),
        category: "F".into(),
        title: "Bi-Directional Cross-API Exclusion Matrix".into(),
        api: format!("{} pairs", pairs.len()),
        observed,
        verdict,
        latency_us: t0.elapsed().as_micros() as u64,
        raw_error: None,
        summary,
        metrics: pairs,
    }
}

fn probe_latency_percentiles(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 28u8;
    let api = ctx.local_api;
    if let Err(e) = ctx.ws.init_slot(slot, b"latency-probe") {
        return ProbeResult {
            id: "cross.latency_percentiles".into(),
            category: "F".into(),
            title: "Lock Acquisition Latency (p50/p95/p99)".into(),
            api: api.display_name().into(),
            observed: Observed::Error,
            verdict: Verdict::QuirkWarn,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: format!("Probe error: {e}"),
            metrics: vec![],
        };
    }

    let f = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => {
            return ProbeResult {
                id: "cross.latency_percentiles".into(),
                category: "F".into(),
                title: "Lock Acquisition Latency (p50/p95/p99)".into(),
                api: api.display_name().into(),
                observed: Observed::Error,
                verdict: Verdict::QuirkWarn,
                latency_us: t0.elapsed().as_micros() as u64,
                raw_error: Some(e.to_string()),
                summary: format!("Probe error: {e}"),
                metrics: vec![],
            };
        }
    };

    let range = LockRange::new(0, 16);
    // Warmup 5 cycles
    for _ in 0..5 {
        let _ = f.lock(api, LockMode::Exclusive, range, false);
        let _ = f.unlock(api, range);
    }

    // Measure 25 local lock+unlock cycles
    let mut samples_us = Vec::with_capacity(25);
    for _ in 0..25 {
        let s = Instant::now();
        if f.lock(api, LockMode::Exclusive, range, false).is_ok() {
            let _ = f.unlock(api, range);
            samples_us.push(s.elapsed().as_micros() as u64);
        }
    }
    drop(f);

    if samples_us.is_empty() {
        return ProbeResult {
            id: "cross.latency_percentiles".into(),
            category: "F".into(),
            title: "Lock Acquisition Latency (p50/p95/p99)".into(),
            api: api.display_name().into(),
            observed: Observed::Error,
            verdict: Verdict::QuirkWarn,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some("no latency samples collected".into()),
            summary: "Failed to collect latency samples.".into(),
            metrics: vec![],
        };
    }

    samples_us.sort_unstable();
    let p50 = percentile(&samples_us, 50);
    let p95 = percentile(&samples_us, 95);
    let p99 = percentile(&samples_us, 99);
    let max_v = *samples_us.last().unwrap_or(&0);

    let mut metrics = vec![
        ("p50_us".into(), JsonValue::Int(p50 as i64)),
        ("p95_us".into(), JsonValue::Int(p95 as i64)),
        ("p99_us".into(), JsonValue::Int(p99 as i64)),
        ("max_us".into(), JsonValue::Int(max_v as i64)),
    ];

    // In cross-boundary mode, also measure 10 alternating peer lock-handoff round trips.
    let mut handoff_note = String::new();
    if ctx.opts.cross_boundary
        && let (Ok(lf), Ok((rfd, _, _))) = (
            ctx.ws.open_slot(slot, OpenFlags::read_write_create()),
            ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None),
        )
    {
        let mut handoff_us = Vec::with_capacity(10);
        for _ in 0..10 {
            let s = Instant::now();
            let ok = lf.lock(api, LockMode::Exclusive, range, false).is_ok()
                && lf.unlock(api, range).is_ok()
                && ctx
                    .rpc
                    .lock(rfd, ctx.remote_api, LockMode::Exclusive, range, false)
                    .is_ok()
                && ctx.rpc.unlock(rfd, ctx.remote_api, range).is_ok();
            if ok {
                handoff_us.push(s.elapsed().as_micros() as u64);
            }
        }
        ctx.reset_peer();
        drop(lf);
        if !handoff_us.is_empty() {
            handoff_us.sort_unstable();
            let hp50 = percentile(&handoff_us, 50);
            let hp95 = percentile(&handoff_us, 95);
            metrics.push(("cross_handoff_p50_us".into(), JsonValue::Int(hp50 as i64)));
            metrics.push(("cross_handoff_p95_us".into(), JsonValue::Int(hp95 as i64)));
            handoff_note = format!("; cross-peer handoff p50={hp50}us, p95={hp95}us");
        }
    }

    let verdict = if p95 > 50_000 {
        Verdict::QuirkWarn
    } else {
        Verdict::Pass
    };

    ProbeResult {
        id: "cross.latency_percentiles".into(),
        category: "F".into(),
        title: "Lock Acquisition Latency (p50/p95/p99)".into(),
        api: api.display_name().into(),
        observed: Observed::Measured,
        verdict,
        latency_us: t0.elapsed().as_micros() as u64,
        raw_error: None,
        summary: format!(
            "Lock+unlock RTT: p50={p50}us, p95={p95}us, p99={p99}us, max={max_v}us (25 samples){handoff_note}."
        ),
        metrics,
    }
}

fn probe_stress_lost_update(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let iters = ctx.opts.stress_iters;
    let api_label = ctx.local_api.display_name().to_string();
    if iters == 0 {
        return ProbeResult {
            id: "cross.stress_lost_update".into(),
            category: "F".into(),
            title: "Concurrent Stress Lost-Update Counter".into(),
            api: api_label,
            observed: Observed::Skipped,
            verdict: Verdict::Skipped,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Skipped (--stress 0).".into(),
            metrics: vec![],
        };
    }

    let slot = 29u8;
    let path = match ctx.ws.init_slot(slot, &0u64.to_le_bytes()) {
        Ok(p) => p,
        Err(e) => {
            return ProbeResult {
                id: "cross.stress_lost_update".into(),
                category: "F".into(),
                title: "Concurrent Stress Lost-Update Counter".into(),
                api: api_label,
                observed: Observed::Error,
                verdict: Verdict::QuirkWarn,
                latency_us: t0.elapsed().as_micros() as u64,
                raw_error: Some(e.to_string()),
                summary: format!("Probe error: {e}"),
                metrics: vec![],
            };
        }
    };

    let local_api = ctx.local_api;
    let remote_api = ctx.remote_api;
    let stress_timeout = Duration::from_secs(15).max(ctx.opts.probe_timeout * 3);

    // Run local contention loop concurrently with remote STRESS_RUN!
    let (local_res, remote_res) = std::thread::scope(|s| {
        let local_handle = s.spawn(|| -> Result<u32, String> {
            let f = NativeFile::open(&path, OpenFlags::read_write_create())
                .map_err(|e| e.to_string())?;
            let range = LockRange::new(0, 8);
            for _ in 0..iters {
                f.lock(local_api, LockMode::Exclusive, range, true)
                    .map_err(|e| e.to_string())?;
                let raw = f.read_at(0, 8).map_err(|e| e.to_string())?;
                let cur = if raw.len() == 8 {
                    u64::from_le_bytes(raw.try_into().unwrap())
                } else {
                    0
                };
                let next = cur.wrapping_add(1);
                f.write_at(0, &next.to_le_bytes(), false)
                    .map_err(|e| e.to_string())?;
                f.unlock(local_api, range).map_err(|e| e.to_string())?;
            }
            Ok(iters)
        });

        let r_res = ctx.rpc.stress_run(slot, remote_api, iters, stress_timeout);
        let l_res = local_handle
            .join()
            .unwrap_or_else(|_| Err("local stress thread panicked".into()));
        (l_res, r_res)
    });

    match (local_res, remote_res) {
        (Ok(l_done), Ok(r_done)) => {
            let expected = (l_done as u64) + (r_done as u64);
            let final_val = NativeFile::open(&path, OpenFlags::read_write_create())
                .and_then(|f| f.read_at(0, 8))
                .ok()
                .and_then(|b| b.try_into().ok().map(u64::from_le_bytes))
                .unwrap_or(0);
            let lost = expected.saturating_sub(final_val);

            if final_val == expected {
                ProbeResult {
                    id: "cross.stress_lost_update".into(),
                    category: "F".into(),
                    title: "Concurrent Stress Lost-Update Counter".into(),
                    api: api_label,
                    observed: Observed::Verified,
                    verdict: Verdict::Pass,
                    latency_us: t0.elapsed().as_micros() as u64,
                    raw_error: None,
                    summary: format!(
                        "Zero lost updates across {expected} concurrent lock-protected increments ({iters}x2)."
                    ),
                    metrics: vec![
                        ("expected".into(), JsonValue::Int(expected as i64)),
                        ("actual".into(), JsonValue::Int(final_val as i64)),
                        ("lost_updates".into(), JsonValue::Int(0)),
                    ],
                }
            } else {
                ProbeResult {
                    id: "cross.stress_lost_update".into(),
                    category: "F".into(),
                    title: "Concurrent Stress Lost-Update Counter".into(),
                    api: api_label,
                    observed: Observed::Mismatch,
                    verdict: Verdict::BrokenDangerous,
                    latency_us: t0.elapsed().as_micros() as u64,
                    raw_error: None,
                    summary: format!(
                        "CRITICAL: SILENT LOST UPDATES DETECTED! Expected {expected}, got {final_val} ({lost} lost)."
                    ),
                    metrics: vec![
                        ("expected".into(), JsonValue::Int(expected as i64)),
                        ("actual".into(), JsonValue::Int(final_val as i64)),
                        ("lost_updates".into(), JsonValue::Int(lost as i64)),
                    ],
                }
            }
        }
        (Err(e), _) => ProbeResult {
            id: "cross.stress_lost_update".into(),
            category: "F".into(),
            title: "Concurrent Stress Lost-Update Counter".into(),
            api: api_label,
            observed: Observed::Error,
            verdict: Verdict::QuirkWarn,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.clone()),
            summary: format!("Local stress worker failed: {e}"),
            metrics: vec![],
        },
        (_, Err(e)) => ProbeResult {
            id: "cross.stress_lost_update".into(),
            category: "F".into(),
            title: "Concurrent Stress Lost-Update Counter".into(),
            api: api_label,
            observed: Observed::Error,
            verdict: Verdict::QuirkWarn,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: format!("Remote stress worker failed: {e}"),
            metrics: vec![],
        },
    }
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}
