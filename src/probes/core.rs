//! Category A: Core Exclusion & Lock State Transitions (6 probes).

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::json::JsonValue;
use crate::probes::{Observed, ProbeContext, ProbeResult, Verdict};
use crate::sys::{LockApi, LockErrKind, LockMode, LockRange, OpenFlags, ShareMode};
use crate::transport::RpcError;

pub fn run_all(ctx: &mut ProbeContext<'_>) -> Vec<ProbeResult> {
    vec![
        probe_ex_vs_ex(ctx),
        probe_sh_vs_sh(ctx),
        probe_sh_vs_ex(ctx),
        probe_upgrade_sh_to_ex(ctx),
        probe_downgrade_ex_to_sh(ctx),
        probe_blocking_wakeup(ctx),
    ]
}

fn probe_ex_vs_ex(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 0u8;
    let api_label = format!("{}<->{}", ctx.local_api.display_name(), ctx.remote_api.display_name());
    if let Err(e) = ctx.ws.init_slot(slot, b"lockgauge-ex-ex") {
        return err_result("core.ex_vs_ex", "Exclusive vs Exclusive (EX/EX)", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return err_result("core.ex_vs_ex", "Exclusive vs Exclusive (EX/EX)", &api_label, t0, e.to_string()),
    };
    let range = LockRange::new(0, 16);
    if let Err(e) = holder.lock(ctx.local_api, LockMode::Exclusive, range, false) {
        return err_result("core.ex_vs_ex", "Exclusive vs Exclusive (EX/EX)", &api_label, t0, e.to_string());
    }
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return err_result("core.ex_vs_ex", "Exclusive vs Exclusive (EX/EX)", &api_label, t0, e.to_string()),
    };
    let res = ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Exclusive, range, false);
    ctx.reset_peer();
    drop(holder);

    match res {
        Err(RpcError::RemoteSys(e)) if e.kind == LockErrKind::WouldBlock => ProbeResult {
            id: "core.ex_vs_ex".into(),
            category: "A".into(),
            title: "Exclusive vs Exclusive (EX/EX)".into(),
            api: api_label,
            observed: Observed::Blocked,
            verdict: Verdict::Pass,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: "Second process cleanly rejected with EWOULDBLOCK / ERROR_LOCK_VIOLATION.".into(),
            metrics: vec![],
        },
        Ok(()) => ProbeResult {
            id: "core.ex_vs_ex".into(),
            category: "A".into(),
            title: "Exclusive vs Exclusive (EX/EX)".into(),
            api: api_label,
            observed: Observed::Allowed,
            verdict: Verdict::BrokenDangerous,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "CRITICAL: Silent no-op lock! Second process acquired EX while holder held EX.".into(),
            metrics: vec![],
        },
        Err(e) => err_result("core.ex_vs_ex", "Exclusive vs Exclusive (EX/EX)", &api_label, t0, e.to_string()),
    }
}

fn probe_sh_vs_sh(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 1u8;
    let api_label = format!("{}<->{}", ctx.local_api.display_name(), ctx.remote_api.display_name());
    if let Err(e) = ctx.ws.init_slot(slot, b"lockgauge-sh-sh") {
        return err_result("core.sh_vs_sh", "Shared vs Shared (SH/SH)", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return err_result("core.sh_vs_sh", "Shared vs Shared (SH/SH)", &api_label, t0, e.to_string()),
    };
    let range = LockRange::new(0, 16);
    if let Err(e) = holder.lock(ctx.local_api, LockMode::Shared, range, false) {
        return err_result("core.sh_vs_sh", "Shared vs Shared (SH/SH)", &api_label, t0, e.to_string());
    }
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return err_result("core.sh_vs_sh", "Shared vs Shared (SH/SH)", &api_label, t0, e.to_string()),
    };
    let res = ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Shared, range, false);
    ctx.reset_peer();
    drop(holder);

    match res {
        Ok(()) => ProbeResult {
            id: "core.sh_vs_sh".into(),
            category: "A".into(),
            title: "Shared vs Shared (SH/SH)".into(),
            api: api_label,
            observed: Observed::Allowed,
            verdict: Verdict::Pass,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Concurrent shared locks held cleanly by both processes.".into(),
            metrics: vec![],
        },
        Err(RpcError::RemoteSys(e)) if e.kind == LockErrKind::WouldBlock => ProbeResult {
            id: "core.sh_vs_sh".into(),
            category: "A".into(),
            title: "Shared vs Shared (SH/SH)".into(),
            api: api_label,
            observed: Observed::Blocked,
            verdict: Verdict::QuirkWarn,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: "Shared lock acted as exclusive (concurrent readers blocked).".into(),
            metrics: vec![],
        },
        Err(e) => err_result("core.sh_vs_sh", "Shared vs Shared (SH/SH)", &api_label, t0, e.to_string()),
    }
}

fn probe_sh_vs_ex(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 2u8;
    let api_label = format!("{}<->{}", ctx.local_api.display_name(), ctx.remote_api.display_name());
    if let Err(e) = ctx.ws.init_slot(slot, b"lockgauge-sh-ex") {
        return err_result("core.sh_vs_ex", "Shared vs Exclusive (SH/EX)", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return err_result("core.sh_vs_ex", "Shared vs Exclusive (SH/EX)", &api_label, t0, e.to_string()),
    };
    let range = LockRange::new(0, 16);
    if let Err(e) = holder.lock(ctx.local_api, LockMode::Shared, range, false) {
        return err_result("core.sh_vs_ex", "Shared vs Exclusive (SH/EX)", &api_label, t0, e.to_string());
    }
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return err_result("core.sh_vs_ex", "Shared vs Exclusive (SH/EX)", &api_label, t0, e.to_string()),
    };
    let res = ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Exclusive, range, false);
    ctx.reset_peer();
    drop(holder);

    match res {
        Err(RpcError::RemoteSys(e)) if e.kind == LockErrKind::WouldBlock => ProbeResult {
            id: "core.sh_vs_ex".into(),
            category: "A".into(),
            title: "Shared vs Exclusive (SH/EX)".into(),
            api: api_label,
            observed: Observed::Blocked,
            verdict: Verdict::Pass,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: "Exclusive lock properly blocked while a shared reader holds the range.".into(),
            metrics: vec![],
        },
        Ok(()) => ProbeResult {
            id: "core.sh_vs_ex".into(),
            category: "A".into(),
            title: "Shared vs Exclusive (SH/EX)".into(),
            api: api_label,
            observed: Observed::Allowed,
            verdict: Verdict::BrokenDangerous,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "CRITICAL: Writer acquired EX while reader held SH (dirty read / corruption risk).".into(),
            metrics: vec![],
        },
        Err(e) => err_result("core.sh_vs_ex", "Shared vs Exclusive (SH/EX)", &api_label, t0, e.to_string()),
    }
}

fn probe_upgrade_sh_to_ex(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 3u8;
    let api_label = ctx.local_api.display_name().to_string();
    if let Err(e) = ctx.ws.init_slot(slot, b"lockgauge-upgrade") {
        return err_result("core.upgrade_sh_to_ex", "Lock Upgrade (SH -> EX)", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return err_result("core.upgrade_sh_to_ex", "Lock Upgrade (SH -> EX)", &api_label, t0, e.to_string()),
    };
    let range = LockRange::new(0, 16);
    if let Err(e) = holder.lock(ctx.local_api, LockMode::Shared, range, false) {
        return err_result("core.upgrade_sh_to_ex", "Lock Upgrade (SH -> EX)", &api_label, t0, e.to_string());
    }
    let upgrade_res = holder.lock(ctx.local_api, LockMode::Exclusive, range, false);
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return err_result("core.upgrade_sh_to_ex", "Lock Upgrade (SH -> EX)", &api_label, t0, e.to_string()),
    };

    match upgrade_res {
        Ok(()) => {
            // Verify peer cannot take SH now that holder upgraded to EX!
            let peer_sh = ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Shared, range, false);
            ctx.reset_peer();
            drop(holder);
            match peer_sh {
                Err(RpcError::RemoteSys(e)) if e.kind == LockErrKind::WouldBlock => ProbeResult {
                    id: "core.upgrade_sh_to_ex".into(),
                    category: "A".into(),
                    title: "Lock Upgrade (SH -> EX)".into(),
                    api: api_label,
                    observed: Observed::Blocked,
                    verdict: Verdict::Pass,
                    latency_us: t0.elapsed().as_micros() as u64,
                    raw_error: None,
                    summary: "In-place SH -> EX upgrade succeeded and excludes new shared readers.".into(),
                    metrics: vec![("in_place".into(), JsonValue::Bool(true))],
                },
                Ok(()) => ProbeResult {
                    id: "core.upgrade_sh_to_ex".into(),
                    category: "A".into(),
                    title: "Lock Upgrade (SH -> EX)".into(),
                    api: api_label,
                    observed: Observed::Allowed,
                    verdict: Verdict::BrokenDangerous,
                    latency_us: t0.elapsed().as_micros() as u64,
                    raw_error: None,
                    summary: "CRITICAL: Upgrade returned Ok, yet peer still acquired SH lock!".into(),
                    metrics: vec![("in_place".into(), JsonValue::Bool(false))],
                },
                Err(e) => err_result("core.upgrade_sh_to_ex", "Lock Upgrade (SH -> EX)", &api_label, t0, e.to_string()),
            }
        }
        Err(e) if e.kind == LockErrKind::WouldBlock && ctx.local_api == LockApi::WinLockFileEx => {
            // Windows LockFileEx does not support in-place SH->EX upgrade on the exact same byte range.
            // Verify explicit unlock + lock EX works cleanly.
            let _ = holder.unlock(ctx.local_api, range);
            let relock = holder.lock(ctx.local_api, LockMode::Exclusive, range, false);
            let peer_sh = ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Shared, range, false);
            ctx.reset_peer();
            drop(holder);
            let ok_fallback = relock.is_ok()
                && matches!(peer_sh, Err(RpcError::RemoteSys(ref se)) if se.kind == LockErrKind::WouldBlock);
            ProbeResult {
                id: "core.upgrade_sh_to_ex".into(),
                category: "A".into(),
                title: "Lock Upgrade (SH -> EX)".into(),
                api: api_label,
                observed: if ok_fallback { Observed::NoSplit } else { Observed::Error },
                verdict: if ok_fallback { Verdict::SemanticInfo } else { Verdict::QuirkWarn },
                latency_us: t0.elapsed().as_micros() as u64,
                raw_error: Some(e.to_string()),
                summary: "Windows LockFileEx rejects in-place SH->EX on identical range (expected); explicit unlock+EX succeeds.".into(),
                metrics: vec![("in_place".into(), JsonValue::Bool(false))],
            }
        }
        Err(e) => {
            ctx.reset_peer();
            err_result("core.upgrade_sh_to_ex", "Lock Upgrade (SH -> EX)", &api_label, t0, e.to_string())
        }
    }
}

fn probe_downgrade_ex_to_sh(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 4u8;
    let api_label = ctx.local_api.display_name().to_string();
    if let Err(e) = ctx.ws.init_slot(slot, b"lockgauge-downgrade") {
        return err_result("core.downgrade_ex_to_sh", "Lock Downgrade (EX -> SH)", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return err_result("core.downgrade_ex_to_sh", "Lock Downgrade (EX -> SH)", &api_label, t0, e.to_string()),
    };
    let range = LockRange::new(0, 16);
    if let Err(e) = holder.lock(ctx.local_api, LockMode::Exclusive, range, false) {
        return err_result("core.downgrade_ex_to_sh", "Lock Downgrade (EX -> SH)", &api_label, t0, e.to_string());
    }
    let downgrade_res = holder.lock(ctx.local_api, LockMode::Shared, range, false);
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return err_result("core.downgrade_ex_to_sh", "Lock Downgrade (EX -> SH)", &api_label, t0, e.to_string()),
    };

    match downgrade_res {
        Ok(()) => {
            let peer_sh = ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Shared, range, false);
            let _ = ctx.rpc.unlock(rfd, ctx.remote_api, range);
            let peer_ex = ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Exclusive, range, false);
            ctx.reset_peer();
            drop(holder);
            let sh_ok = peer_sh.is_ok();
            let ex_blocked = matches!(peer_ex, Err(RpcError::RemoteSys(ref se)) if se.kind == LockErrKind::WouldBlock);
            if sh_ok && ex_blocked {
                ProbeResult {
                    id: "core.downgrade_ex_to_sh".into(),
                    category: "A".into(),
                    title: "Lock Downgrade (EX -> SH)".into(),
                    api: api_label,
                    observed: Observed::Allowed,
                    verdict: Verdict::Pass,
                    latency_us: t0.elapsed().as_micros() as u64,
                    raw_error: None,
                    summary: "In-place EX -> SH downgrade allowed concurrent reader while still blocking writer.".into(),
                    metrics: vec![("in_place".into(), JsonValue::Bool(true))],
                }
            } else {
                ProbeResult {
                    id: "core.downgrade_ex_to_sh".into(),
                    category: "A".into(),
                    title: "Lock Downgrade (EX -> SH)".into(),
                    api: api_label,
                    observed: if !sh_ok { Observed::Blocked } else { Observed::Allowed },
                    verdict: if ctx.local_api == LockApi::WinLockFileEx && !sh_ok {
                        Verdict::SemanticInfo
                    } else {
                        Verdict::QuirkWarn
                    },
                    latency_us: t0.elapsed().as_micros() as u64,
                    raw_error: None,
                    summary: if !sh_ok {
                        "In-place EX -> SH stacked/retained EX lock (peer reader remained blocked).".into()
                    } else {
                        "Downgrade dropped exclusion entirely (peer writer was not blocked).".into()
                    },
                    metrics: vec![("in_place".into(), JsonValue::Bool(false))],
                }
            }
        }
        Err(e) if e.kind == LockErrKind::WouldBlock && ctx.local_api == LockApi::WinLockFileEx => {
            ctx.reset_peer();
            drop(holder);
            ProbeResult {
                id: "core.downgrade_ex_to_sh".into(),
                category: "A".into(),
                title: "Lock Downgrade (EX -> SH)".into(),
                api: api_label,
                observed: Observed::NoSplit,
                verdict: Verdict::SemanticInfo,
                latency_us: t0.elapsed().as_micros() as u64,
                raw_error: Some(e.to_string()),
                summary: "Windows LockFileEx does not downgrade EX->SH in place (expected); unlock then re-lock SH.".into(),
                metrics: vec![("in_place".into(), JsonValue::Bool(false))],
            }
        }
        Err(e) => {
            ctx.reset_peer();
            err_result("core.downgrade_ex_to_sh", "Lock Downgrade (EX -> SH)", &api_label, t0, e.to_string())
        }
    }
}

fn probe_blocking_wakeup(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 5u8;
    let api_label = ctx.local_api.display_name().to_string();
    let path = match ctx.ws.init_slot(slot, b"lockgauge-blocking") {
        Ok(p) => p,
        Err(e) => return err_result("core.blocking_wakeup_and_deadlock", "Blocking Wait & Wakeup", &api_label, t0, e.to_string()),
    };
    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return err_result("core.blocking_wakeup_and_deadlock", "Blocking Wait & Wakeup", &api_label, t0, e.to_string()),
    };
    let range = LockRange::new(0, 16);
    if let Err(e) = ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Exclusive, range, false) {
        ctx.reset_peer();
        return err_result("core.blocking_wakeup_and_deadlock", "Blocking Wait & Wakeup", &api_label, t0, e.to_string());
    }

    // Spawn local waiter thread that requests a BLOCKING exclusive lock.
    let local_api = ctx.local_api;
    let (tx, rx) = mpsc::channel();
    let wait_start = Instant::now();
    thread::spawn(move || {
        let res = (|| -> Result<u64, String> {
            let f = crate::sys::NativeFile::open(&path, OpenFlags::read_write_create())
                .map_err(|e| e.to_string())?;
            f.lock(local_api, LockMode::Exclusive, range, true)
                .map_err(|e| e.to_string())?;
            let elapsed_ms = wait_start.elapsed().as_millis() as u64;
            let _ = f.unlock(local_api, range);
            Ok(elapsed_ms)
        })();
        let _ = tx.send(res);
    });

    // Hold lock for 45ms; waiter MUST NOT acquire before release.
    thread::sleep(Duration::from_millis(45));
    let early = rx.try_recv();
    if let Ok(Ok(ms)) = early {
        ctx.reset_peer();
        return ProbeResult {
            id: "core.blocking_wakeup_and_deadlock".into(),
            category: "A".into(),
            title: "Blocking Wait & Wakeup".into(),
            api: api_label,
            observed: Observed::Allowed,
            verdict: Verdict::BrokenDangerous,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: format!("Blocking lock acquired prematurely after {ms}ms while peer still held EX!"),
            metrics: vec![("wakeup_ms".into(), JsonValue::Int(ms as i64))],
        };
    }

    // Release peer lock and measure wakeup time.
    let release_instant = Instant::now();
    let _ = ctx.rpc.unlock(rfd, ctx.remote_api, range);
    ctx.reset_peer();

    match rx.recv_timeout(ctx.opts.probe_timeout) {
        Ok(Ok(total_ms)) => {
            let post_release_ms = release_instant.elapsed().as_millis() as u64;
            let deadlock_status = check_posix_deadlock(ctx, slot);
            let mut metrics = vec![
                ("total_wait_ms".into(), JsonValue::Int(total_ms as i64)),
                (
                    "wakeup_after_unlock_ms".into(),
                    JsonValue::Int(post_release_ms as i64),
                ),
                (
                    "deadlock_detection".into(),
                    JsonValue::str_val(&deadlock_status),
                ),
            ];
            let _ = &mut metrics;
            ProbeResult {
                id: "core.blocking_wakeup_and_deadlock".into(),
                category: "A".into(),
                title: "Blocking Wait, Wakeup & Deadlock Detection".into(),
                api: api_label,
                observed: Observed::Blocked,
                verdict: if post_release_ms > 1500 {
                    Verdict::QuirkWarn
                } else {
                    Verdict::Pass
                },
                latency_us: t0.elapsed().as_micros() as u64,
                raw_error: None,
                summary: format!(
                    "Blocking waiter held cleanly and woke up {post_release_ms}ms after unlock (total {total_ms}ms); deadlock={deadlock_status}."
                ),
                metrics,
            }
        }
        Ok(Err(e)) => err_result(
            "core.blocking_wakeup_and_deadlock",
            "Blocking Wait, Wakeup & Deadlock Detection",
            &api_label,
            t0,
            e,
        ),
        Err(_) => ProbeResult {
            id: "core.blocking_wakeup_and_deadlock".into(),
            category: "A".into(),
            title: "Blocking Wait, Wakeup & Deadlock Detection".into(),
            api: api_label,
            observed: Observed::Timeout,
            verdict: Verdict::BrokenDangerous,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some("blocking lock waiter hung past timeout".into()),
            summary: "Blocking waiter failed to wake up after peer unlocked (stale lock or hang).".into(),
            metrics: vec![],
        },
    }
}

/// Runs a bounded POSIX `F_SETLKW` A->B / B->A deadlock check when using `fcntl(POSIX)` locally.
fn check_posix_deadlock(ctx: &mut ProbeContext<'_>, slot: u8) -> String {
    if ctx.local_api != LockApi::PosixFcntl || ctx.opts.cross_boundary {
        return "not_applicable_for_api".to_string();
    }
    ctx.reset_peer();
    let Ok(holder) = ctx.ws.open_slot(slot, OpenFlags::read_write_create()) else {
        return "error".to_string();
    };
    let r_a = LockRange::new(0, 4);
    let r_b = LockRange::new(4, 4);
    if holder.lock(LockApi::PosixFcntl, LockMode::Exclusive, r_a, false).is_err() {
        return "error".to_string();
    }
    let Ok((rfd, _, _)) = ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) else {
        return "error".to_string();
    };
    if ctx.rpc.lock(rfd, LockApi::PosixFcntl, LockMode::Exclusive, r_b, false).is_err() {
        ctx.reset_peer();
        return "error".to_string();
    }

    // Spawn a thread to request blocking lock on r_b (held by peer) while coordinator asks peer
    // to request blocking lock on r_a (held by holder) with a short bounded timeout.
    let path = match ctx.ws.slot_path(slot) {
        Ok(p) => p,
        Err(_) => return "error".to_string(),
    };
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        let res = crate::sys::NativeFile::open(&path, OpenFlags::read_write_create())
            .and_then(|f| f.lock(LockApi::PosixFcntl, LockMode::Exclusive, r_b, true));
        let _ = tx.send(res);
    });

    let peer_res = ctx.rpc.lock_with_timeout(
        rfd,
        LockApi::PosixFcntl,
        LockMode::Exclusive,
        r_a,
        true,
        Duration::from_millis(800),
    );
    drop(holder);
    ctx.reset_peer();

    let local_deadlock = matches!(
        rx.recv_timeout(Duration::from_millis(400)),
        Ok(Err(ref e)) if e.kind == LockErrKind::Deadlock
    );
    let peer_deadlock = matches!(
        peer_res,
        Err(RpcError::RemoteSys(ref e)) if e.kind == LockErrKind::Deadlock
    );

    if local_deadlock || peer_deadlock {
        "edeadlk_detected".to_string()
    } else if matches!(peer_res, Err(RpcError::Timeout(_))) {
        "no_kernel_deadlock_detection".to_string()
    } else {
        "resolved_without_edeadlk".to_string()
    }
}

pub(crate) fn err_result(
    id: &str,
    title: &str,
    api: &str,
    t0: Instant,
    err: String,
) -> ProbeResult {
    ProbeResult {
        id: id.into(),
        category: "A".into(),
        title: title.into(),
        api: api.into(),
        observed: Observed::Error,
        verdict: Verdict::QuirkWarn,
        latency_us: t0.elapsed().as_micros() as u64,
        raw_error: Some(err.clone()),
        summary: format!("Probe error: {err}"),
        metrics: vec![],
    }
}
