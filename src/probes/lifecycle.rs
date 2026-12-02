//! Category C: Descriptor, Thread & Process Lifecycle (6 probes).

use std::thread;
use std::time::{Duration, Instant};

use crate::json::JsonValue;
use crate::probes::{Observed, ProbeContext, ProbeResult, Verdict};
use crate::sys::{
    self, ForkOutcome, LockApi, LockErrKind, LockMode, LockRange, NativeFile, OpenFlags, ShareMode,
};
use crate::transport::RpcError;

pub fn run_all(ctx: &mut ProbeContext<'_>) -> Vec<ProbeResult> {
    vec![
        probe_close_any_fd(ctx),
        probe_same_process_threads(ctx),
        probe_fork_inheritance(ctx),
        probe_hard_crash_release(ctx),
        probe_unlink_while_locked(ctx),
        probe_rename_while_locked(ctx),
    ]
}

fn c_err(id: &str, title: &str, api: &str, t0: Instant, msg: String) -> ProbeResult {
    ProbeResult {
        id: id.into(),
        category: "C".into(),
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

fn probe_close_any_fd(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 11u8;
    let api = ctx.local_api;
    let api_label = api.display_name().to_string();
    if let Err(e) = ctx.ws.init_slot(slot, b"close-any-fd") {
        return c_err("lifecycle.close_any_fd", "Close-Any-FD Lock Release", &api_label, t0, e.to_string());
    }
    let fd1 = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return c_err("lifecycle.close_any_fd", "Close-Any-FD Lock Release", &api_label, t0, e.to_string()),
    };
    let fd2 = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return c_err("lifecycle.close_any_fd", "Close-Any-FD Lock Release", &api_label, t0, e.to_string()),
    };
    let range = LockRange::new(0, 16);
    if let Err(e) = fd1.lock(api, LockMode::Exclusive, range, false) {
        return c_err("lifecycle.close_any_fd", "Close-Any-FD Lock Release", &api_label, t0, e.to_string());
    }

    // Close the UNRELATED second descriptor to the same inode while fd1 stays open!
    drop(fd2);

    let (rfd, _, _) = match ctx.rpc.open_slot(slot, false, false, ShareMode::ALL, None) {
        Ok(v) => v,
        Err(e) => return c_err("lifecycle.close_any_fd", "Close-Any-FD Lock Release", &api_label, t0, e.to_string()),
    };
    let res = ctx.rpc.lock(rfd, ctx.remote_api, LockMode::Exclusive, range, false);
    ctx.reset_peer();
    drop(fd1);

    match res {
        Err(RpcError::RemoteSys(e)) if e.kind == LockErrKind::WouldBlock => ProbeResult {
            id: "lifecycle.close_any_fd".into(),
            category: "C".into(),
            title: "Close-Any-FD Lock Release".into(),
            api: api_label,
            observed: Observed::Held,
            verdict: Verdict::Pass,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Lock remained HELD after closing an unrelated handle to the same file (safe).".into(),
            metrics: vec![],
        },
        Ok(()) => {
            let expected_posix = api == LockApi::PosixFcntl;
            ProbeResult {
                id: "lifecycle.close_any_fd".into(),
                category: "C".into(),
                title: "Close-Any-FD Lock Release".into(),
                api: api_label,
                observed: Observed::Released,
                verdict: if expected_posix {
                    Verdict::SemanticInfo
                } else {
                    Verdict::BrokenDangerous
                },
                latency_us: t0.elapsed().as_micros() as u64,
                raw_error: None,
                summary: if expected_posix {
                    "Closing an unrelated FD dropped the POSIX fcntl lock (standard POSIX footgun; use OFD/flock in multi-FD apps).".into()
                } else {
                    "CRITICAL: Closing an unrelated handle unexpectedly dropped a handle/OFD-scoped lock!".into()
                },
                metrics: vec![],
            }
        }
        Err(e) => c_err("lifecycle.close_any_fd", "Close-Any-FD Lock Release", &api_label, t0, e.to_string()),
    }
}

fn probe_same_process_threads(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    let slot = 12u8;
    let api = ctx.local_api;
    let api_label = api.display_name().to_string();
    let path = match ctx.ws.init_slot(slot, b"same-proc-threads") {
        Ok(p) => p,
        Err(e) => return c_err("lifecycle.same_process_threads", "Same-Process Multi-Thread Exclusion", &api_label, t0, e.to_string()),
    };
    let h1 = match NativeFile::open(&path, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return c_err("lifecycle.same_process_threads", "Same-Process Multi-Thread Exclusion", &api_label, t0, e.to_string()),
    };
    let range = LockRange::new(0, 16);
    if let Err(e) = h1.lock(api, LockMode::Exclusive, range, false) {
        return c_err("lifecycle.same_process_threads", "Same-Process Multi-Thread Exclusion", &api_label, t0, e.to_string());
    }

    let path2 = path.clone();
    let thread_res = thread::spawn(move || {
        let h2 = NativeFile::open(&path2, OpenFlags::read_write_create())?;
        h2.lock(api, LockMode::Exclusive, range, false)
    })
    .join();
    drop(h1);

    match thread_res {
        Ok(Err(e)) if e.kind == LockErrKind::WouldBlock => ProbeResult {
            id: "lifecycle.same_process_threads".into(),
            category: "C".into(),
            title: "Same-Process Multi-Thread Exclusion".into(),
            api: api_label,
            observed: Observed::Blocked,
            verdict: Verdict::Pass,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: "Second thread in same process blocked cleanly (handle/OFD-scoped locking).".into(),
            metrics: vec![],
        },
        Ok(Ok(())) => {
            let expected_posix = api == LockApi::PosixFcntl;
            ProbeResult {
                id: "lifecycle.same_process_threads".into(),
                category: "C".into(),
                title: "Same-Process Multi-Thread Exclusion".into(),
                api: api_label,
                observed: Observed::Allowed,
                verdict: if expected_posix {
                    Verdict::SemanticInfo
                } else {
                    Verdict::QuirkWarn
                },
                latency_us: t0.elapsed().as_micros() as u64,
                raw_error: None,
                summary: if expected_posix {
                    "Threads in the same process do NOT exclude each other under POSIX fcntl (process-scoped; expected).".into()
                } else {
                    "Same-process thread was NOT excluded by handle/OFD lock!".into()
                },
                metrics: vec![],
            }
        }
        Ok(Err(e)) => c_err("lifecycle.same_process_threads", "Same-Process Multi-Thread Exclusion", &api_label, t0, e.to_string()),
        Err(_) => c_err("lifecycle.same_process_threads", "Same-Process Multi-Thread Exclusion", &api_label, t0, "thread panicked".into()),
    }
}

fn probe_fork_inheritance(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    let slot = 13u8;
    let api = ctx.local_api;
    let api_label = api.display_name().to_string();
    let path = match ctx.ws.init_slot(slot, b"fork-probe") {
        Ok(p) => p,
        Err(e) => return c_err("lifecycle.fork_inheritance", "Fork Inheritance Semantics", &api_label, t0, e.to_string()),
    };

    match sys::fork_lock_probe(&path, api) {
        Ok(ForkOutcome::Unsupported) => ProbeResult {
            id: "lifecycle.fork_inheritance".into(),
            category: "C".into(),
            title: "Fork Inheritance Semantics".into(),
            api: api_label,
            observed: Observed::Unsupported,
            verdict: Verdict::SemanticInfo,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "OS does not expose POSIX fork(2) (Windows uses CreateProcess; handles not implicitly duplicated).".into(),
            metrics: vec![],
        },
        Ok(ForkOutcome::ChildLostLock) => ProbeResult {
            id: "lifecycle.fork_inheritance".into(),
            category: "C".into(),
            title: "Fork Inheritance Semantics".into(),
            api: api_label,
            observed: Observed::Released,
            verdict: Verdict::SemanticInfo,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Child process did not inherit lock ownership across fork() (expected for POSIX fcntl).".into(),
            metrics: vec![],
        },
        Ok(ForkOutcome::ChildInheritedLock) => ProbeResult {
            id: "lifecycle.fork_inheritance".into(),
            category: "C".into(),
            title: "Fork Inheritance Semantics".into(),
            api: api_label,
            observed: Observed::Held,
            verdict: Verdict::SemanticInfo,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Child inherited shared Open File Description lock across fork() (expected for flock/OFD).".into(),
            metrics: vec![],
        },
        Err(e) => c_err("lifecycle.fork_inheritance", "Fork Inheritance Semantics", &api_label, t0, e.to_string()),
    }
}

fn probe_hard_crash_release(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let api_label = ctx.remote_api.display_name().to_string();
    if ctx.opts.skip_crash_test {
        return ProbeResult {
            id: "lifecycle.hard_crash_release".into(),
            category: "C".into(),
            title: "Hard Crash (SIGKILL/TerminateProcess) Release".into(),
            api: api_label,
            observed: Observed::Skipped,
            verdict: Verdict::Skipped,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Skipped via --no-crash-test safety flag.".into(),
            metrics: vec![],
        };
    }

    let slot = 14u8;
    if let Err(e) = ctx.ws.init_slot(slot, b"crash-release") {
        return c_err("lifecycle.hard_crash_release", "Hard Crash (SIGKILL/TerminateProcess) Release", &api_label, t0, e.to_string());
    }
    let range = LockRange::new(0, 16);
    if let Err(e) = ctx.rpc.spawn_crash_holder(slot, ctx.remote_api, range) {
        return c_err("lifecycle.hard_crash_release", "Hard Crash (SIGKILL/TerminateProcess) Release", &api_label, t0, e.to_string());
    }

    // Confirm crash holder actually blocks us before killing it!
    let checker = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => {
            let _ = ctx.rpc.kill_holder();
            return c_err("lifecycle.hard_crash_release", "Hard Crash (SIGKILL/TerminateProcess) Release", &api_label, t0, e.to_string());
        }
    };
    let held_before_kill = matches!(
        checker.lock(ctx.local_api, LockMode::Exclusive, range, false),
        Err(ref e) if e.kind == LockErrKind::WouldBlock
    );
    if !held_before_kill {
        let _ = checker.unlock(ctx.local_api, range);
        let _ = ctx.rpc.kill_holder();
        return ProbeResult {
            id: "lifecycle.hard_crash_release".into(),
            category: "C".into(),
            title: "Hard Crash (SIGKILL/TerminateProcess) Release".into(),
            api: api_label,
            observed: Observed::Allowed,
            verdict: Verdict::BrokenDangerous,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Crash-holder lock did not block coordinator even BEFORE hard kill!".into(),
            metrics: vec![],
        };
    }

    let kill_start = Instant::now();
    if let Err(e) = ctx.rpc.kill_holder() {
        return c_err("lifecycle.hard_crash_release", "Hard Crash (SIGKILL/TerminateProcess) Release", &api_label, t0, e.to_string());
    }

    // Exponential backoff polling curve up to ~5 seconds to catch NFS grace periods vs instant local release.
    let backoff_ms = [0u64, 1, 5, 20, 50, 100, 250, 500, 1000, 1500, 1500];
    let mut released_ms: Option<u64> = None;
    for &delay in &backoff_ms {
        if delay > 0 {
            thread::sleep(Duration::from_millis(delay));
        }
        if checker.lock(ctx.local_api, LockMode::Exclusive, range, false).is_ok() {
            released_ms = Some(kill_start.elapsed().as_millis() as u64);
            let _ = checker.unlock(ctx.local_api, range);
            break;
        }
    }
    drop(checker);

    match released_ms {
        Some(ms) if ms <= 100 => ProbeResult {
            id: "lifecycle.hard_crash_release".into(),
            category: "C".into(),
            title: "Hard Crash (SIGKILL/TerminateProcess) Release".into(),
            api: api_label,
            observed: Observed::Released,
            verdict: Verdict::Pass,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: format!("Lock released immediately after hard kill ({ms}ms)."),
            metrics: vec![("release_ms".into(), JsonValue::Int(ms as i64))],
        },
        Some(ms) => ProbeResult {
            id: "lifecycle.hard_crash_release".into(),
            category: "C".into(),
            title: "Hard Crash (SIGKILL/TerminateProcess) Release".into(),
            api: api_label,
            observed: Observed::Released,
            verdict: Verdict::QuirkWarn,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: format!("Lock released after noticeable delay ({ms}ms) following hard kill."),
            metrics: vec![("release_ms".into(), JsonValue::Int(ms as i64))],
        },
        None => ProbeResult {
            id: "lifecycle.hard_crash_release".into(),
            category: "C".into(),
            title: "Hard Crash (SIGKILL/TerminateProcess) Release".into(),
            api: api_label,
            observed: Observed::Held,
            verdict: Verdict::BrokenDangerous,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some("lock lingered >5000ms after holder died".into()),
            summary: "Lock lingered >5s after hard crash (NFSv4 lease grace period or leaked FUSE lock).".into(),
            metrics: vec![("release_ms".into(), JsonValue::Int(-1))],
        },
    }
}

fn probe_unlink_while_locked(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let slot = 15u8;
    let api_label = ctx.local_api.display_name().to_string();
    if let Err(e) = ctx.ws.init_slot(slot, b"unlink-race") {
        return c_err("lifecycle.unlink_while_locked", "Unlink-While-Locked Split-Brain Race", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(slot, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return c_err("lifecycle.unlink_while_locked", "Unlink-While-Locked Split-Brain Race", &api_label, t0, e.to_string()),
    };
    let range = LockRange::new(0, 16);
    if let Err(e) = holder.lock(ctx.local_api, LockMode::Exclusive, range, false) {
        return c_err("lifecycle.unlink_while_locked", "Unlink-While-Locked Split-Brain Race", &api_label, t0, e.to_string());
    }

    let holder_id = holder.file_id().ok();
    let unlink_res = ctx.ws.unlink_slot(slot);
    match unlink_res {
        Err(e) => {
            drop(holder);
            ProbeResult {
                id: "lifecycle.unlink_while_locked".into(),
                category: "C".into(),
                title: "Unlink-While-Locked Split-Brain Race".into(),
                api: api_label,
                observed: Observed::Blocked,
                verdict: Verdict::Pass,
                latency_us: t0.elapsed().as_micros() as u64,
                raw_error: Some(e.to_string()),
                summary: "OS blocked unlink while file handle held lock (split-brain inode race prevented).".into(),
                metrics: vec![("split_brain_possible".into(), JsonValue::Bool(false))],
            }
        }
        Ok(()) => {
            // Try opening/creating same path from peer while holder still holds lock on old inode!
            let peer_open = ctx.rpc.open_slot(slot, true, false, ShareMode::ALL, None);
            let (peer_locked, same_inode) = match peer_open {
                Ok((rfd, p_dev, p_ino)) => {
                    let locked = ctx
                        .rpc
                        .lock(rfd, ctx.remote_api, LockMode::Exclusive, range, false)
                        .is_ok();
                    let same = holder_id.is_some_and(|(h_dev, h_ino)| {
                        h_ino != 0 && h_dev == p_dev && h_ino == p_ino
                    });
                    (locked, same)
                }
                Err(_) => (false, false), // Windows delete-pending rejects new opens with ACCESS_DENIED!
            };
            ctx.reset_peer();
            drop(holder);

            if peer_locked && same_inode {
                ProbeResult {
                    id: "lifecycle.unlink_while_locked".into(),
                    category: "C".into(),
                    title: "Unlink-While-Locked Split-Brain Race".into(),
                    api: api_label,
                    observed: Observed::Allowed,
                    verdict: Verdict::BrokenDangerous,
                    latency_us: t0.elapsed().as_micros() as u64,
                    raw_error: None,
                    summary: "CRITICAL: Peer acquired EX lock on the SAME inode despite holder's EX lock (broken no-op lock)!".into(),
                    metrics: vec![
                        ("split_brain_possible".into(), JsonValue::Bool(true)),
                        ("same_inode".into(), JsonValue::Bool(true)),
                    ],
                }
            } else if peer_locked {
                ProbeResult {
                    id: "lifecycle.unlink_while_locked".into(),
                    category: "C".into(),
                    title: "Unlink-While-Locked Split-Brain Race".into(),
                    api: api_label,
                    observed: Observed::Allowed,
                    verdict: Verdict::SemanticInfo,
                    latency_us: t0.elapsed().as_micros() as u64,
                    raw_error: None,
                    summary: "Unlink while locked allowed; peer created a distinct new file at the same path and ALSO holds EX (never unlink lockfiles on unlock!).".into(),
                    metrics: vec![
                        ("split_brain_possible".into(), JsonValue::Bool(true)),
                        ("same_inode".into(), JsonValue::Bool(false)),
                    ],
                }
            } else {
                ProbeResult {
                    id: "lifecycle.unlink_while_locked".into(),
                    category: "C".into(),
                    title: "Unlink-While-Locked Split-Brain Race".into(),
                    api: api_label,
                    observed: Observed::Blocked,
                    verdict: Verdict::Pass,
                    latency_us: t0.elapsed().as_micros() as u64,
                    raw_error: None,
                    summary: "Unlink entered delete-pending; peer could NOT recreate & lock path while holder stayed open (no split-brain).".into(),
                    metrics: vec![("split_brain_possible".into(), JsonValue::Bool(false))],
                }
            }
        }
    }
}

fn probe_rename_while_locked(ctx: &mut ProbeContext<'_>) -> ProbeResult {
    let t0 = Instant::now();
    ctx.reset_peer();
    let src = 16u8;
    let dst = 17u8;
    let api_label = ctx.local_api.display_name().to_string();
    let _ = ctx.ws.unlink_slot(dst);
    if let Err(e) = ctx.ws.init_slot(src, b"rename-locked") {
        return c_err("lifecycle.rename_while_locked", "Rename-While-Locked Behavior", &api_label, t0, e.to_string());
    }
    let holder = match ctx.ws.open_slot(src, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => return c_err("lifecycle.rename_while_locked", "Rename-While-Locked Behavior", &api_label, t0, e.to_string()),
    };
    let range = LockRange::new(0, 16);
    if let Err(e) = holder.lock(ctx.local_api, LockMode::Exclusive, range, false) {
        return c_err("lifecycle.rename_while_locked", "Rename-While-Locked Behavior", &api_label, t0, e.to_string());
    }

    let rename_res = ctx.rpc.rename_slot(src, dst);
    ctx.reset_peer();
    drop(holder);
    let _ = ctx.ws.unlink_slot(dst);

    match rename_res {
        Ok(()) => ProbeResult {
            id: "lifecycle.rename_while_locked".into(),
            category: "C".into(),
            title: "Rename-While-Locked Behavior".into(),
            api: api_label,
            observed: Observed::Allowed,
            verdict: Verdict::SemanticInfo,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: None,
            summary: "Peer renamed locked file (allowed under POSIX and Windows with FILE_SHARE_DELETE).".into(),
            metrics: vec![],
        },
        Err(RpcError::RemoteSys(e)) => ProbeResult {
            id: "lifecycle.rename_while_locked".into(),
            category: "C".into(),
            title: "Rename-While-Locked Behavior".into(),
            api: api_label,
            observed: Observed::Blocked,
            verdict: Verdict::SemanticInfo,
            latency_us: t0.elapsed().as_micros() as u64,
            raw_error: Some(e.to_string()),
            summary: format!("Peer blocked from renaming locked file ({}).", e.kind.as_str()),
            metrics: vec![],
        },
        Err(e) => c_err("lifecycle.rename_while_locked", "Rename-While-Locked Behavior", &api_label, t0, e.to_string()),
    }
}
