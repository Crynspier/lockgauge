//! Fault-injection tests proving LockGauge deterministically detects:
//! 1. Silent no-op lock mounts (e.g. NFS nolock / broken FUSE) -> BROKEN_DANGEROUS + UNSAFE + exit 2
//! 2. Stale read cache after lock handoff -> BROKEN_DANGEROUS + remediation hint
//! 3. Hung / timed-out worker -> TIMEOUT + exit 3 (EXIT_INCONCLUSIVE)

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use lockgauge::cli::{EXIT_INCONCLUSIVE, EXIT_POLICY_FAIL, evaluate_check_exit_code};
use lockgauge::crypto;
use lockgauge::probes::{Observed, RunOptions, Verdict};
use lockgauge::profiles::ProfileStatus;
use lockgauge::transport::{RpcError, RpcSession, WorkerClient, split_seq_tag};
use lockgauge::worker::WorkerEngine;

fn make_temp_dir(tag: &str) -> PathBuf {
    let id = crypto::random_hex(6).expect("rng");
    let dir = std::env::temp_dir().join(format!("lockgauge-fi-{tag}-{id}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Mock worker that delegates real file ops to `WorkerEngine`, EXCEPT `LOCK` silently returns `OK`
/// (simulating an NFS `nolock` or broken FUSE filesystem that accepts locks as no-ops!).
struct NoOpLockWorker {
    engine: WorkerEngine,
}

impl WorkerClient for NoOpLockWorker {
    fn raw_command(&mut self, cmd: &str, _timeout: Duration) -> Result<String, RpcError> {
        let (seq, body) = split_seq_tag(cmd);
        if body.starts_with("LOCK ") {
            return Ok(match seq {
                Some(s) => format!("@{s} OK"),
                None => "OK".to_string(),
            });
        }
        let (reply, _) = self.engine.handle_line(cmd);
        Ok(reply)
    }

    fn shutdown(&mut self) {
        self.engine.close_all();
    }
}

#[test]
fn fault_injection_detects_silent_noop_locks() {
    let dir = make_temp_dir("noop");
    let worker = NoOpLockWorker {
        engine: WorkerEngine::new(dir.clone(), None),
    };
    let mut rpc = RpcSession::new(Box::new(worker), Duration::from_secs(3));
    let opts = RunOptions {
        skip_crash_test: true,
        stress_iters: 0,
        probe_timeout: Duration::from_secs(3),
        cross_boundary: true,
        transport_name: "mock_noop".to_string(),
    };

    let report = lockgauge::execute_session(&dir, &mut rpc, &opts, false)
        .expect("execute noop fault injection");

    let ex_ex = report.probes.iter().find(|p| p.id == "core.ex_vs_ex").unwrap();
    assert_eq!(ex_ex.observed, Observed::Allowed);
    assert_eq!(ex_ex.verdict, Verdict::BrokenDangerous);

    let sh_ex = report.probes.iter().find(|p| p.id == "core.sh_vs_ex").unwrap();
    assert_eq!(sh_ex.verdict, Verdict::BrokenDangerous);

    let sqlite_rb = report
        .profiles
        .iter()
        .find(|p| p.id == "sqlite-rollback")
        .unwrap();
    assert_eq!(sqlite_rb.status, ProfileStatus::Unsafe);

    let exit = evaluate_check_exit_code(&report, Some("sqlite-rollback"), &[], false);
    assert_eq!(exit, EXIT_POLICY_FAIL);

    assert!(
        report
            .remediations
            .iter()
            .any(|r| r.trigger.contains("core.ex_vs_ex")),
        "expected remediation hint for silent no-op lock"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Mock worker that returns stale zero bytes on `READ` (simulating stale NFS/SMB attribute/data cache).
struct StaleCacheWorker {
    engine: WorkerEngine,
}

impl WorkerClient for StaleCacheWorker {
    fn raw_command(&mut self, cmd: &str, _timeout: Duration) -> Result<String, RpcError> {
        let (seq, body) = split_seq_tag(cmd);
        if body.starts_with("READ ") {
            return Ok(match seq {
                Some(s) => format!("@{s} OK 0000000000000000"),
                None => "OK 0000000000000000".to_string(),
            });
        }
        let (reply, _) = self.engine.handle_line(cmd);
        Ok(reply)
    }

    fn shutdown(&mut self) {
        self.engine.close_all();
    }
}

#[test]
fn fault_injection_detects_stale_cache_after_lock_handoff() {
    let dir = make_temp_dir("stale");
    let worker = StaleCacheWorker {
        engine: WorkerEngine::new(dir.clone(), None),
    };
    let mut rpc = RpcSession::new(Box::new(worker), Duration::from_secs(3));
    let opts = RunOptions {
        skip_crash_test: true,
        stress_iters: 0,
        probe_timeout: Duration::from_secs(3),
        cross_boundary: true,
        transport_name: "mock_stale".to_string(),
    };

    let report = lockgauge::execute_session(&dir, &mut rpc, &opts, false)
        .expect("execute stale cache fault injection");

    let coh = report
        .probes
        .iter()
        .find(|p| p.id == "coherence.lock_handoff_data")
        .unwrap();
    assert_eq!(coh.observed, Observed::Stale);
    assert_eq!(coh.verdict, Verdict::BrokenDangerous);

    assert!(
        report
            .remediations
            .iter()
            .any(|r| r.trigger.contains("coherence.lock_handoff_data")),
        "expected remediation hint for stale cache"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fault_injection_timeout_returns_inconclusive_exit_code() {
    let dir = make_temp_dir("timeout_check");
    let opts = RunOptions {
        skip_crash_test: true,
        stress_iters: 0,
        probe_timeout: Duration::from_secs(3),
        cross_boundary: false,
        transport_name: "local_pipe".to_string(),
    };
    let mut report = lockgauge::run_local_probe_with_exe(
        &dir,
        &opts,
        false,
        std::path::Path::new(env!("CARGO_BIN_EXE_lockgauge")),
    )
    .expect("baseline local");
    report.probes[0].observed = Observed::Timeout;
    let code = evaluate_check_exit_code(&report, Some("sqlite-rollback"), &[], false);
    assert_eq!(code, EXIT_INCONCLUSIVE);
    let _ = fs::remove_dir_all(&dir);
}

/// Simulates a worker that times out on command #1 and delivers command #1's late reply
/// right ahead of command #2's reply — proving `@seq` framing prevents protocol desync.
struct LateReplyMockWorker {
    queued: std::collections::VecDeque<String>,
    timed_out_first: bool,
}

impl WorkerClient for LateReplyMockWorker {
    fn raw_command(&mut self, cmd: &str, _timeout: Duration) -> Result<String, RpcError> {
        let (seq, body) = split_seq_tag(cmd);
        let seq = seq.expect("RpcSession must send @seq tag");
        if !self.timed_out_first {
            self.timed_out_first = true;
            // Queue the stale reply to arrive on the NEXT read!
            self.queued.push_back(format!("@{seq} OK STALE_REPLY"));
            return Err(RpcError::Timeout("simulated slow blocking syscall".into()));
        }
        let reply = if body == "PING" {
            format!("@{seq} OK PONG")
        } else {
            format!("@{seq} OK")
        };
        self.queued.push_back(reply);
        Ok(self.queued.pop_front().unwrap())
    }

    fn recv_next(&mut self, _timeout: Duration) -> Result<String, RpcError> {
        self.queued
            .pop_front()
            .ok_or_else(|| RpcError::Timeout("empty queue".into()))
    }

    fn shutdown(&mut self) {}
}

#[test]
fn fault_injection_rpc_recovers_after_timeout_stale_reply() {
    let mock = LateReplyMockWorker {
        queued: std::collections::VecDeque::new(),
        timed_out_first: false,
    };
    let mut rpc = RpcSession::new(Box::new(mock), Duration::from_secs(2));

    // Command 1 times out, leaving "@1 OK STALE_REPLY" queued in the transport.
    assert!(matches!(rpc.ping(), Err(RpcError::Timeout(_))));

    // Command 2 MUST discard "@1 OK STALE_REPLY" and cleanly receive "@2 OK PONG"!
    rpc.ping()
        .expect("RpcSession should drain stale @1 reply and stay synchronized on @2");
}
