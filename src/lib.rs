//! LockGauge library root — exposes all core modules cleanly for both the CLI binary
//! and integration/fault-injection test suites.

pub mod cli;
pub mod crypto;
pub mod fingerprint;
pub mod json;
pub mod probes;
pub mod profiles;
pub mod report;
pub mod sys;
pub mod transport;
pub mod worker;
pub mod workspace;

use std::path::Path;
use std::time::Instant;

use crate::fingerprint::EnvFingerprint;
use crate::probes::{RunOptions, run_all_probes};
use crate::profiles::{evaluate_all_profiles, generate_remediations};
use crate::report::{FullReport, LOCKGAUGE_VERSION, SCHEMA_VERSION};
use crate::transport::RpcSession;
use crate::workspace::ProbeWorkspace;

/// Executes a full 28-probe LockGauge session against `target_dir` using any `RpcSession`
/// (local pipe, exec bridge, authenticated TCP, file rendezvous, or mock fault-injection worker).
pub fn execute_session(
    target_dir: &Path,
    rpc: &mut RpcSession,
    opts: &RunOptions,
    include_local_meta: bool,
) -> Result<FullReport, String> {
    let started = Instant::now();
    let ws = ProbeWorkspace::create(target_dir)?;
    let env_fp = EnvFingerprint::collect(target_dir, include_local_meta);

    let (peer_info, probes) = run_all_probes(&ws, rpc, opts)?;
    let av_hits = ws.av_interferer_hits();
    let profiles = evaluate_all_profiles(&env_fp, &probes, opts.cross_boundary);
    let remediations = generate_remediations(&env_fp, &probes, av_hits);

    let mode = if opts.cross_boundary {
        "cross_boundary".to_string()
    } else {
        "local".to_string()
    };

    Ok(FullReport {
        schema_version: SCHEMA_VERSION.to_string(),
        tool_version: LOCKGAUGE_VERSION.to_string(),
        mode,
        transport: opts.transport_name.clone(),
        duration_ms: started.elapsed().as_millis() as u64,
        av_interferer_hits: av_hits,
        environment: env_fp,
        peer: peer_info,
        probes,
        profiles,
        remediations,
    })
}

/// Convenience helper for local mode (`lockgauge probe <dir>`).
pub fn run_local_probe(
    target_dir: &Path,
    opts: &RunOptions,
    include_local_meta: bool,
) -> Result<FullReport, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    run_local_probe_with_exe(target_dir, opts, include_local_meta, &exe)
}

/// Local mode using an explicit `lockgauge` executable path (useful for embedding & test harnesses).
pub fn run_local_probe_with_exe(
    target_dir: &Path,
    opts: &RunOptions,
    include_local_meta: bool,
    worker_exe: &Path,
) -> Result<FullReport, String> {
    let started = Instant::now();
    let ws = ProbeWorkspace::create(target_dir)?;
    let env_fp = EnvFingerprint::collect(target_dir, include_local_meta);

    let client = transport::local_pipe::LocalPipeClient::spawn_with_exe(worker_exe, ws.root())
        .map_err(|e| format!("failed launching local worker: {e}"))?;
    let mut rpc = RpcSession::new(Box::new(client), opts.probe_timeout);
    let res = run_all_probes(&ws, &mut rpc, opts);
    rpc.shutdown();

    let (peer_info, probes) = res?;
    let av_hits = ws.av_interferer_hits();
    let profiles = evaluate_all_profiles(&env_fp, &probes, false);
    let remediations = generate_remediations(&env_fp, &probes, av_hits);

    Ok(FullReport {
        schema_version: SCHEMA_VERSION.to_string(),
        tool_version: LOCKGAUGE_VERSION.to_string(),
        mode: "local".to_string(),
        transport: "local_pipe".to_string(),
        duration_ms: started.elapsed().as_millis() as u64,
        av_interferer_hits: av_hits,
        environment: env_fp,
        peer: peer_info,
        probes,
        profiles,
        remediations,
    })
}
