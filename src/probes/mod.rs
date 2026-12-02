//! 28-probe behavioral test suite organized into 6 categories (A–F) with two-axis classification
//! (`Observed` behavior vs `Verdict` conformance).

pub mod coherence;
pub mod core;
pub mod cross;
pub mod interop;
pub mod lifecycle;
pub mod ranges;

use std::time::Duration;

use crate::json::JsonValue;
use crate::sys::{LockApi, primary_byte_range_api};
use crate::transport::{PeerInfo, RpcSession};
use crate::workspace::ProbeWorkspace;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Observed {
    Blocked,
    Allowed,
    Released,
    Held,
    Split,
    NoSplit,
    Coherent,
    Stale,
    Verified,
    Mismatch,
    Measured,
    Error,
    Timeout,
    Unsupported,
    Skipped,
}

impl Observed {
    pub fn as_str(self) -> &'static str {
        match self {
            Observed::Blocked => "BLOCKED",
            Observed::Allowed => "ALLOWED",
            Observed::Released => "RELEASED",
            Observed::Held => "HELD",
            Observed::Split => "SPLIT",
            Observed::NoSplit => "NO_SPLIT",
            Observed::Coherent => "COHERENT",
            Observed::Stale => "STALE",
            Observed::Verified => "VERIFIED",
            Observed::Mismatch => "MISMATCH",
            Observed::Measured => "MEASURED",
            Observed::Error => "ERROR",
            Observed::Timeout => "TIMEOUT",
            Observed::Unsupported => "UNSUPPORTED",
            Observed::Skipped => "SKIPPED",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    SemanticInfo,
    QuirkWarn,
    BrokenDangerous,
    Unsupported,
    Skipped,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::SemanticInfo => "SEMANTIC_INFO",
            Verdict::QuirkWarn => "QUIRK_WARN",
            Verdict::BrokenDangerous => "BROKEN_DANGEROUS",
            Verdict::Unsupported => "UNSUPPORTED",
            Verdict::Skipped => "SKIPPED",
        }
    }

    pub fn severity_rank(self) -> u8 {
        match self {
            Verdict::Pass => 0,
            Verdict::SemanticInfo => 1,
            Verdict::Skipped | Verdict::Unsupported => 2,
            Verdict::QuirkWarn => 3,
            Verdict::BrokenDangerous => 4,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProbeResult {
    pub id: String,
    pub category: String,
    pub title: String,
    pub api: String,
    pub observed: Observed,
    pub verdict: Verdict,
    pub latency_us: u64,
    pub raw_error: Option<String>,
    pub summary: String,
    pub metrics: Vec<(String, JsonValue)>,
}

impl ProbeResult {
    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("id", JsonValue::str_val(&self.id)),
            ("category", JsonValue::str_val(&self.category)),
            ("title", JsonValue::str_val(&self.title)),
            ("api", JsonValue::str_val(&self.api)),
            ("observed", JsonValue::str_val(self.observed.as_str())),
            ("verdict", JsonValue::str_val(self.verdict.as_str())),
            ("latency_us", JsonValue::Int(self.latency_us as i64)),
            (
                "raw_error",
                match &self.raw_error {
                    Some(e) => JsonValue::str_val(e),
                    None => JsonValue::Null,
                },
            ),
            ("summary", JsonValue::str_val(&self.summary)),
        ];
        if !self.metrics.is_empty() {
            fields.push(("metrics", JsonValue::Object(self.metrics.clone())));
        }
        JsonValue::obj(fields)
    }
}

#[derive(Clone, Debug)]
pub struct RunOptions {
    pub skip_crash_test: bool,
    pub stress_iters: u32,
    pub probe_timeout: Duration,
    pub cross_boundary: bool,
    pub transport_name: String,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            skip_crash_test: false,
            stress_iters: 25,
            probe_timeout: Duration::from_secs(5),
            cross_boundary: false,
            transport_name: "local_pipe".to_string(),
        }
    }
}

pub struct ProbeContext<'a> {
    pub ws: &'a ProbeWorkspace,
    pub rpc: &'a mut RpcSession,
    pub local_api: LockApi,
    pub remote_api: LockApi,
    pub peer_info: PeerInfo,
    pub opts: &'a RunOptions,
}

impl<'a> ProbeContext<'a> {
    pub fn reset_peer(&mut self) {
        let _ = self.rpc.close_all();
    }
}

/// Runs the complete 28-probe LockGauge suite in deterministic order.
/// Performs the Canary Storage-Identity Handshake first and aborts early if peers point at different mounts.
pub fn run_all_probes(
    ws: &ProbeWorkspace,
    rpc: &mut RpcSession,
    opts: &RunOptions,
) -> Result<(PeerInfo, Vec<ProbeResult>), String> {
    let peer_info = rpc
        .hello()
        .map_err(|e| format!("peer HELLO failed: {e}"))?;

    if opts.cross_boundary {
        rpc.attach_run(ws.run_id())
            .map_err(|e| format!("peer ATTACH {} failed: {e}", ws.run_id()))?;
    }

    let local_api = primary_byte_range_api();
    let remote_api = peer_info
        .apis
        .iter()
        .copied()
        .find(|a| a.supports_byte_ranges())
        .or_else(|| peer_info.apis.first().copied())
        .unwrap_or(local_api);

    let mut ctx = ProbeContext {
        ws,
        rpc,
        local_api,
        remote_api,
        peer_info: peer_info.clone(),
        opts,
    };

    let mut results = Vec::with_capacity(28);

    // Pre-flight Canary Guard (Probe 25, executed first so wrong-mount errors abort cleanly!)
    let canary = cross::probe_canary_mount_identity(&mut ctx);
    let canary_failed = canary.verdict == Verdict::BrokenDangerous;
    if canary_failed {
        return Err(format!(
            "ERR_DIFFERENT_MOUNT: {}",
            canary.summary
        ));
    }

    // Category A: Core Exclusion & Transitions (6)
    results.extend(core::run_all(&mut ctx));
    // Category B: Byte-Range & 64-bit Mechanics (5)
    results.extend(ranges::run_all(&mut ctx));
    // Category C: Descriptor, Thread & Process Lifecycle (6)
    results.extend(lifecycle::run_all(&mut ctx));
    // Category D: Cross-API & Mandatory Modes (4)
    results.extend(interop::run_all(&mut ctx));
    // Category E: Data, Lockfile & Mmap Coherence (3)
    results.extend(coherence::run_all(&mut ctx));
    // Category F: Cross-Boundary & Contention (4: Canary + Bidir + Latency + Stress)
    results.push(canary);
    results.extend(cross::run_remaining(&mut ctx));

    ctx.reset_peer();
    Ok((peer_info, results))
}
