//! `lockgauge diff <baseline.json> <target.json>` regression detector.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::json::{JsonValue, parse_json};

#[derive(Clone, Debug)]
pub struct DiffSummary {
    pub regressions: usize,
    pub improvements: usize,
    pub changes: usize,
    pub rendered: String,
}

fn verdict_rank(v: &str) -> u8 {
    match v {
        "PASS" => 0,
        "SEMANTIC_INFO" => 1,
        "SKIPPED" | "UNSUPPORTED" => 2,
        "QUIRK_WARN" => 3,
        "BROKEN_DANGEROUS" => 4,
        _ => 2,
    }
}

fn profile_rank(s: &str) -> u8 {
    match s {
        "SAFE" => 0,
        "DEGRADED" => 1,
        "UNSAFE" => 2,
        _ => 1,
    }
}

pub fn diff_files(baseline_path: &Path, target_path: &Path) -> Result<DiffSummary, String> {
    let base_raw = fs::read_to_string(baseline_path)
        .map_err(|e| format!("failed reading {}: {e}", baseline_path.display()))?;
    let tgt_raw = fs::read_to_string(target_path)
        .map_err(|e| format!("failed reading {}: {e}", target_path.display()))?;
    let base_json = parse_json(&base_raw).map_err(|e| format!("invalid baseline JSON: {e}"))?;
    let tgt_json = parse_json(&tgt_raw).map_err(|e| format!("invalid target JSON: {e}"))?;
    Ok(diff_reports(&base_json, &tgt_json))
}

pub fn diff_reports(base: &JsonValue, target: &JsonValue) -> DiffSummary {
    let mut out = String::new();
    let mut regressions = 0usize;
    let mut improvements = 0usize;
    let mut changes = 0usize;

    let env_label = |v: &JsonValue| -> String {
        let os = v.get("environment").and_then(|e| e.get("os")).and_then(|x| x.as_str()).unwrap_or("?");
        let fs = v.get("environment").and_then(|e| e.get("fs_type")).and_then(|x| x.as_str()).unwrap_or("?");
        let dial = v.get("environment").and_then(|e| e.get("protocol_dialect")).and_then(|x| x.as_str()).unwrap_or("?");
        format!("{os}/{fs} [{dial}]")
    };

    out.push_str("LockGauge Environment Diff\n");
    out.push_str(&format!("  Baseline: {}\n", env_label(base)));
    out.push_str(&format!("  Target:   {}\n", env_label(target)));
    out.push_str("──────────────────────────────────────────────────────────────────────────────\n");

    let mut base_probes: HashMap<&str, (&str, &str)> = HashMap::new();
    if let Some(arr) = base.get("probes").and_then(JsonValue::as_array) {
        for item in arr {
            if let Some(id) = item.get("id").and_then(JsonValue::as_str) {
                let obs = item.get("observed").and_then(JsonValue::as_str).unwrap_or("?");
                let ver = item.get("verdict").and_then(JsonValue::as_str).unwrap_or("?");
                base_probes.insert(id, (obs, ver));
            }
        }
    }

    out.push_str("Probe Deltas:\n");
    let mut probe_delta_found = false;
    if let Some(arr) = target.get("probes").and_then(JsonValue::as_array) {
        for item in arr {
            let Some(id) = item.get("id").and_then(JsonValue::as_str) else {
                continue;
            };
            let t_obs = item.get("observed").and_then(JsonValue::as_str).unwrap_or("?");
            let t_ver = item.get("verdict").and_then(JsonValue::as_str).unwrap_or("?");
            let (b_obs, b_ver) = base_probes.get(id).copied().unwrap_or(("MISSING", "MISSING"));
            if (b_obs, b_ver) != (t_obs, t_ver) {
                probe_delta_found = true;
                changes += 1;
                let tag = if verdict_rank(t_ver) > verdict_rank(b_ver) {
                    regressions += 1;
                    "[REGRESSION] "
                } else if verdict_rank(t_ver) < verdict_rank(b_ver) {
                    improvements += 1;
                    "[IMPROVED]   "
                } else {
                    "[CHANGED]    "
                };
                out.push_str(&format!(
                    "  {tag} {id:<34} {b_obs}/{b_ver}  ->  {t_obs}/{t_ver}\n"
                ));
            }
        }
    }
    if !probe_delta_found {
        out.push_str("  (identical across all probes)\n");
    }

    out.push_str("\nWorkload Profile Deltas:\n");
    let mut base_profs: HashMap<&str, &str> = HashMap::new();
    if let Some(arr) = base.get("profiles").and_then(JsonValue::as_array) {
        for item in arr {
            if let (Some(id), Some(st)) = (
                item.get("id").and_then(JsonValue::as_str),
                item.get("status").and_then(JsonValue::as_str),
            ) {
                base_profs.insert(id, st);
            }
        }
    }
    let mut prof_delta_found = false;
    if let Some(arr) = target.get("profiles").and_then(JsonValue::as_array) {
        for item in arr {
            let Some(id) = item.get("id").and_then(JsonValue::as_str) else {
                continue;
            };
            let t_st = item.get("status").and_then(JsonValue::as_str).unwrap_or("?");
            let b_st = base_profs.get(id).copied().unwrap_or("MISSING");
            if b_st != t_st {
                prof_delta_found = true;
                changes += 1;
                let tag = if profile_rank(t_st) > profile_rank(b_st) {
                    regressions += 1;
                    "[REGRESSION] "
                } else {
                    improvements += 1;
                    "[IMPROVED]   "
                };
                out.push_str(&format!("  {tag} {id:<24} {b_st} -> {t_st}\n"));
            }
        }
    }
    if !prof_delta_found {
        out.push_str("  (identical across all workload profiles)\n");
    }

    // Compare lock acquisition p95 latency when both reports include `cross.latency_percentiles`.
    let extract_p95 = |v: &JsonValue| -> Option<i64> {
        v.get("probes")?
            .as_array()?
            .iter()
            .find(|p| p.get("id").and_then(JsonValue::as_str) == Some("cross.latency_percentiles"))?
            .get("metrics")?
            .get("p95_us")?
            .as_i64()
    };
    if let (Some(b_p95), Some(t_p95)) = (extract_p95(base), extract_p95(target)) {
        out.push_str("\nLatency Delta (p95):\n");
        let threshold = b_p95.max(1).saturating_mul(10);
        if t_p95 >= 1_000 && t_p95 >= threshold {
            changes += 1;
            regressions += 1;
            out.push_str(&format!(
                "  [REGRESSION]  lock p95 latency {b_p95}us -> {t_p95}us (>=10x slower & >=1ms)\n"
            ));
        } else {
            out.push_str(&format!(
                "  [INFO]        lock p95 latency {b_p95}us -> {t_p95}us\n"
            ));
        }
    }

    out.push_str(&format!(
        "\nSummary: {changes} change(s), {regressions} regression(s), {improvements} improvement(s).\n"
    ));

    DiffSummary {
        regressions,
        improvements,
        changes,
        rendered: out,
    }
}
