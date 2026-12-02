//! JSON schema determinism, PII redaction, and regression diff tests.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use lockgauge::crypto;
use lockgauge::json::{JsonValue, parse_json};
use lockgauge::probes::RunOptions;
use lockgauge::report::diff::diff_reports;
use lockgauge::report::html::render_html_matrix;

fn make_secret_named_dir() -> PathBuf {
    let id = crypto::random_hex(4).expect("rng");
    let dir = std::env::temp_dir().join(format!("SUPER_SECRET_CORP_FINANCE_{id}"));
    fs::create_dir_all(&dir).expect("create secret temp dir");
    dir
}

#[test]
fn json_export_redacts_paths_by_default_and_has_28_unique_probes() {
    let dir = make_secret_named_dir();
    let opts = RunOptions {
        skip_crash_test: true,
        stress_iters: 5,
        probe_timeout: Duration::from_secs(5),
        cross_boundary: false,
        transport_name: "local_pipe".to_string(),
    };
    let bin = std::path::Path::new(env!("CARGO_BIN_EXE_lockgauge"));
    let report = lockgauge::run_local_probe_with_exe(&dir, &opts, false, bin).expect("run local probe");
    let json_text = report.to_json().to_json_pretty();

    // PII Redaction guarantee: target directory name MUST NOT appear anywhere in default JSON!
    assert!(
        !json_text.contains("SUPER_SECRET_CORP_FINANCE"),
        "PII LEAK: raw path leaked into redacted JSON!"
    );

    let parsed = parse_json(&json_text).expect("valid JSON");
    assert_eq!(
        parsed
            .get("environment")
            .and_then(|e| e.get("redacted"))
            .and_then(|b| b.as_bool()),
        Some(true)
    );
    assert!(
        parsed
            .get("environment")
            .and_then(|e| e.get("local_target_path"))
            .is_none()
    );

    // Exactly 28 unique probe IDs
    let probes = parsed.get("probes").and_then(JsonValue::as_array).unwrap();
    assert_eq!(probes.len(), 28);
    let ids: HashSet<&str> = probes
        .iter()
        .filter_map(|p| p.get("id").and_then(JsonValue::as_str))
        .collect();
    assert_eq!(ids.len(), 28, "duplicate probe IDs found");

    // Opt-in `--include-local-meta` DOES include local_target_path
    let report_unredacted = lockgauge::run_local_probe_with_exe(&dir, &opts, true, bin).expect("run unredacted");
    let text_unredacted = report_unredacted.to_json().to_json_compact();
    assert!(text_unredacted.contains("SUPER_SECRET_CORP_FINANCE"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diff_detects_regressions_and_html_escapes_script_injection() {
    let base = JsonValue::obj(vec![
        (
            "environment",
            JsonValue::obj(vec![
                ("os", JsonValue::str_val("linux")),
                ("fs_type", JsonValue::str_val("ext4")),
                ("protocol_dialect", JsonValue::str_val("linux_ext4")),
            ]),
        ),
        (
            "probes",
            JsonValue::Array(vec![JsonValue::obj(vec![
                ("id", JsonValue::str_val("core.ex_vs_ex")),
                ("observed", JsonValue::str_val("BLOCKED")),
                ("verdict", JsonValue::str_val("PASS")),
            ])]),
        ),
        (
            "profiles",
            JsonValue::Array(vec![JsonValue::obj(vec![
                ("id", JsonValue::str_val("sqlite-rollback")),
                ("status", JsonValue::str_val("SAFE")),
            ])]),
        ),
    ]);

    let target = JsonValue::obj(vec![
        (
            "environment",
            JsonValue::obj(vec![
                ("os", JsonValue::str_val("linux")),
                ("fs_type", JsonValue::str_val("nfs</script><script>alert(1)</script>")),
                ("protocol_dialect", JsonValue::str_val("nfs_nolock")),
            ]),
        ),
        (
            "probes",
            JsonValue::Array(vec![JsonValue::obj(vec![
                ("id", JsonValue::str_val("core.ex_vs_ex")),
                ("observed", JsonValue::str_val("ALLOWED")),
                ("verdict", JsonValue::str_val("BROKEN_DANGEROUS")),
            ])]),
        ),
        (
            "profiles",
            JsonValue::Array(vec![JsonValue::obj(vec![
                ("id", JsonValue::str_val("sqlite-rollback")),
                ("status", JsonValue::str_val("UNSAFE")),
            ])]),
        ),
    ]);

    let d = diff_reports(&base, &target);
    assert_eq!(d.regressions, 2);
    assert_eq!(d.improvements, 0);
    assert!(d.rendered.contains("[REGRESSION]"));

    let html = render_html_matrix(&[base, target]);
    assert!(
        !html.contains("</script><script>alert(1)"),
        "XSS payload was not neutralized in inline JSON"
    );
}

#[test]
fn diff_detects_severe_p95_latency_regression_without_microsecond_noise() {
    let make = |p95: i64| {
        JsonValue::obj(vec![
            (
                "environment",
                JsonValue::obj(vec![
                    ("os", JsonValue::str_val("linux")),
                    ("fs_type", JsonValue::str_val("ext4")),
                    ("protocol_dialect", JsonValue::str_val("linux_ext4")),
                ]),
            ),
            (
                "probes",
                JsonValue::Array(vec![JsonValue::obj(vec![
                    ("id", JsonValue::str_val("cross.latency_percentiles")),
                    ("observed", JsonValue::str_val("MEASURED")),
                    ("verdict", JsonValue::str_val("PASS")),
                    (
                        "metrics",
                        JsonValue::obj(vec![("p95_us", JsonValue::Int(p95))]),
                    ),
                ])]),
            ),
            ("profiles", JsonValue::Array(vec![])),
        ])
    };

    // Tiny microsecond jitter (5us -> 60us) MUST NOT count as a regression
    let ok_diff = diff_reports(&make(5), &make(60));
    assert_eq!(ok_diff.regressions, 0);

    // Severe stall (5us -> 25000us = 25ms) MUST be flagged as a latency regression
    let bad_diff = diff_reports(&make(5), &make(25_000));
    assert_eq!(bad_diff.regressions, 1);
    assert!(bad_diff.rendered.contains("lock p95 latency 5us -> 25000us"));
}
