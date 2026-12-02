//! End-to-end integration tests across all 4 transports, CLI subcommands,
//! canary mismatch protection, auth rejection, cleanup guarantees, diff, and HTML report.

use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::Duration;

use lockgauge::crypto;
use lockgauge::json::parse_json;
use lockgauge::probes::RunOptions;
use lockgauge::transport::{
    RpcSession,
    auth_tcp::{AuthTcpClient, serve_connection},
    file_rendezvous::{FileRendezvousClient, run_file_rendezvous_worker},
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_lockgauge")
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let id = crypto::random_hex(6).expect("rng");
    let dir = std::env::temp_dir().join(format!("lockgauge-it-{tag}-{id}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn e2e_local_probe_cleanup_and_json() {
    let dir = make_temp_dir("local");
    let json_path = dir.join("out.json");
    let output = Command::new(bin())
        .args(["probe"])
        .arg(&dir)
        .args(["--json-out"])
        .arg(&json_path)
        .output()
        .expect("run lockgauge probe");

    assert!(
        output.status.success(),
        "probe failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Ensure no leaked `.lockgauge-*` workspace remains after exit
    let leaked: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".lockgauge-"))
        .collect();
    assert!(leaked.is_empty(), "leaked workspace dirs: {leaked:?}");

    let raw = fs::read_to_string(&json_path).expect("read json");
    let parsed = parse_json(&raw).expect("parse json");
    assert_eq!(
        parsed.get("schema_version").and_then(|v| v.as_str()),
        Some("1.0")
    );
    let probes = parsed
        .get("probes")
        .and_then(|v| v.as_array())
        .expect("probes array");
    assert_eq!(probes.len(), 28, "expected all 28 probes");

    let profiles = parsed
        .get("profiles")
        .and_then(|v| v.as_array())
        .expect("profiles array");
    assert_eq!(profiles.len(), 6, "expected 6 workload profiles");

    // Verify zero lost updates in stress probe
    let stress = probes
        .iter()
        .find(|p| p.get("id").and_then(|x| x.as_str()) == Some("cross.stress_lost_update"))
        .expect("stress probe");
    assert_eq!(
        stress.get("verdict").and_then(|v| v.as_str()),
        Some("PASS"),
        "stress probe failed: {stress:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_check_gate_and_html_report() {
    let dir = make_temp_dir("check");
    let report_json = dir.join("r1.json");
    let matrix_html = dir.join("matrix.html");

    let out = Command::new(bin())
        .args(["check"])
        .arg(&dir)
        .args(["--profile", "sqlite-rollback", "--json-out"])
        .arg(&report_json)
        .output()
        .expect("run lockgauge check");
    assert_eq!(
        out.status.code(),
        Some(0),
        "sqlite-rollback check failed on local FS: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Generate HTML matrix from the JSON report
    let rep = Command::new(bin())
        .args(["report"])
        .arg(&report_json)
        .args(["--html"])
        .arg(&matrix_html)
        .output()
        .expect("run lockgauge report");
    assert!(rep.status.success());
    let html_content = fs::read_to_string(&matrix_html).expect("read html");
    assert!(html_content.contains("LockGauge Compatibility Matrix"));
    assert!(html_content.contains("sqlite-rollback"));

    // Diff report against itself -> 0 regressions, exit 0
    let diff = Command::new(bin())
        .args(["diff"])
        .arg(&report_json)
        .arg(&report_json)
        .arg("--fail-on-regression")
        .output()
        .expect("run lockgauge diff");
    assert_eq!(diff.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&diff.stdout).contains("0 regression(s)"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_exec_bridge_transport() {
    let dir = make_temp_dir("exec");
    let exec_cmd = format!("\"{}\" --worker \"{}\"", bin(), dir.display());
    let out = Command::new(bin())
        .args(["cross"])
        .arg(&dir)
        .args(["--exec", &exec_cmd, "--stress", "15", "--json"])
        .output()
        .expect("run lockgauge cross --exec");

    assert!(
        out.status.success(),
        "exec bridge failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = parse_json(&String::from_utf8_lossy(&out.stdout)).expect("parse cross json");
    assert_eq!(
        parsed.get("transport").and_then(|v| v.as_str()),
        Some("exec_bridge")
    );
    assert_eq!(
        parsed
            .get("probes")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(28)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_auth_tcp_valid_and_rejected_token() {
    let dir = make_temp_dir("tcp");
    let token = "super-secret-session-token-123";
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().unwrap().to_string();

    // 1. Wrong token MUST be rejected cleanly!
    let dir_bad = dir.clone();
    let srv_bad = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept bad");
        let _ = serve_connection(stream, &dir_bad, token);
        listener
    });
    let bad_conn = AuthTcpClient::connect(&addr, "wrong-token", Duration::from_secs(3));
    assert!(bad_conn.is_err(), "expected invalid token to be rejected");
    let listener = srv_bad.join().expect("join bad server");

    // 2. Valid token completes full 28-probe cross-boundary run!
    let dir_ok = dir.clone();
    let srv_ok = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept ok");
        serve_connection(stream, &dir_ok, token)
    });

    let client =
        AuthTcpClient::connect(&addr, token, Duration::from_secs(5)).expect("connect valid tcp");
    let mut rpc = RpcSession::new(Box::new(client), Duration::from_secs(5));
    let opts = RunOptions {
        skip_crash_test: false,
        stress_iters: 15,
        probe_timeout: Duration::from_secs(5),
        cross_boundary: true,
        transport_name: "auth_tcp".to_string(),
    };
    let report =
        lockgauge::execute_session(&dir, &mut rpc, &opts, false).expect("tcp execute_session");
    rpc.shutdown();
    let _ = srv_ok.join();

    assert_eq!(report.probes.len(), 28);
    let canary = report
        .probes
        .iter()
        .find(|p| p.id == "cross.canary_mount_identity")
        .unwrap();
    assert_eq!(canary.verdict, lockgauge::probes::Verdict::Pass);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_file_rendezvous_transport() {
    let dir = make_temp_dir("rdv");
    let session_id = "test_sess_1";
    let token = "rdv-secret-key";

    let dir_w = dir.clone();
    let worker_handle = thread::spawn(move || {
        run_file_rendezvous_worker(&dir_w, session_id, token, Duration::from_secs(15))
    });

    let client = FileRendezvousClient::create(&dir, session_id, token).expect("create rdv client");
    let mut rpc = RpcSession::new(Box::new(client), Duration::from_secs(8));
    let opts = RunOptions {
        skip_crash_test: true,
        stress_iters: 10,
        probe_timeout: Duration::from_secs(8),
        cross_boundary: true,
        transport_name: "file_rendezvous".to_string(),
    };
    let report = lockgauge::execute_session(&dir, &mut rpc, &opts, false)
        .expect("file rendezvous execute_session");
    rpc.shutdown();
    let w_res = worker_handle.join().expect("join rdv worker");
    assert!(w_res.is_ok(), "rdv worker failed: {w_res:?}");
    assert_eq!(report.probes.len(), 28);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_canary_aborts_on_different_mount_dirs() {
    let dir_a = make_temp_dir("canary_a");
    let dir_b = make_temp_dir("canary_b");

    // Exec bridge points peer at dir_b while coordinator probes dir_a!
    let exec_cmd = format!("\"{}\" --worker \"{}\"", bin(), dir_b.display());
    let out = Command::new(bin())
        .args(["cross"])
        .arg(&dir_a)
        .args(["--exec", &exec_cmd])
        .output()
        .expect("run mismatched cross");

    assert_eq!(
        out.status.code(),
        Some(1),
        "mismatched directories MUST fail cleanly"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ERR_DIFFERENT_MOUNT"),
        "expected ERR_DIFFERENT_MOUNT, got: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

#[test]
fn e2e_json_flag_before_dir_does_not_swallow_dir() {
    let dir = make_temp_dir("json_order");
    let out = Command::new(bin())
        .args(["probe", "--json"])
        .arg(&dir)
        .args(["--no-crash-test", "--stress", "5"])
        .output()
        .expect("run lockgauge probe --json <dir>");
    assert!(
        out.status.success(),
        "probe --json <dir> failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = parse_json(&String::from_utf8_lossy(&out.stdout)).expect("valid stdout json");
    assert_eq!(
        parsed.get("schema_version").and_then(|v| v.as_str()),
        Some("1.0")
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_auth_tcp_rejects_oversized_unterminated_line_dos() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let dir = make_temp_dir("tcp_dos");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();

    let dir_s = dir.clone();
    let srv = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        serve_connection(stream, &dir_s, "valid-token")
    });

    let mut client = TcpStream::connect(addr).expect("connect");
    let _ = client.set_read_timeout(Some(Duration::from_secs(3)));
    let mut challenge_buf = [0u8; 256];
    let n = client.read(&mut challenge_buf).expect("read challenge");
    assert!(std::str::from_utf8(&challenge_buf[..n]).unwrap().starts_with("CHALLENGE "));

    // Blast 16 KiB without a newline terminator — server MUST bound memory and reject!
    let flood = vec![b'A'; 16 * 1024];
    let _ = client.write_all(&flood);
    let _ = client.flush();

    let srv_res = srv.join().expect("join server");
    assert!(
        srv_res.is_err(),
        "expected server to reject oversized unterminated line"
    );
    let err_msg = srv_res.unwrap_err();
    assert!(
        err_msg.contains("4096-byte limit"),
        "expected bounded-line error, got: {err_msg}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_check_supports_cross_boundary_exec_bridge() {
    let dir = make_temp_dir("check_cross");
    let exec_cmd = format!("\"{}\" --worker \"{}\"", bin(), dir.display());
    let out = Command::new(bin())
        .args(["check"])
        .arg(&dir)
        .args([
            "--exec",
            &exec_cmd,
            "--profile",
            "sqlite-rollback",
            "--no-crash-test",
            "--stress",
            "5",
            "--json",
        ])
        .output()
        .expect("run cross check");
    assert_eq!(
        out.status.code(),
        Some(0),
        "cross check failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = parse_json(&String::from_utf8_lossy(&out.stdout)).expect("parse json");
    let lat = parsed
        .get("probes")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .find(|p| p.get("id").and_then(|x| x.as_str()) == Some("cross.latency_percentiles"))
        .expect("latency probe");
    assert!(
        lat.get("metrics")
            .and_then(|m| m.get("cross_handoff_p50_us"))
            .is_some(),
        "expected cross_handoff_p50_us metric in cross-boundary mode"
    );
    let _ = fs::remove_dir_all(&dir);
}
