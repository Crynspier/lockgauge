//! Zero-dependency CLI argument parser and command dispatcher with deterministic CI exit codes:
//!   0 = Success / all policy gates satisfied
//!   1 = Usage / IO / setup / mount-mismatch error
//!   2 = Policy gate failure (UNSAFE profile, broken required probe, or diff regression)
//!   3 = Inconclusive / probe timeout

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use crate::crypto;
use crate::probes::{Observed, RunOptions, Verdict};
use crate::profiles::{ALL_PROFILE_IDS, ProfileStatus};
use crate::report::{FullReport, diff, html, terminal};
use crate::transport::{
    RpcSession,
    auth_tcp::{AuthTcpClient, run_tcp_server},
    exec_bridge::ExecBridgeClient,
    file_rendezvous::{FileRendezvousClient, run_file_rendezvous_worker},
};
use crate::{execute_session, run_local_probe, worker};

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_POLICY_FAIL: i32 = 2;
pub const EXIT_INCONCLUSIVE: i32 = 3;

pub fn run_from_args(args: &[String]) -> i32 {
    if args.len() < 2 {
        print_help();
        return EXIT_ERROR;
    }

    match args[1].as_str() {
        "-h" | "--help" | "help" => {
            print_help();
            EXIT_OK
        }
        "-V" | "--version" | "version" => {
            println!("lockgauge {}", env!("CARGO_PKG_VERSION"));
            EXIT_OK
        }
        "--worker" => {
            let Some(dir) = args.get(2) else {
                eprintln!("--worker requires <dir>");
                return EXIT_ERROR;
            };
            worker::run_stdio_worker(&PathBuf::from(dir), false)
        }
        "--worker-workspace" => {
            let Some(dir) = args.get(2) else {
                eprintln!("--worker-workspace requires <workspace_dir>");
                return EXIT_ERROR;
            };
            worker::run_stdio_worker(&PathBuf::from(dir), true)
        }
        "--crash-holder" => {
            if args.len() < 6 {
                eprintln!("--crash-holder requires <path> <api> <offset> <len>");
                return EXIT_ERROR;
            }
            let offset = args[4].parse::<u64>().unwrap_or(0);
            let len = args[5].parse::<u64>().unwrap_or(16);
            worker::run_crash_holder(&PathBuf::from(&args[2]), &args[3], offset, len)
        }
        "probe" => cmd_probe(&args[2..]),
        "check" => cmd_check(&args[2..]),
        "cross" => cmd_cross(&args[2..]),
        "serve" => cmd_serve(&args[2..]),
        "join" => cmd_join(&args[2..]),
        "rendezvous" => cmd_rendezvous(&args[2..]),
        "diff" => cmd_diff(&args[2..]),
        "report" => cmd_report(&args[2..]),
        other => {
            eprintln!("Unknown subcommand '{other}'. Run `lockgauge --help` for usage.");
            EXIT_ERROR
        }
    }
}

#[derive(Default)]
struct CommonFlags {
    json_stdout: bool,
    json_out_file: Option<PathBuf>,
    include_local_meta: bool,
    skip_crash_test: bool,
    stress_iters: Option<u32>,
    timeout_ms: Option<u64>,
}

fn parse_common_flag(args: &[String], i: &mut usize, cf: &mut CommonFlags) -> Result<bool, String> {
    match args[*i].as_str() {
        "--json" => {
            cf.json_stdout = true;
            Ok(true)
        }
        "--json-out" => {
            let val = args.get(*i + 1).ok_or("--json-out requires a file path")?;
            cf.json_out_file = Some(PathBuf::from(val));
            *i += 1;
            Ok(true)
        }
        "--include-local-meta" => {
            cf.include_local_meta = true;
            Ok(true)
        }
        "--no-crash-test" => {
            cf.skip_crash_test = true;
            Ok(true)
        }
        "--stress" => {
            let val = args.get(*i + 1).ok_or("--stress requires an integer")?;
            let n = val
                .parse::<u32>()
                .map_err(|_| format!("invalid --stress value: {val}"))?;
            cf.stress_iters = Some(n);
            *i += 1;
            Ok(true)
        }
        "--timeout-ms" => {
            let val = args.get(*i + 1).ok_or("--timeout-ms requires milliseconds")?;
            let ms = val
                .parse::<u64>()
                .map_err(|_| format!("invalid --timeout-ms value: {val}"))?;
            cf.timeout_ms = Some(ms.clamp(250, 60_000));
            *i += 1;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn build_run_opts(cf: &CommonFlags, cross_boundary: bool, transport_name: &str) -> RunOptions {
    RunOptions {
        skip_crash_test: cf.skip_crash_test,
        stress_iters: cf.stress_iters.unwrap_or(25),
        probe_timeout: Duration::from_millis(cf.timeout_ms.unwrap_or(5000)),
        cross_boundary,
        transport_name: transport_name.to_string(),
    }
}

fn emit_report(report: &FullReport, cf: &CommonFlags) -> Result<(), String> {
    let json_text = report.to_json().to_json_pretty();
    if let Some(ref path) = cf.json_out_file {
        fs::write(path, &json_text)
            .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
    }
    if cf.json_stdout {
        print!("{json_text}");
    } else {
        print!("{}", terminal::render_terminal(report));
    }
    Ok(())
}

fn cmd_probe(args: &[String]) -> i32 {
    let mut target_dir: Option<PathBuf> = None;
    let mut cf = CommonFlags::default();
    let mut i = 0;
    while i < args.len() {
        match parse_common_flag(args, &mut i, &mut cf) {
            Ok(true) => {}
            Ok(false) => {
                if !args[i].starts_with('-') && target_dir.is_none() {
                    target_dir = Some(PathBuf::from(&args[i]));
                } else {
                    eprintln!("unexpected argument: {}", args[i]);
                    return EXIT_ERROR;
                }
            }
            Err(e) => {
                eprintln!("{e}");
                return EXIT_ERROR;
            }
        }
        i += 1;
    }

    let Some(dir) = target_dir else {
        eprintln!("Usage: lockgauge probe <dir> [--json [file]] [--stress N] [--no-crash-test]");
        return EXIT_ERROR;
    };

    let opts = build_run_opts(&cf, false, "local_pipe");
    match run_local_probe(&dir, &opts, cf.include_local_meta) {
        Ok(report) => {
            if let Err(e) = emit_report(&report, &cf) {
                eprintln!("{e}");
                return EXIT_ERROR;
            }
            EXIT_OK
        }
        Err(e) => {
            eprintln!("LockGauge probe failed: {e}");
            EXIT_ERROR
        }
    }
}

fn cmd_check(args: &[String]) -> i32 {
    let mut target_dir: Option<PathBuf> = None;
    let mut profile: Option<String> = None;
    let mut require_ids: Vec<String> = Vec::new();
    let mut exec_cmd: Option<String> = None;
    let mut allow_degraded = false;
    let mut cf = CommonFlags::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--profile" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("--profile requires a profile name ({})", ALL_PROFILE_IDS.join(", "));
                    return EXIT_ERROR;
                };
                profile = Some(val.clone());
                i += 1;
            }
            "--require" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("--require requires comma-separated probe IDs");
                    return EXIT_ERROR;
                };
                require_ids.extend(val.split(',').filter(|s| !s.is_empty()).map(str::to_string));
                i += 1;
            }
            "--exec" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("--exec requires a command string");
                    return EXIT_ERROR;
                };
                exec_cmd = Some(val.clone());
                i += 1;
            }
            "--allow-degraded" => {
                allow_degraded = true;
            }
            _ => match parse_common_flag(args, &mut i, &mut cf) {
                Ok(true) => {}
                Ok(false) => {
                    if !args[i].starts_with('-') && target_dir.is_none() {
                        target_dir = Some(PathBuf::from(&args[i]));
                    } else {
                        eprintln!("unexpected argument: {}", args[i]);
                        return EXIT_ERROR;
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    return EXIT_ERROR;
                }
            },
        }
        i += 1;
    }

    let Some(dir) = target_dir else {
        eprintln!(
            "Usage: lockgauge check <dir> --profile <{}> [--require id1,id2] [--exec \"<cmd>\"] [--allow-degraded]",
            ALL_PROFILE_IDS.join("|")
        );
        return EXIT_ERROR;
    };
    if profile.is_none() && require_ids.is_empty() {
        eprintln!("lockgauge check requires --profile <name> and/or --require <probe_ids>");
        return EXIT_ERROR;
    }

    let report = if let Some(cmd) = exec_cmd {
        let opts = build_run_opts(&cf, true, "exec_bridge");
        let client = match ExecBridgeClient::spawn(&cmd) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("LockGauge check exec bridge error: {e}");
                return EXIT_ERROR;
            }
        };
        let mut rpc = RpcSession::new(Box::new(client), opts.probe_timeout);
        let res = execute_session(&dir, &mut rpc, &opts, cf.include_local_meta);
        rpc.shutdown();
        match res {
            Ok(r) => r,
            Err(e) => {
                eprintln!("LockGauge check error: {e}");
                return EXIT_ERROR;
            }
        }
    } else {
        let opts = build_run_opts(&cf, false, "local_pipe");
        match run_local_probe(&dir, &opts, cf.include_local_meta) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("LockGauge check error: {e}");
                return EXIT_ERROR;
            }
        }
    };

    if let Err(e) = emit_report(&report, &cf) {
        eprintln!("{e}");
        return EXIT_ERROR;
    }

    evaluate_check_exit_code(&report, profile.as_deref(), &require_ids, allow_degraded)
}

pub fn evaluate_check_exit_code(
    report: &FullReport,
    profile: Option<&str>,
    require_ids: &[String],
    allow_degraded: bool,
) -> i32 {
    if report
        .probes
        .iter()
        .any(|p| p.observed == Observed::Timeout)
    {
        return EXIT_INCONCLUSIVE;
    }

    if let Some(pid) = profile {
        let Some(eval) = report.profiles.iter().find(|p| p.id == pid) else {
            eprintln!(
                "Unknown profile '{pid}'. Available profiles: {}",
                ALL_PROFILE_IDS.join(", ")
            );
            return EXIT_ERROR;
        };
        match eval.status {
            ProfileStatus::Safe => {}
            ProfileStatus::Degraded if allow_degraded => {}
            ProfileStatus::Degraded | ProfileStatus::Unsafe => return EXIT_POLICY_FAIL,
        }
    }

    for req in require_ids {
        let Some(p) = report.probes.iter().find(|r| r.id == *req) else {
            eprintln!("Unknown required probe ID: {req}");
            return EXIT_ERROR;
        };
        if matches!(p.verdict, Verdict::BrokenDangerous | Verdict::QuirkWarn) {
            return EXIT_POLICY_FAIL;
        }
    }

    EXIT_OK
}

fn cmd_cross(args: &[String]) -> i32 {
    let mut target_dir: Option<PathBuf> = None;
    let mut exec_cmd: Option<String> = None;
    let mut cf = CommonFlags::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--exec" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("--exec requires a command string");
                    return EXIT_ERROR;
                };
                exec_cmd = Some(val.clone());
                i += 1;
            }
            _ => match parse_common_flag(args, &mut i, &mut cf) {
                Ok(true) => {}
                Ok(false) => {
                    if !args[i].starts_with('-') && target_dir.is_none() {
                        target_dir = Some(PathBuf::from(&args[i]));
                    } else {
                        eprintln!("unexpected argument: {}", args[i]);
                        return EXIT_ERROR;
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    return EXIT_ERROR;
                }
            },
        }
        i += 1;
    }

    let (Some(dir), Some(cmd)) = (target_dir, exec_cmd) else {
        eprintln!(
            "Usage: lockgauge cross <dir> --exec \"docker exec -i ctr lockgauge --worker /data\" [--json [file]]"
        );
        return EXIT_ERROR;
    };

    let opts = build_run_opts(&cf, true, "exec_bridge");
    let client = match ExecBridgeClient::spawn(&cmd) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed starting exec bridge: {e}");
            return EXIT_ERROR;
        }
    };
    let mut rpc = RpcSession::new(Box::new(client), opts.probe_timeout);
    let res = execute_session(&dir, &mut rpc, &opts, cf.include_local_meta);
    rpc.shutdown();

    match res {
        Ok(report) => {
            if let Err(e) = emit_report(&report, &cf) {
                eprintln!("{e}");
                return EXIT_ERROR;
            }
            EXIT_OK
        }
        Err(e) => {
            eprintln!("Cross-boundary probe failed: {e}");
            EXIT_ERROR
        }
    }
}

fn cmd_serve(args: &[String]) -> i32 {
    let mut dir: Option<PathBuf> = None;
    let mut bind = "127.0.0.1:9455".to_string();
    let mut token: Option<String> = None;
    let mut once = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--bind requires host:port");
                    return EXIT_ERROR;
                };
                bind = v.clone();
                i += 1;
            }
            "--port" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--port requires a port number");
                    return EXIT_ERROR;
                };
                bind = format!("127.0.0.1:{v}");
                i += 1;
            }
            "--token" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--token requires a secret string");
                    return EXIT_ERROR;
                };
                token = Some(v.clone());
                i += 1;
            }
            "--once" => {
                once = true;
            }
            arg if !arg.starts_with('-') && dir.is_none() => {
                dir = Some(PathBuf::from(arg));
            }
            other => {
                eprintln!("unexpected argument: {other}");
                return EXIT_ERROR;
            }
        }
        i += 1;
    }

    let Some(base_dir) = dir else {
        eprintln!("Usage: lockgauge serve <shared_dir> [--bind 127.0.0.1:9455] [--token <secret>] [--once]");
        return EXIT_ERROR;
    };
    let tok = match token {
        Some(t) => t,
        None => match crypto::random_hex(16) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("failed generating session token: {e}");
                return EXIT_ERROR;
            }
        },
    };
    match run_tcp_server(&base_dir, &bind, &tok, once) {
        Ok(()) => EXIT_OK,
        Err(e) => {
            eprintln!("serve failed: {e}");
            EXIT_ERROR
        }
    }
}

fn cmd_join(args: &[String]) -> i32 {
    let mut dir: Option<PathBuf> = None;
    let mut host: Option<String> = None;
    let mut token: Option<String> = None;
    let mut cf = CommonFlags::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--host requires host:port");
                    return EXIT_ERROR;
                };
                host = Some(v.clone());
                i += 1;
            }
            "--token" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--token requires the peer session token");
                    return EXIT_ERROR;
                };
                token = Some(v.clone());
                i += 1;
            }
            _ => match parse_common_flag(args, &mut i, &mut cf) {
                Ok(true) => {}
                Ok(false) => {
                    if !args[i].starts_with('-') && dir.is_none() {
                        dir = Some(PathBuf::from(&args[i]));
                    } else {
                        eprintln!("unexpected argument: {}", args[i]);
                        return EXIT_ERROR;
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    return EXIT_ERROR;
                }
            },
        }
        i += 1;
    }

    let (Some(dir), Some(host), Some(token)) = (dir, host, token) else {
        eprintln!("Usage: lockgauge join <shared_dir> --host <ip:port> --token <secret> [--json [file]]");
        return EXIT_ERROR;
    };

    let opts = build_run_opts(&cf, true, "auth_tcp");
    let client = match AuthTcpClient::connect(&host, &token, opts.probe_timeout) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed connecting to peer {host}: {e}");
            return EXIT_ERROR;
        }
    };
    let mut rpc = RpcSession::new(Box::new(client), opts.probe_timeout);
    let res = execute_session(&dir, &mut rpc, &opts, cf.include_local_meta);
    rpc.shutdown();

    match res {
        Ok(report) => {
            if let Err(e) = emit_report(&report, &cf) {
                eprintln!("{e}");
                return EXIT_ERROR;
            }
            EXIT_OK
        }
        Err(e) => {
            eprintln!("Cross-boundary TCP probe failed: {e}");
            EXIT_ERROR
        }
    }
}

fn cmd_rendezvous(args: &[String]) -> i32 {
    let mut dir: Option<PathBuf> = None;
    let mut role: Option<String> = None;
    let mut session: Option<String> = None;
    let mut token: Option<String> = None;
    let mut cf = CommonFlags::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--role" => {
                role = args.get(i + 1).cloned();
                i += 1;
            }
            "--session" => {
                session = args.get(i + 1).cloned();
                i += 1;
            }
            "--token" => {
                token = args.get(i + 1).cloned();
                i += 1;
            }
            _ => match parse_common_flag(args, &mut i, &mut cf) {
                Ok(true) => {}
                Ok(false) => {
                    if !args[i].starts_with('-') && dir.is_none() {
                        dir = Some(PathBuf::from(&args[i]));
                    } else {
                        eprintln!("unexpected argument: {}", args[i]);
                        return EXIT_ERROR;
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    return EXIT_ERROR;
                }
            },
        }
        i += 1;
    }

    let (Some(dir), Some(role), Some(session), Some(token)) = (dir, role, session, token) else {
        eprintln!(
            "Usage: lockgauge rendezvous <shared_dir> --role <coord|worker> --session <id> --token <secret>"
        );
        return EXIT_ERROR;
    };

    match role.as_str() {
        "worker" => {
            match run_file_rendezvous_worker(&dir, &session, &token, Duration::from_secs(60)) {
                Ok(()) => EXIT_OK,
                Err(e) => {
                    eprintln!("rendezvous worker failed: {e}");
                    EXIT_ERROR
                }
            }
        }
        "coord" => {
            let opts = build_run_opts(&cf, true, "file_rendezvous");
            let client = match FileRendezvousClient::create(&dir, &session, &token) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("rendezvous init failed: {e}");
                    return EXIT_ERROR;
                }
            };
            let mut rpc = RpcSession::new(Box::new(client), opts.probe_timeout);
            let res = execute_session(&dir, &mut rpc, &opts, cf.include_local_meta);
            rpc.shutdown();
            match res {
                Ok(report) => {
                    if let Err(e) = emit_report(&report, &cf) {
                        eprintln!("{e}");
                        return EXIT_ERROR;
                    }
                    EXIT_OK
                }
                Err(e) => {
                    eprintln!("rendezvous probe failed: {e}");
                    EXIT_ERROR
                }
            }
        }
        other => {
            eprintln!("invalid --role '{other}'; expected 'coord' or 'worker'");
            EXIT_ERROR
        }
    }
}

fn cmd_diff(args: &[String]) -> i32 {
    let mut files = Vec::new();
    let mut fail_on_regression = false;
    for a in args {
        if a == "--fail-on-regression" {
            fail_on_regression = true;
        } else if !a.starts_with('-') {
            files.push(PathBuf::from(a));
        } else {
            eprintln!("unexpected flag: {a}");
            return EXIT_ERROR;
        }
    }
    if files.len() != 2 {
        eprintln!("Usage: lockgauge diff <baseline.json> <target.json> [--fail-on-regression]");
        return EXIT_ERROR;
    }
    match diff::diff_files(&files[0], &files[1]) {
        Ok(summary) => {
            print!("{}", summary.rendered);
            if fail_on_regression && summary.regressions > 0 {
                EXIT_POLICY_FAIL
            } else {
                EXIT_OK
            }
        }
        Err(e) => {
            eprintln!("diff failed: {e}");
            EXIT_ERROR
        }
    }
}

fn cmd_report(args: &[String]) -> i32 {
    let mut inputs = Vec::new();
    let mut html_out: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--html" {
            let Some(v) = args.get(i + 1) else {
                eprintln!("--html requires an output path");
                return EXIT_ERROR;
            };
            html_out = Some(PathBuf::from(v));
            i += 1;
        } else if !args[i].starts_with('-') {
            inputs.push(PathBuf::from(&args[i]));
        } else {
            eprintln!("unexpected flag: {}", args[i]);
            return EXIT_ERROR;
        }
        i += 1;
    }

    if inputs.is_empty() {
        eprintln!("Usage: lockgauge report <report1.json> [report2.json ...] --html <matrix.html>");
        return EXIT_ERROR;
    }
    let refs: Vec<&std::path::Path> = inputs.iter().map(PathBuf::as_path).collect();
    let html_doc = match html::generate_html_from_files(&refs) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("report generation failed: {e}");
            return EXIT_ERROR;
        }
    };

    if let Some(out_path) = html_out {
        if let Err(e) = fs::write(&out_path, &html_doc) {
            eprintln!("failed writing {}: {e}", out_path.display());
            return EXIT_ERROR;
        }
        println!(
            "Wrote interactive compatibility matrix ({} report(s)) to {}",
            inputs.len(),
            out_path.display()
        );
    } else {
        print!("{html_doc}");
    }
    EXIT_OK
}

fn print_help() {
    println!(
        "LockGauge v{} — Portable Cross-OS & Cross-Boundary File-Locking Diagnostic Laboratory

USAGE:
  lockgauge probe <dir> [OPTIONS]
      Run all 28 behavioral probes locally via a self-spawning guarded worker.

  lockgauge check <dir> --profile <name> [--require id1,id2] [--exec \"<cmd>\"] [--allow-degraded] [OPTIONS]
      CI / Docker / Kubernetes pre-flight gate (local or cross-boundary). Exit codes: 0=pass, 1=error, 2=failed, 3=timeout.
      Profiles: sqlite-rollback, sqlite-wal, flock-daemon, lmdb-bolt, git-atomic, multithread-service

  lockgauge cross <dir> --exec \"<remote worker cmd>\" [OPTIONS]
      Zero-port cross-boundary probe (e.g. docker exec -i ctr lockgauge --worker /data, wsl, ssh).

  lockgauge serve <shared_dir> [--bind 127.0.0.1:9455] [--token <secret>] [--once]
  lockgauge join  <shared_dir> --host <ip:port> --token <secret> [OPTIONS]
      HMAC-SHA256 authenticated TCP peer mode for separate VMs/hosts on SMB/NFS.

  lockgauge rendezvous <shared_dir> --role <coord|worker> --session <id> --token <secret> [OPTIONS]
      Firewall-free lockless file-channel coordination inside the shared directory.

  lockgauge diff <baseline.json> <target.json> [--fail-on-regression]
      Compare two LockGauge JSON reports and highlight lock regressions.

  lockgauge report <r1.json> [r2.json ...] --html <matrix.html>
      Generate a self-contained interactive HTML compatibility matrix.

COMMON OPTIONS:
  --json                Emit redacted schema v1.0 JSON to stdout
  --json-out <file>     Write redacted schema v1.0 JSON to file (keeps terminal summary)
  --stress <N>          Concurrent lost-update stress iterations per peer (default: 25, 0=skip)
  --no-crash-test       Skip SIGKILL/TerminateProcess hard-crash probe (safe for sensitive NFS)
  --timeout-ms <ms>     Per-probe hard timeout in milliseconds (default: 5000)
  --include-local-meta  Include raw local target path in JSON (redacted by default)",
        env!("CARGO_PKG_VERSION")
    );
}
