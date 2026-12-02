//! Color-aware human-readable terminal report renderer (respects `NO_COLOR` and non-TTY stdout).

use crate::probes::Verdict;
use crate::profiles::ProfileStatus;
use crate::report::FullReport;
use crate::sys;

struct Palette {
    color: bool,
}

impl Palette {
    fn detect() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some();
        Self {
            color: !no_color && sys::stdout_is_tty(),
        }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }

    fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }

    fn green(&self, s: &str) -> String {
        self.paint("32;1", s)
    }

    fn yellow(&self, s: &str) -> String {
        self.paint("33;1", s)
    }

    fn red(&self, s: &str) -> String {
        self.paint("31;1", s)
    }

    fn cyan(&self, s: &str) -> String {
        self.paint("36;1", s)
    }
}

pub fn render_terminal(report: &FullReport) -> String {
    let p = Palette::detect();
    let mut out = String::new();

    out.push_str(&format!(
        "{} v{}  |  mode={}  transport={}  duration={}ms\n",
        p.bold("LockGauge"),
        report.tool_version,
        report.mode,
        report.transport,
        report.duration_ms
    ));
    out.push_str(&p.dim("────────────────────────────────────────────────────────────────────────────────────────\n"));

    let env = &report.environment;
    let opts_str = if env.lock_relevant_options.is_empty() {
        "(none)".to_string()
    } else {
        env.lock_relevant_options.join(", ")
    };
    out.push_str(&format!(
        "Host:  {} ({})  |  FS: {} [{}]  |  Virt: {}\n",
        env.os_version, env.arch, env.fs_type, env.protocol_dialect, env.virtualization_hint
    ));
    out.push_str(&format!(
        "Peer:  {} ({})  |  Mount Opts: {}  |  Redacted: {}\n",
        report.peer.os, report.peer.arch, opts_str, env.redacted
    ));
    if report.av_interferer_hits > 0 {
        out.push_str(&format!(
            "{}\n",
            p.yellow(&format!(
                "NOTE:  External file scanner caused {} transient SHARING_VIOLATION retry(ies).",
                report.av_interferer_hits
            ))
        ));
    }
    out.push('\n');

    out.push_str(&format!(
        "{}\n",
        p.bold("Behavioral Probe Results (28-Probe Suite)")
    ));
    out.push_str(&format!(
        "{:<4} {:<38} {:<12} {:<17} {}\n",
        "CAT", "PROBE", "OBSERVED", "VERDICT", "SUMMARY"
    ));
    out.push_str(&p.dim("────────────────────────────────────────────────────────────────────────────────────────\n"));

    for r in &report.probes {
        let badge = match r.verdict {
            Verdict::Pass => p.green(&format!("{:<17}", r.verdict.as_str())),
            Verdict::SemanticInfo => p.cyan(&format!("{:<17}", r.verdict.as_str())),
            Verdict::QuirkWarn => p.yellow(&format!("{:<17}", r.verdict.as_str())),
            Verdict::BrokenDangerous => p.red(&format!("{:<17}", r.verdict.as_str())),
            Verdict::Unsupported | Verdict::Skipped => p.dim(&format!("{:<17}", r.verdict.as_str())),
        };
        out.push_str(&format!(
            "{:<4} {:<38} {:<12} {} {}\n",
            r.category,
            truncate(&r.id, 37),
            r.observed.as_str(),
            badge,
            r.summary
        ));
    }

    out.push('\n');
    out.push_str(&format!("{}\n", p.bold("Workload Compatibility Profiles")));
    out.push_str(&p.dim("────────────────────────────────────────────────────────────────────────────────────────\n"));
    for prof in &report.profiles {
        let st = match prof.status {
            ProfileStatus::Safe => p.green("SAFE    "),
            ProfileStatus::Degraded => p.yellow("DEGRADED"),
            ProfileStatus::Unsafe => p.red("UNSAFE  "),
        };
        out.push_str(&format!("  {}  {:<32} {}\n", st, prof.name, prof.summary));
    }

    if !report.remediations.is_empty() {
        out.push('\n');
        out.push_str(&format!("{}\n", p.bold("Remediation & Engineering Guidance")));
        out.push_str(&p.dim("────────────────────────────────────────────────────────────────────────────────────────\n"));
        for h in &report.remediations {
            let sev = match h.severity.as_str() {
                "CRITICAL" => p.red("[CRITICAL]"),
                "WARNING" => p.yellow("[WARNING] "),
                _ => p.cyan("[INFO]    "),
            };
            out.push_str(&format!("  {} {} -> {}\n", sev, h.trigger, h.recommendation));
        }
    }

    out
}

fn truncate(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        format!("{}…", &s[..max_len.saturating_sub(1)])
    }
}
