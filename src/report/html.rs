//! Self-contained, zero-CDN interactive HTML compatibility matrix generator (`lockgauge report`).

use std::fs;
use std::path::Path;

use crate::json::{JsonValue, parse_json};

pub fn generate_html_from_files(paths: &[&Path]) -> Result<String, String> {
    let mut reports = Vec::with_capacity(paths.len());
    for p in paths {
        let raw = fs::read_to_string(p)
            .map_err(|e| format!("failed reading {}: {e}", p.display()))?;
        let val = parse_json(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", p.display()))?;
        reports.push(val);
    }
    Ok(render_html_matrix(&reports))
}

pub fn render_html_matrix(reports: &[JsonValue]) -> String {
    let payload_json = JsonValue::Array(reports.to_vec()).to_json_compact();
    // Prevent premature </script> termination inside inline JSON data
    let safe_json = payload_json.replace("</", "<\\/");

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LockGauge Compatibility Matrix</title>
<style>
  :root {{
    color-scheme: light dark;
    --bg: #0f1115; --card: #161922; --fg: #e6e9ef; --muted: #9aa3b2; --border: #262b38;
    --ok: #22c55e; --warn: #f59e0b; --bad: #ef4444; --info: #38bdf8;
  }}
  @media (prefers-color-scheme: light) {{
    :root {{
      --bg: #f7f8fa; --card: #ffffff; --fg: #111827; --muted: #4b5563; --border: #e5e7eb;
      --ok: #15803d; --warn: #b45309; --bad: #b91c1c; --info: #0369a1;
    }}
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--fg); padding: 24px; line-height: 1.45; }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  h1 {{ font-size: 22px; margin-bottom: 4px; }}
  .sub {{ color: var(--muted); font-size: 13px; margin-bottom: 18px; }}
  .controls {{ display: flex; gap: 10px; margin-bottom: 16px; flex-wrap: wrap; }}
  input {{ background: var(--card); color: var(--fg); border: 1px solid var(--border); border-radius: 6px; padding: 8px 12px; font-size: 13px; min-width: 240px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; overflow-x: auto; margin-bottom: 16px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ padding: 9px 8px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
  th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }}
  tr:last-child td {{ border-bottom: none; }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 600; font-family: ui-monospace, monospace; }}
  .SAFE, .PASS {{ background: color-mix(in srgb, var(--ok) 18%, transparent); color: var(--ok); }}
  .DEGRADED, .QUIRK_WARN {{ background: color-mix(in srgb, var(--warn) 18%, transparent); color: var(--warn); }}
  .UNSAFE, .BROKEN_DANGEROUS {{ background: color-mix(in srgb, var(--bad) 18%, transparent); color: var(--bad); }}
  .SEMANTIC_INFO, .UNSUPPORTED, .SKIPPED {{ background: color-mix(in srgb, var(--info) 16%, transparent); color: var(--info); }}
  .mono {{ font-family: ui-monospace, monospace; font-size: 11.5px; color: var(--muted); }}
  .clickable {{ cursor: pointer; }}
  .clickable:hover {{ background: color-mix(in srgb, var(--info) 6%, transparent); }}
  #detail {{ display: none; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>LockGauge Compatibility Matrix</h1>
  <div class="sub">Empirically probed cross-OS &amp; cross-boundary file-locking semantics. Click any row to inspect all 28 probes.</div>
  <div class="controls">
    <input id="q" type="search" placeholder="Filter by OS, FS type, dialect, or mode...">
  </div>
  <div class="card">
    <table>
      <thead>
        <tr>
          <th>Environment</th>
          <th>Mode / Transport</th>
          <th>SQLite RB</th>
          <th>SQLite WAL</th>
          <th>Lockfiles</th>
          <th>LMDB/Bolt</th>
          <th>Git Atomic</th>
          <th>MT Safe</th>
        </tr>
      </thead>
      <tbody id="matrix"></tbody>
    </table>
  </div>
  <div class="card" id="detail"></div>
</div>
<script>
const REPORTS = {safe_json};
function esc(s) {{
  return String(s ?? "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}})[c]);
}}
function profStatus(r, id) {{
  const p = (r.profiles || []).find(x => x.id === id);
  return p ? p.status : "N/A";
}}
function render(filter) {{
  const tb = document.getElementById("matrix");
  tb.innerHTML = "";
  const f = (filter || "").toLowerCase();
  REPORTS.forEach((r, idx) => {{
    const e = r.environment || {{}};
    const hay = `${{e.os}} ${{e.os_version}} ${{e.fs_type}} ${{e.protocol_dialect}} ${{r.mode}} ${{r.transport}}`.toLowerCase();
    if (f && !hay.includes(f)) return;
    const tr = document.createElement("tr");
    tr.className = "clickable";
    tr.onclick = () => showDetail(idx);
    const cols = ["sqlite-rollback","sqlite-wal","flock-daemon","lmdb-bolt","git-atomic","multithread-service"]
      .map(id => {{ const st = profStatus(r, id); return `<td><span class="badge ${{esc(st)}}">${{esc(st)}}</span></td>`; }}).join("");
    tr.innerHTML = `
      <td><strong>${{esc(e.os_version || e.os)}}</strong><div class="mono">${{esc(e.fs_type)}} &middot; ${{esc(e.protocol_dialect)}}</div></td>
      <td class="mono">${{esc(r.mode)}}<br>${{esc(r.transport)}}</td>
      ${{cols}}
    `;
    tb.appendChild(tr);
  }});
}}
function showDetail(idx) {{
  const r = REPORTS[idx];
  const el = document.getElementById("detail");
  el.style.display = "block";
  const e = r.environment || {{}};
  const rows = (r.probes || []).map(p => `
    <tr>
      <td class="mono">${{esc(p.category)}}</td>
      <td class="mono">${{esc(p.id)}}</td>
      <td>${{esc(p.observed)}}</td>
      <td><span class="badge ${{esc(p.verdict)}}">${{esc(p.verdict)}}</span></td>
      <td>${{esc(p.summary)}}</td>
    </tr>
  `).join("");
  el.innerHTML = `
    <h2 style="font-size:15px;margin-bottom:8px;">Probe Details: ${{esc(e.os_version || e.os)}} (${{esc(e.fs_type)}} / ${{esc(e.protocol_dialect)}})</h2>
    <table><thead><tr><th>Cat</th><th>Probe</th><th>Observed</th><th>Verdict</th><th>Summary</th></tr></thead><tbody>${{rows}}</tbody></table>
  `;
}}
document.getElementById("q").addEventListener("input", e => render(e.target.value));
render("");
</script>
</body>
</html>
"#
    )
}
