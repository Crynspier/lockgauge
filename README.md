# LockGauge

[![CI](https://github.com/Crynspier/lockgauge/actions/workflows/ci.yml/badge.svg)](https://github.com/Crynspier/lockgauge/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](Cargo.toml)
[![Platforms: Linux | macOS | Windows](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-informational.svg)](.github/workflows/ci.yml)

**Empirically verify what file-locking guarantees your OS, filesystem, container mount, or network share *actually* enforces.**

`lockgauge` is a single, zero-dependency Rust binary (~550 KiB) that runs **28 behavioral file-locking probes** locally or across OS/VM/network boundaries (Docker/Podman, WSL2, SMB, NFS, FUSE, OverlayFS) in under a second—translating raw kernel quirks into clear workload safety verdicts for SQLite, LMDB/BoltDB, Git, Cargo/npm lockfiles, and multi-threaded services.

---

## Why LockGauge?

Silent data corruption still happens when databases, build tools, or lockfile daemons run on mounts that treat `flock()`/`fcntl()` as no-ops, drop locks on unrelated `close()`, fail 64-bit offsets (`0x40000000`), serve stale client caches after lock handoff, or ignore locks across host ↔ container / Windows ↔ WSL2 boundaries.

`lockgauge` answers one practical question for any directory you point it at:

> *"If my database, build tool, or lockfile relies on OS file locks in `/mnt/shared`, what actually works—and what silently fails?"*

### Key Capabilities

- **Zero external crate dependencies** — pure Rust `std` + direct OS FFI (`LockFileEx` / `CreateFileMappingW` / Job Objects on Windows; `flock` / `fcntl(F_SETLK & F_OFD_SETLK)` / `O_EXLOCK` / `mmap` / `fork` on Linux & macOS).
- **28 behavioral probes across 6 categories** — Core exclusion & state transitions, 64-bit byte-range mechanics, descriptor/thread/crash lifecycle, cross-API & mandatory modes, data/lockfile/`mmap` coherence, and cross-boundary stress/latency.
- **Two-axis classification** — Separates *observed behavior* (`BLOCKED`, `ALLOWED`, `RELEASED`, `NO_SPLIT`, `STALE`) from *conformance verdict* (`PASS`, `SEMANTIC_INFO`, `QUIRK_WARN`, `BROKEN_DANGEROUS`) so expected OS rules are never misreported as filesystem bugs.
- **6 workload compatibility profiles + CI exit gates** — `sqlite-rollback`, `sqlite-wal`, `flock-daemon`, `lmdb-bolt`, `git-atomic`, and `multithread-service`, plus mount-specific remediation hints.
- **4 coordination transports** — Self-spawning local pipe, zero-port `--exec` bridge (`docker exec` / `wsl` / `ssh`), HMAC-SHA256 authenticated TCP (`serve`/`join`), and firewall-free lockless file-channel rendezvous.
- **Safety & privacy by default** — Confined `.lockgauge-<runid>/` workspace with `O_NOFOLLOW`/reparse-point refusal, automatic cleanup, canary mount-identity verification (`ERR_DIFFERENT_MOUNT`), and PII-redacted JSON exports.

---

## Sample Output

```text
LockGauge v0.1.0  |  mode=local  transport=local_pipe  duration=446ms
────────────────────────────────────────────────────────────────────────────────────────
Host:  Windows 11 (build 26300) (x86_64)  |  FS: NTFS [local_ntfs]  |  Virt: native
Peer:  windows (x86_64)  |  Mount Opts: rw, reparse_points, case_sensitive_search  |  Redacted: true

Behavioral Probe Results (28-Probe Suite)
CAT  PROBE                                  OBSERVED     VERDICT           SUMMARY
────────────────────────────────────────────────────────────────────────────────────────
A    core.ex_vs_ex                          BLOCKED      PASS              Second process cleanly rejected with EWOULDBLOCK / ERROR_LOCK_VIOLATION.
A    core.sh_vs_sh                          ALLOWED      PASS              Concurrent shared locks held cleanly by both processes.
A    core.sh_vs_ex                          BLOCKED      PASS              Exclusive lock properly blocked while a shared reader holds the range.
B    range.high_offset_sqlite               BLOCKED      PASS              Both SQLite 0x40000000 and >4GiB (0x100000000) byte-range locks enforced cleanly.
C    lifecycle.hard_crash_release           RELEASED     PASS              Lock released immediately after hard kill (1ms).
E    coherence.lock_handoff_data            COHERENT     PASS              Immediate bi-directional data visibility across lock handoff (both with and without fsync).
F    cross.latency_percentiles              MEASURED     PASS              Lock+unlock RTT: p50=5us, p95=5us, p99=5us, max=5us (25 samples).
F    cross.stress_lost_update               VERIFIED     PASS              Zero lost updates across 50 concurrent lock-protected increments (25x2).
...

Workload Compatibility Profiles
────────────────────────────────────────────────────────────────────────────────────────
  SAFE      SQLite (Rollback Journal)        All SQLite rollback-journal byte-range, high-offset (0x40000000), crash-release, and coherence guarantees verified.
  SAFE      SQLite (WAL Mode)                Safe for multi-process SQLite WAL mode (shared mmap + byte-range locks + coherence verified).
  SAFE      Daemon / Cargo / npm Lockfiles   Safe for flock/LockFileEx daemon & package-manager lockfiles.
  SAFE      LMDB / BoltDB / redb             Safe for LMDB / BoltDB / redb (exclusion, shared mmap, and data coherence verified).
  SAFE      Git / Atomic Lockfiles           Safe for Git and atomic O_CREAT|O_EXCL + rename() lockfile protocols.
  SAFE      Multi-Threaded In-Process Services Primary lock API is handle/OFD-scoped: threads are isolated and closing unrelated handles does not drop locks.
```

---

## Quick Start

### Build from source (Rust 1.88+ / Edition 2024)

```bash
git clone https://github.com/Crynspier/lockgauge.git
cd lockgauge
cargo build --release
```

The standalone binary is built at `target/release/lockgauge` (or `target\release\lockgauge.exe` on Windows).

### 1. Probe a local directory

```bash
lockgauge probe /path/to/data
```

Export redacted JSON (schema v1.0):

```bash
lockgauge probe /path/to/data --json-out report.json
# Or print JSON directly to stdout:
lockgauge probe --json /path/to/data
```

> [!NOTE]
> Exported JSON reports are **redacted by default** (`"redacted": true`): hostnames, usernames, IP addresses, UNC paths, and local directory paths are omitted so reports are safe to share in public issues or PRs. Pass `--include-local-meta` only for internal debugging.

### 2. Gate CI, Docker entrypoints, or Kubernetes `initContainers`

```bash
lockgauge check /data --profile sqlite-wal
```

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Profile is `SAFE` (or `DEGRADED` with `--allow-degraded`) and all `--require` probes passed |
| `1` | Usage, I/O, permission, or mount-mismatch (`ERR_DIFFERENT_MOUNT`) error |
| `2` | Policy failure (`UNSAFE` profile, broken required probe, or `diff --fail-on-regression`) |
| `3` | Inconclusive / probe timeout |

```yaml
# Example Kubernetes initContainer safety gate
initContainers:
  - name: verify-volume-locks
    image: your-image-with-lockgauge
    command: ["lockgauge", "check", "/data", "--profile", "sqlite-rollback"]
    volumeMounts:
      - name: app-data
        mountPath: /data
```

### 3. Probe across OS, container, or VM boundaries (zero open ports)

```bash
# Host <-> Docker container
lockgauge cross ./shared --exec "docker exec -i my-container lockgauge --worker /shared"

# Windows <-> WSL2
lockgauge cross C:\temp\shared --exec "wsl -- /usr/local/bin/lockgauge --worker /mnt/c/temp/shared"

# Client A <-> Client B over SSH on shared NFS/SMB
lockgauge cross /mnt/nfs --exec "ssh host-b lockgauge --worker /mnt/nfs"
```

You can also gate CI across a boundary directly:

```bash
lockgauge check ./shared --exec "docker exec -i my-container lockgauge --worker /shared" --profile sqlite-rollback
```

### 4. Authenticated TCP (`serve` / `join`) & File-Channel Rendezvous

```bash
# Authenticated TCP (binds 127.0.0.1:9455 by default; pass --bind 0.0.0.0:9455 for LAN):
lockgauge serve /mnt/shared --once
lockgauge join  /mnt/shared --host <peer-a-ip>:9455 --token <token>

# Firewall-free lockless file-channel rendezvous (zero network ports required):
lockgauge rendezvous /mnt/shared --role worker --session s1 --token my-secret
lockgauge rendezvous /mnt/shared --role coord  --session s1 --token my-secret
```

> [!TIP]
> On sensitive production NFSv3/NFSv4 mounts where a `SIGKILL` lease grace period could linger for 30–90 seconds, pass `--no-crash-test` to skip the hard-kill probe while still running all other 27 probes.

### 5. Diff environments & generate an HTML Compatibility Matrix

```bash
lockgauge diff dev-ext4.json prod-nfs.json --fail-on-regression
lockgauge report dev-ext4.json docker-virtiofs.json prod-nfs.json --html matrix.html
```

---

## Architecture

```mermaid
flowchart LR
    CLI["CLI & Policy Gate<br/>probe / check / cross / diff / report"] --> Guard["Pre-Flight & Canary<br/>Mount opts · Nonce · AV retry"]
    Guard --> Coord["Probe Coordinator<br/>28 Probes · Timeouts · JobObj/Self-Pipe"]
    Coord --> T1["Local Pipe"]
    Coord --> T2["Exec Bridge<br/>docker / wsl / ssh"]
    Coord --> T3["Auth TCP<br/>HMAC-SHA256 · 4KiB cap"]
    Coord --> T4["File Rendezvous<br/>Atomic rename RPC"]
    T1 & T2 & T3 & T4 --> OS["Confined .lockgauge-&lt;runid&gt;/ OS FFI<br/>flock · fcntl(POSIX/OFD) · O_EXLOCK · LockFileEx · mmap"]
    Coord --> Out["Verdict & Export<br/>2-Axis · 6 Profiles · JSON / HTML / Exit 0..3"]
```

---

## Reference

<details>
<summary><strong>Full 28-Probe Suite (Categories A–F)</strong></summary>

| Category | Probe IDs | What It Verifies |
| :--- | :--- | :--- |
| **A. Core Exclusion & Transitions (6)** | `core.ex_vs_ex`, `core.sh_vs_sh`, `core.sh_vs_ex`, `core.upgrade_sh_to_ex`, `core.downgrade_ex_to_sh`, `core.blocking_wakeup_and_deadlock` | Mutual exclusion (catches silent no-ops), concurrent readers, SH→EX / EX→SH transitions, blocking wakeup latency, and POSIX `EDEADLK` deadlock detection. |
| **B. Byte-Range & 64-bit Mechanics (5)** | `range.non_overlap`, `range.partial_overlap`, `range.high_offset_sqlite`, `range.eof_zero_len`, `range.middle_unlock_split` | Disjoint range coexistence, partial overlap rejection, SQLite `0x40000000` & `>4 GiB` offsets, `[0..EOF]` coverage, and POSIX split vs Windows non-split semantics. |
| **C. Descriptor, Thread & Lifecycle (6)** | `lifecycle.close_any_fd`, `lifecycle.same_process_threads`, `lifecycle.fork_inheritance`, `lifecycle.hard_crash_release`, `lifecycle.unlink_while_locked`, `lifecycle.rename_while_locked` | POSIX close-any-FD footgun, same-process thread isolation, Unix `fork(2)` inheritance, `SIGKILL`/`TerminateProcess` release latency curve, and unlink/rename-while-locked behavior. |
| **D. Cross-API & Mandatory Modes (4)** | `interop.advisory_vs_mandatory_rw`, `interop.win_share_mode_vs_lockfileex`, `interop.flock_vs_posix`, `interop.posix_vs_ofd` | Advisory vs mandatory R/W enforcement, Windows `dwShareMode` (32) vs `LockFileEx` (33) separation, `flock` ↔ POSIX `fcntl`, and POSIX ↔ Linux `F_OFD_SETLK`. |
| **E. Data, Lockfile & Mmap Coherence (3)** | `coherence.lock_handoff_data`, `coherence.atomic_o_excl_and_rename`, `coherence.shared_mmap_visibility` | Bi-directional data visibility across lock handoff (with and without `fsync`), atomic `O_CREAT\|O_EXCL` & `rename()`, and cross-process shared `mmap` coherence. |
| **F. Cross-Boundary & Contention (4)** | `cross.canary_mount_identity`, `cross.bidir_api_matrix`, `cross.latency_percentiles`, `cross.stress_lost_update` | Same-storage canary proof, bi-directional cross-API matrix, p50/p95/p99 lock + cross-peer handoff RTT, and concurrent lock-protected lost-update counter. |

</details>

<details>
<summary><strong>Common CLI Flags</strong></summary>

| Flag | Description |
| :--- | :--- |
| `--json` | Emit redacted schema v1.0 JSON to stdout |
| `--json-out <file>` | Write redacted schema v1.0 JSON to `<file>` while keeping terminal output |
| `--stress <N>` | Concurrent lost-update stress iterations per peer (default: `25`, `0` to skip) |
| `--no-crash-test` | Skip `SIGKILL` / `TerminateProcess` crash-release probe |
| `--timeout-ms <ms>` | Per-probe hard timeout in milliseconds (default: `5000`, clamped `250..60000`) |
| `--include-local-meta` | Include raw local target path in JSON (omitted/redacted by default) |

</details>

---

## Contributing & Security

- [CONTRIBUTING.md](CONTRIBUTING.md) — Design invariants, build/test commands, and submitting environment reports.
- [SECURITY.md](SECURITY.md) — Threat model and responsible disclosure.
- [CHANGELOG.md](CHANGELOG.md) — Release history.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
