# LockGauge

**Empirically verify what file-locking guarantees your OS, filesystem, container mount, or network share *actually* enforces.**

`lockgauge` is a single, zero-dependency Rust binary (~550 KiB) that probes **28 real-world file-locking behaviors** locally or across OS/VM/network boundaries (Docker/Podman, WSL2, SMB, NFS, FUSE, OverlayFS) in under a second—and translates raw kernel quirks into clear workload verdicts for SQLite, LMDB/BoltDB, Git, Cargo/npm lockfiles, and multi-threaded services.

---

## Why LockGauge?

Silent data corruption still happens when databases, build tools, or lockfile daemons run on mounts that treat `flock()`/`fcntl()` as no-ops, drop locks on unrelated `close()`, fail 64-bit offsets (`0x40000000`), serve stale client caches after lock handoff, or ignore locks across host ↔ container / Windows ↔ WSL2 boundaries.

`lockgauge` replaces guesswork with deterministic empirical proof:

- **Zero external crate dependencies** — pure Rust `std` + direct OS FFI (`LockFileEx` / `CreateFileMappingW` / Job Objects on Windows; `flock` / `fcntl(F_SETLK & F_OFD_SETLK)` / `O_EXLOCK` / `mmap` / `fork` on Linux & macOS).
- **28 behavioral probes across 6 categories** — Core exclusion & transitions, 64-bit byte-range mechanics, descriptor/thread/crash lifecycle, cross-API & mandatory modes, data/lockfile/`mmap` coherence, and cross-boundary stress/latency.
- **Two-axis classification** — Separates *observed behavior* (`BLOCKED`, `ALLOWED`, `RELEASED`, `NO_SPLIT`, `STALE`) from *conformance verdict* (`PASS`, `SEMANTIC_INFO`, `QUIRK_WARN`, `BROKEN_DANGEROUS`) so expected OS rules are never misreported as bugs.
- **6 actionable workload profiles + CI exit gates** — `sqlite-rollback`, `sqlite-wal`, `flock-daemon`, `lmdb-bolt`, `git-atomic`, and `multithread-service`, plus mount-specific remediation hints.
- **4 coordination transports** — Self-spawning local pipe, zero-port `--exec` bridge (`docker exec` / `wsl` / `ssh`), HMAC-SHA256 authenticated TCP (`serve`/`join`), and firewall-free lockless file-channel rendezvous.
- **Privacy & safety by default** — Confined `.lockgauge-<runid>/` workspace with `O_NOFOLLOW`/reparse-point refusal, automatic cleanup, canary mount-identity verification (`ERR_DIFFERENT_MOUNT`), and PII-redacted JSON exports.

---

## Quick Start

### Build from source (requires Rust 1.85+ / Edition 2024)

```bash
git clone https://github.com/Crynspier/lockgauge.git
cd lockgauge
cargo build --release
```

The standalone binary is emitted at `target/release/lockgauge` (or `target\release\lockgauge.exe` on Windows).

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

### 2. Gate CI, Docker entrypoints, or Kubernetes `initContainers`

```bash
lockgauge check /data --profile sqlite-wal
```

Exit codes:
- `0` — Profile is `SAFE` (or `DEGRADED` with `--allow-degraded`) and all `--require` probes passed.
- `1` — Usage, I/O, permission, or mount-mismatch (`ERR_DIFFERENT_MOUNT`) error.
- `2` — Policy failure (`UNSAFE` profile, broken required probe, or `diff --fail-on-regression`).
- `3` — Inconclusive / probe timeout.

### 3. Probe across OS, container, or VM boundaries (zero open ports)

```bash
# Host <-> Docker container
lockgauge cross ./shared --exec "docker exec -i my-container lockgauge --worker /shared"

# Windows <-> WSL2
lockgauge cross C:\temp\shared --exec "wsl -- /usr/local/bin/lockgauge --worker /mnt/c/temp/shared"

# Client A <-> Client B over SSH on shared NFS/SMB
lockgauge cross /mnt/nfs --exec "ssh host-b lockgauge --worker /mnt/nfs"
```

### 4. Cross-boundary over Authenticated TCP (`serve` / `join`)

```bash
# On Peer A (binds 127.0.0.1:9455 by default; pass --bind 0.0.0.0:9455 for LAN):
lockgauge serve /mnt/shared --once

# On Peer B (using the printed session token):
lockgauge join /mnt/shared --host <peer-a-ip>:9455 --token <token>
```

### 5. Firewall-free File-Channel Rendezvous

```bash
# Peer A:
lockgauge rendezvous /mnt/shared --role worker --session s1 --token my-secret
# Peer B:
lockgauge rendezvous /mnt/shared --role coord  --session s1 --token my-secret
```

### 6. Diff two environments & generate an HTML Compatibility Matrix

```bash
lockgauge diff dev-ext4.json prod-nfs.json --fail-on-regression
lockgauge report dev-ext4.json docker-virtiofs.json prod-nfs.json --html matrix.html
```

---

## The 28-Probe Suite

| Category | Probes |
| :--- | :--- |
| **A. Core Exclusion & Transitions (6)** | `core.ex_vs_ex`, `core.sh_vs_sh`, `core.sh_vs_ex`, `core.upgrade_sh_to_ex`, `core.downgrade_ex_to_sh`, `core.blocking_wakeup_and_deadlock` |
| **B. Byte-Range & 64-bit Mechanics (5)** | `range.non_overlap`, `range.partial_overlap`, `range.high_offset_sqlite` (`0x40000000` & `>4 GiB`), `range.eof_zero_len`, `range.middle_unlock_split` |
| **C. Descriptor, Thread & Lifecycle (6)** | `lifecycle.close_any_fd`, `lifecycle.same_process_threads`, `lifecycle.fork_inheritance`, `lifecycle.hard_crash_release`, `lifecycle.unlink_while_locked`, `lifecycle.rename_while_locked` |
| **D. Cross-API & Mandatory Modes (4)** | `interop.advisory_vs_mandatory_rw`, `interop.win_share_mode_vs_lockfileex`, `interop.flock_vs_posix`, `interop.posix_vs_ofd` |
| **E. Data, Lockfile & Mmap Coherence (3)** | `coherence.lock_handoff_data`, `coherence.atomic_o_excl_and_rename`, `coherence.shared_mmap_visibility` |
| **F. Cross-Boundary & Contention (4)** | `cross.canary_mount_identity`, `cross.bidir_api_matrix`, `cross.latency_percentiles`, `cross.stress_lost_update` |

---

## Common Flags

| Flag | Description |
| :--- | :--- |
| `--json` | Emit redacted schema v1.0 JSON to stdout |
| `--json-out <file>` | Write redacted schema v1.0 JSON to `<file>` while keeping terminal output |
| `--stress <N>` | Concurrent lost-update stress iterations per peer (default: `25`, `0` to skip) |
| `--no-crash-test` | Skip `SIGKILL` / `TerminateProcess` crash-release probe (safe for sensitive NFS mounts) |
| `--timeout-ms <ms>` | Per-probe hard timeout in milliseconds (default: `5000`, clamped `250..60000`) |
| `--include-local-meta` | Include raw local target path in JSON (omitted/redacted by default) |

---

## Contributing & Security

- See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, test commands, and PR guidelines.
- See [SECURITY.md](SECURITY.md) for the security model and responsible disclosure process.
- See [CHANGELOG.md](CHANGELOG.md) for release history.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
