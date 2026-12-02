# Changelog

All notable changes to LockGauge will be documented in this file.

## [0.1.0] — Initial Release

### Added
- **28-probe behavioral suite** across 6 categories: core exclusion & upgrade/downgrade/wakeup/deadlock, 64-bit byte-range mechanics (`0x40000000` SQLite & `>4 GiB`, EOF, middle-unlock split), descriptor/thread/fork/crash/unlink/rename lifecycle, cross-API & mandatory semantics, lock-handoff data coherence / `O_CREAT|O_EXCL` / shared `mmap`, and cross-boundary canary / bi-directional matrix / latency percentiles / concurrent stress lost-update detection.
- **4 coordination transports:** self-spawning local pipe, zero-port `--exec` bridge (`docker exec` / `wsl` / `ssh`), HMAC-SHA256 authenticated TCP (`serve`/`join`) with bounded anti-OOM reads, and firewall-free lockless file-channel rendezvous.
- **6 workload compatibility profiles & CI gate (`lockgauge check`):** `sqlite-rollback`, `sqlite-wal`, `flock-daemon`, `lmdb-bolt`, `git-atomic`, and `multithread-service`, with mount-specific remediation hints and exit codes (`0`/`1`/`2`/`3`).
- **Deep redacted fingerprinting:** Windows (`RtlGetVersion`, `GetVolumeInformationW`, `NtQueryVolumeInformationFile` SMB/9P/NFS dialect), Linux (`/proc/self/mountinfo` allowlisted options, WSL2/Docker/Podman/K8s hints), and macOS (`statfs` + `uname`).
- **Environment diff & matrix generator:** `lockgauge diff` regression detector and self-contained interactive HTML report generator (`lockgauge report --html`).
- **Zero external crate dependencies** and cross-OS GitHub Actions CI matrix.
