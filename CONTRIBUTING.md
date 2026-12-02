# Contributing to LockGauge

Thank you for helping make file-locking behavior transparent across operating systems, containers, and network filesystems.

## Design Invariants

Please keep these core invariants intact in all pull requests:

1. **Zero external crate dependencies** — `Cargo.toml` `[dependencies]` must remain empty. All OS bindings belong in `src/sys/` and `src/fingerprint/` behind safe typed wrappers.
2. **No false positives on OS semantics** — Expected OS behavior (e.g., POSIX advisory locking, POSIX `fcntl` close-any-FD release, Windows non-splitting `UnlockFileEx`) must be classified as `SEMANTIC_INFO`, not `BROKEN_DANGEROUS`.
3. **Confined workspaces & redaction** — Workers must never accept raw file paths over RPC (numeric slot IDs only), and default JSON exports must never leak hostnames, usernames, IPs, UNC server names, or absolute paths.
4. **Strict lints & tests** — Every PR must pass:

```bash
cargo clippy --all-targets -- -D warnings
cargo test -- --nocapture
cargo build --release
```

## Contributing Environment Reports

To share empirical results from a new mount or cloud storage backend (e.g., AWS EFS, Azure Files, CephFS, JuiceFS, Docker VirtioFS, WSL2, SMB3):

```bash
lockgauge probe /mnt/target --json-out my-env.json
```

Verify `"redacted": true` is present in `my-env.json` before attaching it to an issue or PR.

## Licensing

By contributing to LockGauge, you agree that your contributions will be dual-licensed under the MIT License and Apache License 2.0, matching the project's license.
