# Security Policy

## Threat Model & Built-In Defenses

LockGauge is designed to run safely on developer machines, CI runners, and shared mounts:

- **Confined Probe Workspace:** All probe operations occur strictly inside an ephemeral `.lockgauge-<runid>/` directory using opaque numeric slot IDs (`0..31`). Arbitrary file paths are never accepted over any RPC transport.
- **Symlink / Reparse-Point Refusal:** Slot opens use `O_NOFOLLOW` on Unix and `FILE_FLAG_OPEN_REPARSE_POINT` + reparse-attribute rejection on Windows.
- **Authenticated TCP Peer Mode:** `lockgauge serve` binds `127.0.0.1` by default, authenticates peers with an ephemeral token via HMAC-SHA256 challenge-response (constant-time comparison + failed-auth backoff), and enforces a strict 4 KiB bounded line reader to prevent OOM DoS.
- **Privacy Redaction:** Default JSON exports omit hostnames, usernames, IP addresses, UNC paths, and local directory paths, exporting only allowlisted locking-relevant mount flags.

## Reporting a Vulnerability

If you discover a security vulnerability (for example, path traversal, auth bypass, DoS, or PII leakage in redacted JSON), please **do not** open a public issue. Instead, report it privately via GitHub Security Advisories on `https://github.com/Crynspier/lockgauge/security/advisories/new`.
