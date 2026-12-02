//! Transport 4: Lockless File-Channel Rendezvous (`--rendezvous`).
//! Coordinates two peers purely through atomic `rename()` mailbox files inside the shared mount
//! when TCP ports and SSH/exec bridges are blocked by firewalls.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::crypto;
use crate::sys;
use crate::transport::{RpcError, WorkerClient};
use crate::worker::WorkerEngine;

fn write_and_sync(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

pub struct FileRendezvousClient {
    channel_dir: PathBuf,
    token: String,
    seq: u64,
    owned: bool,
}

impl FileRendezvousClient {
    pub fn create(shared_dir: &Path, session_id: &str, token: &str) -> Result<Self, RpcError> {
        validate_session_id(session_id)?;
        let channel_dir = shared_dir.join(format!(".lockgauge-rdv-{session_id}"));
        fs::create_dir_all(&channel_dir)
            .map_err(|e| RpcError::Transport(format!("create rendezvous dir: {e}")))?;

        // Purge any stale response/tmp mailbox files left behind by a previously aborted session.
        if let Ok(entries) = fs::read_dir(&channel_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let s = name.to_string_lossy();
                if s.starts_with("res_") || s.ends_with(".tmp") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }

        Ok(Self {
            channel_dir,
            token: token.to_string(),
            seq: 1,
            owned: true,
        })
    }

    fn sign_envelope(&self, direction: &str, seq: u64, payload: &str) -> String {
        let body = format!("{direction}:{seq}:{payload}");
        let mac = crypto::to_hex(&crypto::hmac_sha256(self.token.as_bytes(), body.as_bytes()));
        format!("{mac} {payload}")
    }

    fn verify_envelope(&self, direction: &str, seq: u64, raw: &str) -> Result<String, RpcError> {
        let mut parts = raw.trim_end_matches(&['\r', '\n'][..]).splitn(2, ' ');
        let mac_hex = parts
            .next()
            .ok_or_else(|| RpcError::Protocol("empty rendezvous envelope".into()))?;
        let payload = parts.next().unwrap_or("");
        let body = format!("{direction}:{seq}:{payload}");
        let expected = crypto::hmac_sha256(self.token.as_bytes(), body.as_bytes());
        let provided = crypto::from_hex(mac_hex).unwrap_or_default();
        if !crypto::ct_eq(&expected, &provided) {
            return Err(RpcError::Transport("rendezvous HMAC mismatch".into()));
        }
        Ok(payload.to_string())
    }
}

impl WorkerClient for FileRendezvousClient {
    fn raw_command(&mut self, cmd: &str, timeout: Duration) -> Result<String, RpcError> {
        let seq = self.seq;
        self.seq += 1;

        let req_tmp = self.channel_dir.join(format!("req_{seq:06}.tmp"));
        let req_msg = self.channel_dir.join(format!("req_{seq:06}.msg"));
        let res_msg = self.channel_dir.join(format!("res_{seq:06}.msg"));

        let signed = self.sign_envelope("REQ", seq, cmd);
        write_and_sync(&req_tmp, signed.as_bytes())
            .map_err(|e| RpcError::Transport(format!("write/sync req tmp: {e}")))?;
        sys::atomic_rename(&req_tmp, &req_msg)
            .map_err(|e| RpcError::Transport(format!("atomic rename req: {e}")))?;

        let deadline = Instant::now() + timeout;
        let mut sleep_ms = 5u64;
        loop {
            if res_msg.exists()
                && let Ok(raw) = fs::read_to_string(&res_msg)
            {
                let _ = fs::remove_file(&res_msg);
                return self.verify_envelope("RES", seq, &raw);
            }
            if Instant::now() >= deadline {
                return Err(RpcError::Timeout(format!(
                    "rendezvous seq {seq} ('{cmd}') timed out after {}ms",
                    timeout.as_millis()
                )));
            }
            thread::sleep(Duration::from_millis(sleep_ms));
            sleep_ms = (sleep_ms * 2).min(50);
        }
    }

    fn shutdown(&mut self) {
        if self.owned {
            let _ = fs::remove_dir_all(&self.channel_dir);
        }
    }
}

impl Drop for FileRendezvousClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Runs the passive worker side of File-Channel Rendezvous (`--rendezvous-worker`).
pub fn run_file_rendezvous_worker(
    shared_dir: &Path,
    session_id: &str,
    token: &str,
    idle_timeout: Duration,
) -> Result<(), String> {
    validate_session_id(session_id).map_err(|e| e.to_string())?;
    let channel_dir = shared_dir.join(format!(".lockgauge-rdv-{session_id}"));
    fs::create_dir_all(&channel_dir)
        .map_err(|e| format!("create rendezvous dir: {e}"))?;

    let mut engine = WorkerEngine::new(shared_dir.to_path_buf(), None);
    let mut seq = 1u64;
    let mut last_activity = Instant::now();
    let mut sleep_ms = 5u64;

    loop {
        let req_msg = channel_dir.join(format!("req_{seq:06}.msg"));
        if req_msg.exists()
            && let Ok(raw) = fs::read_to_string(&req_msg)
        {
            let _ = fs::remove_file(&req_msg);
            last_activity = Instant::now();
            sleep_ms = 5;

            let mut parts = raw.trim_end_matches(&['\r', '\n'][..]).splitn(2, ' ');
            let mac_hex = parts.next().unwrap_or("");
            let payload = parts.next().unwrap_or("");
            let expected = crypto::hmac_sha256(
                token.as_bytes(),
                format!("REQ:{seq}:{payload}").as_bytes(),
            );
            let provided = crypto::from_hex(mac_hex).unwrap_or_default();

            let (reply, should_exit) = if !crypto::ct_eq(&expected, &provided) {
                (
                    "ERR ACCESS_DENIED 0 invalid rendezvous HMAC".to_string(),
                    false,
                )
            } else {
                engine.handle_line(payload)
            };

            let res_mac = crypto::to_hex(&crypto::hmac_sha256(
                token.as_bytes(),
                format!("RES:{seq}:{reply}").as_bytes(),
            ));
            let res_tmp = channel_dir.join(format!("res_{seq:06}.tmp"));
            let res_msg = channel_dir.join(format!("res_{seq:06}.msg"));
            let _ = write_and_sync(&res_tmp, format!("{res_mac} {reply}").as_bytes());
            let _ = sys::atomic_rename(&res_tmp, &res_msg);
            seq += 1;
            if should_exit {
                break;
            }
            continue;
        }
        if last_activity.elapsed() >= idle_timeout {
            return Err("rendezvous worker timed out waiting for coordinator".to_string());
        }
        thread::sleep(Duration::from_millis(sleep_ms));
        sleep_ms = (sleep_ms * 2).min(50);
    }

    engine.close_all();
    Ok(())
}

fn validate_session_id(s: &str) -> Result<(), RpcError> {
    if s.is_empty()
        || s.len() > 32
        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Err(RpcError::Protocol("invalid rendezvous session_id".into()))
    } else {
        Ok(())
    }
}
