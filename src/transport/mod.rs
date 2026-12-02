//! Transport abstraction and RPC helpers shared by all 4 LockGauge transports:
//! 1. Local self-spawning pipe (`local_pipe`)
//! 2. Zero-port Exec Bridge (`exec_bridge` for docker/podman/wsl/ssh)
//! 3. Authenticated TCP (`auth_tcp` for serve/join)
//! 4. Lockless File-Channel Rendezvous (`file_rendezvous`)

pub mod auth_tcp;
pub mod exec_bridge;
pub mod file_rendezvous;
pub mod local_pipe;

use std::time::Duration;

use crate::crypto;
use crate::sys::{LockApi, LockErrKind, LockMode, LockRange, ShareMode, SysError};

pub const PROTOCOL_VERSION: &str = "1";
pub const MAX_RPC_LINE_BYTES: usize = 4096;

#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub os: String,
    pub arch: String,
    pub apis: Vec<LockApi>,
}

#[derive(Clone, Debug)]
pub enum RpcError {
    RemoteSys(SysError),
    Timeout(String),
    Transport(String),
    Protocol(String),
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcError::RemoteSys(e) => write!(f, "remote syscall error: {e}"),
            RpcError::Timeout(s) => write!(f, "timeout: {s}"),
            RpcError::Transport(s) => write!(f, "transport error: {s}"),
            RpcError::Protocol(s) => write!(f, "protocol error: {s}"),
        }
    }
}

pub trait WorkerClient: Send {
    fn raw_command(&mut self, cmd: &str, timeout: Duration) -> Result<String, RpcError>;
    fn shutdown(&mut self);
}

/// High-level typed RPC facade over any `WorkerClient` implementation (including mock fault-injection workers).
pub struct RpcSession {
    client: Box<dyn WorkerClient>,
    default_timeout: Duration,
}

impl RpcSession {
    pub fn new(client: Box<dyn WorkerClient>, default_timeout: Duration) -> Self {
        Self {
            client,
            default_timeout,
        }
    }

    pub fn set_timeout(&mut self, timeout: Duration) {
        self.default_timeout = timeout;
    }

    pub fn ping(&mut self) -> Result<(), RpcError> {
        let resp = self.send_ok("PING", self.default_timeout)?;
        if resp == "PONG" {
            Ok(())
        } else {
            Err(RpcError::Protocol(format!("unexpected ping reply: {resp}")))
        }
    }

    pub fn hello(&mut self) -> Result<PeerInfo, RpcError> {
        let resp = self.send_ok("HELLO", self.default_timeout)?;
        let parts: Vec<&str> = resp.split_whitespace().collect();
        if parts.len() < 3 {
            return Err(RpcError::Protocol(format!("invalid HELLO reply: {resp}")));
        }
        let apis = parts[2]
            .split(',')
            .filter_map(LockApi::parse)
            .collect();
        Ok(PeerInfo {
            os: parts[0].to_string(),
            arch: parts[1].to_string(),
            apis,
        })
    }

    pub fn attach_run(&mut self, run_id: &str) -> Result<(), RpcError> {
        self.send_ok(&format!("ATTACH {run_id}"), self.default_timeout)?;
        Ok(())
    }

    pub fn canary_read(&mut self) -> Result<(Vec<u8>, u64, u64), RpcError> {
        let resp = self.send_ok("CANARY_READ", self.default_timeout)?;
        let parts: Vec<&str> = resp.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(RpcError::Protocol(format!("bad CANARY_READ reply: {resp}")));
        }
        let bytes = crypto::from_hex(parts[0]).map_err(RpcError::Protocol)?;
        let dev = parts[1].parse::<u64>().map_err(|_| RpcError::Protocol("bad dev".into()))?;
        let ino = parts[2].parse::<u64>().map_err(|_| RpcError::Protocol("bad ino".into()))?;
        Ok((bytes, dev, ino))
    }

    pub fn canary_write(&mut self, data: &[u8]) -> Result<(), RpcError> {
        let hex = crypto::to_hex(data);
        self.send_ok(&format!("CANARY_WRITE {hex}"), self.default_timeout)?;
        Ok(())
    }

    pub fn open_slot(
        &mut self,
        slot: u8,
        create: bool,
        create_new: bool,
        share: ShareMode,
        open_lock: Option<LockMode>,
    ) -> Result<(u32, u64, u64), RpcError> {
        let ol = match open_lock {
            None => "none",
            Some(LockMode::Shared) => "sh",
            Some(LockMode::Exclusive) => "ex",
        };
        let cmd = format!(
            "OPEN {slot} {} {} {} {ol}",
            create as u8,
            create_new as u8,
            share.encode()
        );
        let resp = self.send_ok(&cmd, self.default_timeout)?;
        let parts: Vec<&str> = resp.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(RpcError::Protocol(format!("bad OPEN reply: {resp}")));
        }
        let fd = parts[0].parse::<u32>().map_err(|_| RpcError::Protocol("bad fd".into()))?;
        let dev = parts[1].parse::<u64>().map_err(|_| RpcError::Protocol("bad dev".into()))?;
        let ino = parts[2].parse::<u64>().map_err(|_| RpcError::Protocol("bad ino".into()))?;
        Ok((fd, dev, ino))
    }

    pub fn close_fd(&mut self, fd: u32) -> Result<(), RpcError> {
        self.send_ok(&format!("CLOSE {fd}"), self.default_timeout)?;
        Ok(())
    }

    pub fn close_all(&mut self) -> Result<(), RpcError> {
        self.send_ok("CLOSE_ALL", self.default_timeout)?;
        Ok(())
    }

    pub fn lock(
        &mut self,
        fd: u32,
        api: LockApi,
        mode: LockMode,
        range: LockRange,
        blocking: bool,
    ) -> Result<(), RpcError> {
        self.lock_with_timeout(fd, api, mode, range, blocking, self.default_timeout)
    }

    pub fn lock_with_timeout(
        &mut self,
        fd: u32,
        api: LockApi,
        mode: LockMode,
        range: LockRange,
        blocking: bool,
        timeout: Duration,
    ) -> Result<(), RpcError> {
        let cmd = format!(
            "LOCK {fd} {} {} {} {} {}",
            api.as_str(),
            mode.as_str(),
            blocking as u8,
            range.offset,
            range.len
        );
        self.send_ok(&cmd, timeout)?;
        Ok(())
    }

    pub fn unlock(&mut self, fd: u32, api: LockApi, range: LockRange) -> Result<(), RpcError> {
        let cmd = format!("UNLOCK {fd} {} {} {}", api.as_str(), range.offset, range.len);
        self.send_ok(&cmd, self.default_timeout)?;
        Ok(())
    }

    pub fn read_at(&mut self, fd: u32, offset: u64, len: usize) -> Result<Vec<u8>, RpcError> {
        let resp = self.send_ok(&format!("READ {fd} {offset} {len}"), self.default_timeout)?;
        if resp == "-" {
            return Ok(Vec::new());
        }
        crypto::from_hex(&resp).map_err(RpcError::Protocol)
    }

    pub fn write_at(
        &mut self,
        fd: u32,
        offset: u64,
        data: &[u8],
        do_fsync: bool,
    ) -> Result<usize, RpcError> {
        let hex = crypto::to_hex(data);
        let resp = self.send_ok(
            &format!("WRITE {fd} {offset} {hex} {}", do_fsync as u8),
            self.default_timeout,
        )?;
        resp.parse::<usize>()
            .map_err(|_| RpcError::Protocol(format!("bad WRITE reply: {resp}")))
    }

    pub fn unlink_slot(&mut self, slot: u8) -> Result<(), RpcError> {
        self.send_ok(&format!("UNLINK {slot}"), self.default_timeout)?;
        Ok(())
    }

    pub fn rename_slot(&mut self, src: u8, dst: u8) -> Result<(), RpcError> {
        self.send_ok(&format!("RENAME {src} {dst}"), self.default_timeout)?;
        Ok(())
    }

    pub fn mmap_open(&mut self, slot: u8, len: usize) -> Result<u32, RpcError> {
        let resp = self.send_ok(&format!("MMAP_OPEN {slot} {len}"), self.default_timeout)?;
        resp.parse::<u32>()
            .map_err(|_| RpcError::Protocol(format!("bad MMAP_OPEN reply: {resp}")))
    }

    pub fn mmap_write(&mut self, map_id: u32, offset: usize, val: u64) -> Result<(), RpcError> {
        self.send_ok(
            &format!("MMAP_WRITE {map_id} {offset} {val}"),
            self.default_timeout,
        )?;
        Ok(())
    }

    pub fn mmap_read(&mut self, map_id: u32, offset: usize) -> Result<u64, RpcError> {
        let resp = self.send_ok(
            &format!("MMAP_READ {map_id} {offset}"),
            self.default_timeout,
        )?;
        resp.parse::<u64>()
            .map_err(|_| RpcError::Protocol(format!("bad MMAP_READ reply: {resp}")))
    }

    pub fn mmap_close(&mut self, map_id: u32) -> Result<(), RpcError> {
        self.send_ok(&format!("MMAP_CLOSE {map_id}"), self.default_timeout)?;
        Ok(())
    }

    pub fn spawn_crash_holder(
        &mut self,
        slot: u8,
        api: LockApi,
        range: LockRange,
    ) -> Result<u32, RpcError> {
        let cmd = format!(
            "SPAWN_CRASH_HOLDER {slot} {} {} {}",
            api.as_str(),
            range.offset,
            range.len
        );
        let resp = self.send_ok(&cmd, self.default_timeout)?;
        resp.parse::<u32>()
            .map_err(|_| RpcError::Protocol(format!("bad SPAWN_CRASH_HOLDER reply: {resp}")))
    }

    pub fn kill_holder(&mut self) -> Result<(), RpcError> {
        self.send_ok("KILL_HOLDER", self.default_timeout)?;
        Ok(())
    }

    pub fn stress_run(
        &mut self,
        slot: u8,
        api: LockApi,
        iters: u32,
        timeout: Duration,
    ) -> Result<u32, RpcError> {
        let resp = self.send_ok(
            &format!("STRESS_RUN {slot} {} {iters}", api.as_str()),
            timeout,
        )?;
        resp.parse::<u32>()
            .map_err(|_| RpcError::Protocol(format!("bad STRESS_RUN reply: {resp}")))
    }

    pub fn shutdown(mut self) {
        let _ = self.client.raw_command("EXIT", Duration::from_millis(500));
        self.client.shutdown();
    }

    fn send_ok(&mut self, cmd: &str, timeout: Duration) -> Result<String, RpcError> {
        let line = self.client.raw_command(cmd, timeout)?;
        parse_rpc_reply(&line)
    }
}

pub fn parse_rpc_reply(line: &str) -> Result<String, RpcError> {
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    if trimmed == "OK" {
        return Ok(String::new());
    }
    if let Some(rest) = trimmed.strip_prefix("OK ") {
        return Ok(rest.to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("ERR ") {
        let mut parts = rest.splitn(3, ' ');
        let kind_str = parts.next().unwrap_or("OTHER");
        let code_str = parts.next().unwrap_or("0");
        let msg = parts.next().unwrap_or("").to_string();
        let kind = LockErrKind::parse(kind_str);
        let raw_code = code_str.parse::<i32>().unwrap_or(0);
        return Err(RpcError::RemoteSys(SysError::new(kind, raw_code, msg)));
    }
    Err(RpcError::Protocol(format!("unrecognized reply: {trimmed}")))
}

pub fn format_err_reply(err: &SysError) -> String {
    let clean_msg = err.message.replace(['\r', '\n'], " ");
    format!("ERR {} {} {}", err.kind.as_str(), err.raw_code, clean_msg)
}
