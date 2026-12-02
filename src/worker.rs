//! Sandboxed worker state machine (`--worker`) and disposable crash-holder (`--crash-holder`).
//! Operates strictly on numeric slot IDs (`0..31`) inside a confined `.lockgauge-<runid>/` directory.

use std::collections::HashMap;
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use crate::crypto;
use crate::sys::{
    self, LockApi, LockErrKind, LockMode, LockRange, NativeFile, OpenFlags, ShareMode, SharedMmap,
    SysError,
};
use crate::transport::{
    MAX_RPC_LINE_BYTES, format_err_reply, read_line_bounded, split_seq_tag,
};
use crate::workspace::ProbeWorkspace;

pub struct WorkerEngine {
    base_dir: PathBuf,
    workspace: Option<ProbeWorkspace>,
    next_fd: u32,
    fds: HashMap<u32, NativeFile>,
    next_map: u32,
    maps: HashMap<u32, SharedMmap>,
    crash_child: Option<Child>,
}

impl WorkerEngine {
    pub fn new(base_dir: PathBuf, attached_workspace: Option<ProbeWorkspace>) -> Self {
        Self {
            base_dir,
            workspace: attached_workspace,
            next_fd: 1,
            fds: HashMap::new(),
            next_map: 1,
            maps: HashMap::new(),
            crash_child: None,
        }
    }

    pub fn close_all(&mut self) {
        self.fds.clear();
        self.maps.clear();
        self.reap_crash_child();
    }

    fn reap_crash_child(&mut self) {
        if let Some(mut child) = self.crash_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn ws(&self) -> Result<&ProbeWorkspace, SysError> {
        self.workspace.as_ref().ok_or_else(|| {
            SysError::new(
                LockErrKind::Other,
                0,
                "worker not attached to a workspace; send ATTACH <run_id> first",
            )
        })
    }

    /// Processes a single RPC command line (with optional `@<seq>` tag). Returns `(reply_line, should_exit)`.
    pub fn handle_line(&mut self, raw_line: &str) -> (String, bool) {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            return ("OK".to_string(), false);
        }
        if trimmed.len() > MAX_RPC_LINE_BYTES {
            return (
                format_err_reply(&SysError::new(LockErrKind::Other, 0, "RPC line too long")),
                false,
            );
        }

        let (seq_tag, line) = split_seq_tag(trimmed);
        let (reply, should_exit) = self.dispatch_untagged(line);
        let framed = match seq_tag {
            Some(seq) => format!("@{seq} {reply}"),
            None => reply,
        };
        (framed, should_exit)
    }

    fn dispatch_untagged(&mut self, line: &str) -> (String, bool) {
        if line.is_empty() {
            return ("OK".to_string(), false);
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts[0] {
            "PING" => ("OK PONG".to_string(), false),
            "EXIT" => {
                self.close_all();
                ("OK BYE".to_string(), true)
            }
            "HELLO" => {
                let apis: Vec<&str> = sys::supported_lock_apis()
                    .into_iter()
                    .map(LockApi::as_str)
                    .collect();
                (
                    format!(
                        "OK {} {} {}",
                        std::env::consts::OS,
                        std::env::consts::ARCH,
                        apis.join(",")
                    ),
                    false,
                )
            }
            "ATTACH" => {
                if parts.len() != 2 {
                    return (bad_args("ATTACH <run_id>"), false);
                }
                match ProbeWorkspace::open_or_create_named(&self.base_dir, parts[1]) {
                    Ok(ws) => {
                        self.close_all();
                        self.workspace = Some(ws);
                        ("OK".to_string(), false)
                    }
                    Err(msg) => (
                        format_err_reply(&SysError::new(LockErrKind::Other, 0, msg)),
                        false,
                    ),
                }
            }
            "CANARY_READ" => match self.cmd_canary_read() {
                Ok(r) => (format!("OK {r}"), false),
                Err(e) => (format_err_reply(&e), false),
            },
            "CANARY_WRITE" => {
                if parts.len() != 2 {
                    return (bad_args("CANARY_WRITE <hex>"), false);
                }
                match self.cmd_canary_write(parts[1]) {
                    Ok(()) => ("OK".to_string(), false),
                    Err(e) => (format_err_reply(&e), false),
                }
            }
            "OPEN" => {
                if parts.len() != 6 {
                    return (bad_args("OPEN <slot> <create> <create_new> <share> <open_lock>"), false);
                }
                match self.cmd_open(&parts[1..]) {
                    Ok(r) => (format!("OK {r}"), false),
                    Err(e) => (format_err_reply(&e), false),
                }
            }
            "CLOSE" => {
                if parts.len() != 2 {
                    return (bad_args("CLOSE <fd>"), false);
                }
                if let Ok(fd) = parts[1].parse::<u32>() {
                    self.fds.remove(&fd);
                    ("OK".to_string(), false)
                } else {
                    (bad_args("invalid fd"), false)
                }
            }
            "CLOSE_ALL" => {
                self.close_all();
                ("OK".to_string(), false)
            }
            "LOCK" => {
                if parts.len() != 7 {
                    return (bad_args("LOCK <fd> <api> <mode> <blocking> <offset> <len>"), false);
                }
                match self.cmd_lock(&parts[1..]) {
                    Ok(()) => ("OK".to_string(), false),
                    Err(e) => (format_err_reply(&e), false),
                }
            }
            "UNLOCK" => {
                if parts.len() != 5 {
                    return (bad_args("UNLOCK <fd> <api> <offset> <len>"), false);
                }
                match self.cmd_unlock(&parts[1..]) {
                    Ok(()) => ("OK".to_string(), false),
                    Err(e) => (format_err_reply(&e), false),
                }
            }
            "READ" => {
                if parts.len() != 4 {
                    return (bad_args("READ <fd> <offset> <len>"), false);
                }
                match self.cmd_read(&parts[1..]) {
                    Ok(hex) => (format!("OK {hex}"), false),
                    Err(e) => (format_err_reply(&e), false),
                }
            }
            "WRITE" => {
                if parts.len() != 5 {
                    return (bad_args("WRITE <fd> <offset> <hex> <fsync>"), false);
                }
                match self.cmd_write(&parts[1..]) {
                    Ok(n) => (format!("OK {n}"), false),
                    Err(e) => (format_err_reply(&e), false),
                }
            }
            "UNLINK" => {
                if parts.len() != 2 {
                    return (bad_args("UNLINK <slot>"), false);
                }
                match self.cmd_unlink(parts[1]) {
                    Ok(()) => ("OK".to_string(), false),
                    Err(e) => (format_err_reply(&e), false),
                }
            }
            "RENAME" => {
                if parts.len() != 3 {
                    return (bad_args("RENAME <src> <dst>"), false);
                }
                match self.cmd_rename(parts[1], parts[2]) {
                    Ok(()) => ("OK".to_string(), false),
                    Err(e) => (format_err_reply(&e), false),
                }
            }
            "MMAP_OPEN" => {
                if parts.len() != 3 {
                    return (bad_args("MMAP_OPEN <slot> <len>"), false);
                }
                match self.cmd_mmap_open(parts[1], parts[2]) {
                    Ok(id) => (format!("OK {id}"), false),
                    Err(e) => (format_err_reply(&e), false),
                }
            }
            "MMAP_WRITE" => {
                if parts.len() != 4 {
                    return (bad_args("MMAP_WRITE <id> <offset> <val>"), false);
                }
                match self.cmd_mmap_write(parts[1], parts[2], parts[3]) {
                    Ok(()) => ("OK".to_string(), false),
                    Err(e) => (format_err_reply(&e), false),
                }
            }
            "MMAP_READ" => {
                if parts.len() != 3 {
                    return (bad_args("MMAP_READ <id> <offset>"), false);
                }
                match self.cmd_mmap_read(parts[1], parts[2]) {
                    Ok(v) => (format!("OK {v}"), false),
                    Err(e) => (format_err_reply(&e), false),
                }
            }
            "MMAP_CLOSE" => {
                if parts.len() != 2 {
                    return (bad_args("MMAP_CLOSE <id>"), false);
                }
                if let Ok(id) = parts[1].parse::<u32>() {
                    self.maps.remove(&id);
                    ("OK".to_string(), false)
                } else {
                    (bad_args("invalid map_id"), false)
                }
            }
            "SPAWN_CRASH_HOLDER" => {
                if parts.len() != 5 {
                    return (bad_args("SPAWN_CRASH_HOLDER <slot> <api> <offset> <len>"), false);
                }
                match self.cmd_spawn_crash_holder(&parts[1..]) {
                    Ok(pid) => (format!("OK {pid}"), false),
                    Err(e) => (format_err_reply(&e), false),
                }
            }
            "KILL_HOLDER" => match self.cmd_kill_holder() {
                Ok(()) => ("OK".to_string(), false),
                Err(e) => (format_err_reply(&e), false),
            },
            "STRESS_RUN" => {
                if parts.len() != 4 {
                    return (bad_args("STRESS_RUN <slot> <api> <iters>"), false);
                }
                match self.cmd_stress_run(parts[1], parts[2], parts[3]) {
                    Ok(done) => (format!("OK {done}"), false),
                    Err(e) => (format_err_reply(&e), false),
                }
            }
            other => (
                format_err_reply(&SysError::new(
                    LockErrKind::Other,
                    0,
                    format!("unknown command: {other}"),
                )),
                false,
            ),
        }
    }

    fn cmd_canary_read(&self) -> Result<String, SysError> {
        let path = self.ws()?.canary_path();
        let f = NativeFile::open(
            &path,
            OpenFlags {
                read: true,
                write: false,
                create: false,
                create_new: false,
                truncate: false,
                no_follow: true,
                share: ShareMode::ALL,
                open_lock: None,
            },
        )?;
        let data = f.read_at(0, 128)?;
        let (dev, ino) = f.file_id().unwrap_or((0, 0));
        Ok(format!("{} {dev} {ino}", crypto::to_hex(&data)))
    }

    fn cmd_canary_write(&self, hex: &str) -> Result<(), SysError> {
        let bytes = crypto::from_hex(hex).map_err(|e| SysError::new(LockErrKind::Other, 0, e))?;
        let path = self.ws()?.canary_path();
        let f = NativeFile::open(&path, OpenFlags::read_write_create())?;
        f.set_len(bytes.len() as u64)?;
        f.write_at(0, &bytes, true)?;
        Ok(())
    }

    fn cmd_open(&mut self, args: &[&str]) -> Result<String, SysError> {
        let slot: u8 = args[0].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad slot"))?;
        let create = args[1] == "1";
        let create_new = args[2] == "1";
        let share_bits: u8 = args[3].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad share"))?;
        let open_lock = match args[4] {
            "none" => None,
            "sh" => Some(LockMode::Shared),
            "ex" => Some(LockMode::Exclusive),
            _ => return Err(SysError::new(LockErrKind::Other, 0, "bad open_lock")),
        };
        let flags = OpenFlags {
            read: true,
            write: true,
            create,
            create_new,
            truncate: false,
            no_follow: true,
            share: ShareMode::decode(share_bits),
            open_lock,
        };
        let f = self.ws()?.open_slot(slot, flags)?;
        let (dev, ino) = f.file_id().unwrap_or((0, 0));
        let fd_id = self.next_fd;
        self.next_fd += 1;
        self.fds.insert(fd_id, f);
        Ok(format!("{fd_id} {dev} {ino}"))
    }

    fn cmd_lock(&self, args: &[&str]) -> Result<(), SysError> {
        let fd_id: u32 = args[0].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad fd"))?;
        let api = LockApi::parse(args[1]).ok_or_else(|| SysError::unsupported("unknown api"))?;
        let mode = LockMode::parse(args[2]).ok_or_else(|| SysError::new(LockErrKind::Other, 0, "bad mode"))?;
        let blocking = args[3] == "1";
        let offset: u64 = args[4].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad offset"))?;
        let len: u64 = args[5].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad len"))?;
        let f = self
            .fds
            .get(&fd_id)
            .ok_or_else(|| SysError::new(LockErrKind::Other, 0, "unknown fd_id"))?;
        f.lock(api, mode, LockRange::new(offset, len), blocking)
    }

    fn cmd_unlock(&self, args: &[&str]) -> Result<(), SysError> {
        let fd_id: u32 = args[0].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad fd"))?;
        let api = LockApi::parse(args[1]).ok_or_else(|| SysError::unsupported("unknown api"))?;
        let offset: u64 = args[2].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad offset"))?;
        let len: u64 = args[3].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad len"))?;
        let f = self
            .fds
            .get(&fd_id)
            .ok_or_else(|| SysError::new(LockErrKind::Other, 0, "unknown fd_id"))?;
        f.unlock(api, LockRange::new(offset, len))
    }

    fn cmd_read(&self, args: &[&str]) -> Result<String, SysError> {
        let fd_id: u32 = args[0].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad fd"))?;
        let offset: u64 = args[1].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad offset"))?;
        let len: usize = args[2].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad len"))?;
        let f = self
            .fds
            .get(&fd_id)
            .ok_or_else(|| SysError::new(LockErrKind::Other, 0, "unknown fd_id"))?;
        let data = f.read_at(offset, len.min(1024))?;
        if data.is_empty() {
            Ok("-".to_string())
        } else {
            Ok(crypto::to_hex(&data))
        }
    }

    fn cmd_write(&self, args: &[&str]) -> Result<usize, SysError> {
        let fd_id: u32 = args[0].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad fd"))?;
        let offset: u64 = args[1].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad offset"))?;
        let data = crypto::from_hex(args[2]).map_err(|e| SysError::new(LockErrKind::Other, 0, e))?;
        let do_fsync = args[3] == "1";
        let f = self
            .fds
            .get(&fd_id)
            .ok_or_else(|| SysError::new(LockErrKind::Other, 0, "unknown fd_id"))?;
        f.write_at(offset, &data, do_fsync)
    }

    fn cmd_unlink(&self, slot_s: &str) -> Result<(), SysError> {
        let slot: u8 = slot_s.parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad slot"))?;
        self.ws()?.unlink_slot(slot)
    }

    fn cmd_rename(&self, src_s: &str, dst_s: &str) -> Result<(), SysError> {
        let src: u8 = src_s.parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad src"))?;
        let dst: u8 = dst_s.parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad dst"))?;
        self.ws()?.rename_slot(src, dst)
    }

    fn cmd_mmap_open(&mut self, slot_s: &str, len_s: &str) -> Result<u32, SysError> {
        let slot: u8 = slot_s.parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad slot"))?;
        let len: usize = len_s.parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad len"))?;
        let path = self.ws()?.slot_path(slot)?;
        let map = SharedMmap::map(&path, len.clamp(64, 65536))?;
        let id = self.next_map;
        self.next_map += 1;
        self.maps.insert(id, map);
        Ok(id)
    }

    fn cmd_mmap_write(&self, id_s: &str, off_s: &str, val_s: &str) -> Result<(), SysError> {
        let id: u32 = id_s.parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad map_id"))?;
        let off: usize = off_s.parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad offset"))?;
        let val: u64 = val_s.parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad val"))?;
        let m = self
            .maps
            .get(&id)
            .ok_or_else(|| SysError::new(LockErrKind::Other, 0, "unknown map_id"))?;
        m.write_u64(off, val)
    }

    fn cmd_mmap_read(&self, id_s: &str, off_s: &str) -> Result<u64, SysError> {
        let id: u32 = id_s.parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad map_id"))?;
        let off: usize = off_s.parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad offset"))?;
        let m = self
            .maps
            .get(&id)
            .ok_or_else(|| SysError::new(LockErrKind::Other, 0, "unknown map_id"))?;
        m.read_u64(off)
    }

    fn cmd_spawn_crash_holder(&mut self, args: &[&str]) -> Result<u32, SysError> {
        self.reap_crash_child();
        let slot: u8 = args[0].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad slot"))?;
        let api = LockApi::parse(args[1]).ok_or_else(|| SysError::unsupported("unknown api"))?;
        let offset: u64 = args[2].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad offset"))?;
        let len: u64 = args[3].parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad len"))?;
        let path = self.ws()?.slot_path(slot)?;
        let exe = std::env::current_exe()
            .map_err(|e| SysError::new(LockErrKind::Other, 0, format!("current_exe: {e}")))?;

        let mut child = Command::new(exe)
            .arg("--crash-holder")
            .arg(&path)
            .arg(api.as_str())
            .arg(offset.to_string())
            .arg(len.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| SysError::new(LockErrKind::Other, 0, format!("spawn crash holder: {e}")))?;

        let pid = child.id();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| SysError::new(LockErrKind::Other, 0, "missing child stdout"))?;

        // Bounded startup read so a hung crash-holder never deadlocks the worker.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let res = read_line_bounded(&mut reader, 256).map(|opt| opt.unwrap_or_default());
            let _ = tx.send(res);
        });

        let line = match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(l)) => l,
            Ok(Err(e)) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SysError::new(
                    LockErrKind::Other,
                    0,
                    format!("read crash holder: {e}"),
                ));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SysError::new(
                    LockErrKind::Other,
                    0,
                    "crash holder timed out before printing LOCKED",
                ));
            }
        };
        if !line.trim().starts_with("LOCKED") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(SysError::new(
                LockErrKind::Other,
                0,
                format!("crash holder failed to lock: {}", line.trim()),
            ));
        }
        self.crash_child = Some(child);
        Ok(pid)
    }

    fn cmd_kill_holder(&mut self) -> Result<(), SysError> {
        if let Some(mut child) = self.crash_child.take() {
            let pid = child.id();
            let _ = sys::hard_kill_pid(pid);
            let _ = child.wait();
            Ok(())
        } else {
            Err(SysError::new(LockErrKind::Other, 0, "no active crash holder"))
        }
    }

    fn cmd_stress_run(&self, slot_s: &str, api_s: &str, iters_s: &str) -> Result<u32, SysError> {
        let slot: u8 = slot_s.parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad slot"))?;
        let api = LockApi::parse(api_s).ok_or_else(|| SysError::unsupported("unknown api"))?;
        let iters: u32 = iters_s.parse().map_err(|_| SysError::new(LockErrKind::Other, 0, "bad iters"))?;
        let f = self.ws()?.open_slot(slot, OpenFlags::read_write_create())?;
        let range = LockRange::new(0, 8);
        for _ in 0..iters {
            f.lock(api, LockMode::Exclusive, range, true)?;
            let raw = f.read_at(0, 8)?;
            let cur = if raw.len() == 8 {
                u64::from_le_bytes(raw.try_into().unwrap())
            } else {
                0
            };
            let next = cur.wrapping_add(1);
            f.write_at(0, &next.to_le_bytes(), false)?;
            f.unlock(api, range)?;
        }
        Ok(iters)
    }
}

impl Drop for WorkerEngine {
    fn drop(&mut self) {
        self.close_all();
    }
}

fn bad_args(expected: &str) -> String {
    format_err_reply(&SysError::new(
        LockErrKind::Other,
        0,
        format!("bad args; expected: {expected}"),
    ))
}

/// Entrypoint for `lockgauge --worker <dir>` (communicates over stdin/stdout).
pub fn run_stdio_worker(dir: &Path, is_already_workspace: bool) -> i32 {
    sys::install_worker_parent_death_guard();
    let attached = if is_already_workspace {
        match ProbeWorkspace::attach_existing(dir) {
            Ok(w) => Some(w),
            Err(e) => {
                eprintln!("worker attach failed: {e}");
                return 1;
            }
        }
    } else {
        None
    };

    let mut engine = WorkerEngine::new(dir.to_path_buf(), attached);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut reader = BufReader::new(stdin.lock());

    loop {
        let line = match read_line_bounded(&mut reader, MAX_RPC_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                let _ = writeln!(out, "ERR OTHER 0 {e}");
                let _ = out.flush();
                break;
            }
        };
        let (reply, should_exit) = engine.handle_line(&line);
        if writeln!(out, "{reply}").is_err() || out.flush().is_err() {
            break;
        }
        if should_exit {
            break;
        }
    }
    engine.close_all();
    0
}

/// Entrypoint for `lockgauge --crash-holder <path> <api> <offset> <len>`.
/// Acquires the requested exclusive lock, prints `LOCKED`, and sleeps until hard-killed.
pub fn run_crash_holder(path: &Path, api_str: &str, offset: u64, len: u64) -> i32 {
    sys::install_worker_parent_death_guard();
    let Some(api) = LockApi::parse(api_str) else {
        println!("ERR unknown api");
        return 1;
    };
    let file = match NativeFile::open(path, OpenFlags::read_write_create()) {
        Ok(f) => f,
        Err(e) => {
            println!("ERR {e}");
            return 1;
        }
    };
    if let Err(e) = file.lock(api, LockMode::Exclusive, LockRange::new(offset, len), false) {
        println!("ERR {e}");
        return 1;
    }
    println!("LOCKED");
    let _ = io::stdout().flush();

    // Hold lock until parent kills us with SIGKILL/TerminateProcess, or exit immediately on stdin EOF.
    let mut buf = [0u8; 16];
    let _ = io::Read::read(&mut io::stdin(), &mut buf);
    drop(file);
    0
}
