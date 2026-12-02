//! Transport 1: Self-spawning local worker over stdin/stdout pipes,
//! guarded by Windows Job Objects / Linux PR_SET_PDEATHSIG, bounded 4 KiB line reads,
//! and `@seq`-aware timeout recovery.

use std::io::{BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use crate::sys::ProcessGroupGuard;
use crate::transport::{MAX_RPC_LINE_BYTES, RpcError, WorkerClient, read_line_bounded};

pub struct LocalPipeClient {
    _guard: Option<ProcessGroupGuard>,
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<Result<String, String>>,
}

impl LocalPipeClient {
    pub fn spawn(workspace_dir: &Path) -> Result<Self, RpcError> {
        let exe = std::env::current_exe()
            .map_err(|e| RpcError::Transport(format!("current_exe failed: {e}")))?;
        Self::spawn_with_exe(&exe, workspace_dir)
    }

    pub fn spawn_with_exe(exe: &Path, workspace_dir: &Path) -> Result<Self, RpcError> {
        let guard = ProcessGroupGuard::new().ok();

        let mut child = Command::new(exe)
            .arg("--worker-workspace")
            .arg(workspace_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| RpcError::Transport(format!("failed spawning local worker: {e}")))?;

        if let Some(ref g) = guard {
            let _ = g.attach(&child);
        }

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| RpcError::Transport("missing worker stdin".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RpcError::Transport("missing worker stdout".into()))?;

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                match read_line_bounded(&mut reader, MAX_RPC_LINE_BYTES) {
                    Ok(None) => {
                        let _ = tx.send(Err("worker closed stdout".to_string()));
                        break;
                    }
                    Ok(Some(line)) => {
                        if tx.send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(format!("worker stdout read error: {e}")));
                        break;
                    }
                }
            }
        });

        Ok(Self {
            _guard: guard,
            child,
            stdin,
            rx,
        })
    }
}

impl WorkerClient for LocalPipeClient {
    fn raw_command(&mut self, cmd: &str, timeout: Duration) -> Result<String, RpcError> {
        writeln!(self.stdin, "{cmd}")
            .and_then(|()| self.stdin.flush())
            .map_err(|e| RpcError::Transport(format!("write to local worker failed: {e}")))?;
        self.recv_next(timeout)
    }

    fn recv_next(&mut self, timeout: Duration) -> Result<String, RpcError> {
        match self.rx.recv_timeout(timeout) {
            Ok(Ok(line)) => Ok(line),
            Ok(Err(e)) => Err(RpcError::Transport(e)),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(RpcError::Timeout(format!(
                "local worker reply exceeded {}ms",
                timeout.as_millis()
            ))),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(RpcError::Transport("local worker disconnected".into()))
            }
        }
    }

    fn shutdown(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for LocalPipeClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}
