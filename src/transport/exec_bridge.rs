//! Transport 2: Zero-port Exec Bridge (`lockgauge cross <dir> --exec "..."`).
//! Bridges to Docker (`docker exec -i`), Podman, WSL2 (`wsl --`), or SSH over stdio pipes
//! without opening any TCP ports or punching firewall rules.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use crate::sys::ProcessGroupGuard;
use crate::transport::{RpcError, WorkerClient};

pub struct ExecBridgeClient {
    _guard: Option<ProcessGroupGuard>,
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<Result<String, String>>,
}

impl ExecBridgeClient {
    pub fn spawn(command_line: &str) -> Result<Self, RpcError> {
        let tokens = split_argv(command_line).map_err(RpcError::Transport)?;
        if tokens.is_empty() {
            return Err(RpcError::Transport("--exec command is empty".into()));
        }

        let guard = ProcessGroupGuard::new().ok();
        let mut child = Command::new(&tokens[0])
            .args(&tokens[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| {
                RpcError::Transport(format!("failed spawning --exec '{}': {e}", tokens[0]))
            })?;

        if let Some(ref g) = guard {
            let _ = g.attach(&child);
        }

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| RpcError::Transport("missing exec bridge stdin".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RpcError::Transport("missing exec bridge stdout".into()))?;

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        let _ = tx.send(Err("remote exec peer closed stdout".to_string()));
                        break;
                    }
                    Ok(_) => {
                        if tx.send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(format!("exec bridge read error: {e}")));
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

impl WorkerClient for ExecBridgeClient {
    fn raw_command(&mut self, cmd: &str, timeout: Duration) -> Result<String, RpcError> {
        writeln!(self.stdin, "{cmd}")
            .and_then(|()| self.stdin.flush())
            .map_err(|e| RpcError::Transport(format!("exec bridge write failed: {e}")))?;

        match self.rx.recv_timeout(timeout) {
            Ok(Ok(line)) => Ok(line),
            Ok(Err(e)) => Err(RpcError::Transport(e)),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(RpcError::Timeout(format!(
                "exec peer command '{cmd}' exceeded {}ms",
                timeout.as_millis()
            ))),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(RpcError::Transport("exec bridge disconnected".into()))
            }
        }
    }

    fn shutdown(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ExecBridgeClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Safe POSIX/Windows-friendly shell-style argument splitter (no subshell invocation!).
pub fn split_argv(input: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();
    let mut token_started = false;

    while let Some(ch) = chars.next() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                token_started = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                token_started = true;
            }
            '\\' if in_double => {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '"' | '\\') {
                        cur.push(chars.next().unwrap());
                    } else {
                        cur.push('\\');
                    }
                } else {
                    cur.push('\\');
                }
                token_started = true;
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if token_started {
                    args.push(std::mem::take(&mut cur));
                    token_started = false;
                }
            }
            c => {
                cur.push(c);
                token_started = true;
            }
        }
    }
    if in_single || in_double {
        return Err("unterminated quote in --exec command".to_string());
    }
    if token_started {
        args.push(cur);
    }
    Ok(args)
}
