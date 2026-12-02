//! Transport 3: Authenticated TCP (`serve` / `join`) with ephemeral token,
//! HMAC-SHA256 challenge-response authentication, connect timeout, bounded line reads
//! (anti-OOM DoS), auth failure backoff, and default `127.0.0.1` bind.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::thread;
use std::time::Duration;

use crate::crypto;
use crate::transport::{MAX_RPC_LINE_BYTES, PROTOCOL_VERSION, RpcError, WorkerClient};
use crate::worker::WorkerEngine;

const AUTH_FAIL_BACKOFF: Duration = Duration::from_millis(250);

/// Reads at most `max_bytes` from `reader` until `\n`, preventing unbounded memory allocation
/// from adversarial peers that omit newline terminators.
fn read_line_bounded(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
) -> Result<Option<String>, std::io::Error> {
    let mut line = String::new();
    let n = reader
        .by_ref()
        .take((max_bytes + 1) as u64)
        .read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    if line.len() > max_bytes || (!line.ends_with('\n') && line.len() == max_bytes) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("RPC line exceeded {max_bytes}-byte limit"),
        ));
    }
    Ok(Some(line))
}

pub struct AuthTcpClient {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
}

impl AuthTcpClient {
    pub fn connect(addr: &str, token: &str, timeout: Duration) -> Result<Self, RpcError> {
        let sock_addr = addr
            .to_socket_addrs()
            .map_err(|e| RpcError::Transport(format!("resolve '{addr}' failed: {e}")))?
            .next()
            .ok_or_else(|| RpcError::Transport(format!("no socket addresses for '{addr}'")))?;

        let stream = TcpStream::connect_timeout(&sock_addr, timeout)
            .map_err(|e| RpcError::Transport(format!("TCP connect to {addr} failed: {e}")))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let writer = stream
            .try_clone()
            .map_err(|e| RpcError::Transport(format!("TCP clone failed: {e}")))?;
        let mut client = Self {
            reader: BufReader::new(stream),
            writer,
        };

        let challenge = read_line_bounded(&mut client.reader, MAX_RPC_LINE_BYTES)
            .map_err(|e| RpcError::Transport(format!("reading auth challenge failed: {e}")))?
            .ok_or_else(|| RpcError::Transport("peer closed before challenge".into()))?;

        let parts: Vec<&str> = challenge.split_whitespace().collect();
        if parts.len() != 3 || parts[0] != "CHALLENGE" {
            return Err(RpcError::Protocol(format!(
                "invalid server challenge: {}",
                challenge.trim()
            )));
        }
        let proto = parts[1];
        let nonce = parts[2];
        let payload = format!("lockgauge-auth:{proto}:{nonce}");
        let mac = crypto::hmac_sha256(token.as_bytes(), payload.as_bytes());
        let mac_hex = crypto::to_hex(&mac);

        writeln!(client.writer, "AUTH {mac_hex}")
            .and_then(|()| client.writer.flush())
            .map_err(|e| RpcError::Transport(format!("sending AUTH failed: {e}")))?;

        let auth_resp = read_line_bounded(&mut client.reader, MAX_RPC_LINE_BYTES)
            .map_err(|e| RpcError::Transport(format!("reading auth response failed: {e}")))?
            .ok_or_else(|| RpcError::Transport("peer closed during auth".into()))?;

        if auth_resp.trim() != "OK AUTH" {
            return Err(RpcError::Transport(format!(
                "authentication rejected by peer: {}",
                auth_resp.trim()
            )));
        }

        Ok(client)
    }
}

impl WorkerClient for AuthTcpClient {
    fn raw_command(&mut self, cmd: &str, timeout: Duration) -> Result<String, RpcError> {
        let _ = self.reader.get_ref().set_read_timeout(Some(timeout));
        let _ = self.writer.set_write_timeout(Some(timeout));

        writeln!(self.writer, "{cmd}")
            .and_then(|()| self.writer.flush())
            .map_err(|e| RpcError::Transport(format!("TCP write failed: {e}")))?;

        match read_line_bounded(&mut self.reader, MAX_RPC_LINE_BYTES) {
            Ok(None) => Err(RpcError::Transport("TCP peer closed connection".into())),
            Ok(Some(line)) => Ok(line),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                Err(RpcError::Timeout(format!(
                    "TCP command '{cmd}' timed out after {}ms",
                    timeout.as_millis()
                )))
            }
            Err(e) => Err(RpcError::Transport(format!("TCP read failed: {e}"))),
        }
    }

    fn shutdown(&mut self) {
        let _ = self.writer.shutdown(std::net::Shutdown::Both);
    }
}

/// Runs a single-session (`--once`) or persistent authenticated TCP worker peer.
pub fn run_tcp_server(
    base_dir: &Path,
    bind_addr: &str,
    token: &str,
    once: bool,
) -> Result<(), String> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("failed to bind {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| bind_addr.to_string());

    eprintln!("LockGauge peer server listening on {local_addr}");
    eprintln!("Shared directory: {}", base_dir.display());
    eprintln!("Session token:    {token}");
    eprintln!(
        "Run on peer:      lockgauge join <peer_shared_dir> --host {local_addr} --token {token}"
    );

    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(e) => {
                eprintln!("accept error: {e}");
                continue;
            }
        };
        if let Err(e) = serve_connection(stream, base_dir, token) {
            eprintln!("peer session ended: {e}");
        }
        if once {
            break;
        }
    }
    Ok(())
}

pub fn serve_connection(stream: TcpStream, base_dir: &Path, token: &str) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut writer = stream
        .try_clone()
        .map_err(|e| format!("clone stream: {e}"))?;
    let mut reader = BufReader::new(stream);

    // Issue fresh 128-bit challenge nonce per connection
    let nonce = crypto::random_hex(16).map_err(|e| format!("rng: {e}"))?;
    writeln!(writer, "CHALLENGE {PROTOCOL_VERSION} {nonce}")
        .and_then(|()| writer.flush())
        .map_err(|e| format!("send challenge: {e}"))?;

    let auth_line = match read_line_bounded(&mut reader, MAX_RPC_LINE_BYTES) {
        Ok(Some(l)) => l,
        Ok(None) => return Err("peer closed before AUTH".to_string()),
        Err(e) => {
            let _ = writeln!(writer, "ERR OTHER 0 {e}");
            return Err(format!("read auth: {e}"));
        }
    };

    let parts: Vec<&str> = auth_line.split_whitespace().collect();
    if parts.len() != 2 || parts[0] != "AUTH" {
        thread::sleep(AUTH_FAIL_BACKOFF);
        let _ = writeln!(writer, "ERR ACCESS_DENIED 0 expected AUTH");
        return Err("missing AUTH handshake".to_string());
    }

    let expected_payload = format!("lockgauge-auth:{PROTOCOL_VERSION}:{nonce}");
    let expected_mac = crypto::hmac_sha256(token.as_bytes(), expected_payload.as_bytes());
    let provided_mac = crypto::from_hex(parts[1]).unwrap_or_default();

    if !crypto::ct_eq(&expected_mac, &provided_mac) {
        thread::sleep(AUTH_FAIL_BACKOFF);
        let _ = writeln!(writer, "ERR ACCESS_DENIED 0 invalid token");
        return Err("authentication failed (invalid token)".to_string());
    }

    writeln!(writer, "OK AUTH")
        .and_then(|()| writer.flush())
        .map_err(|e| format!("send OK AUTH: {e}"))?;

    let mut engine = WorkerEngine::new(base_dir.to_path_buf(), None);
    loop {
        let line = match read_line_bounded(&mut reader, MAX_RPC_LINE_BYTES) {
            Ok(None) => break,
            Ok(Some(l)) => l,
            Err(e) => {
                let _ = writeln!(writer, "ERR OTHER 0 {e}");
                break;
            }
        };
        let (reply, should_exit) = engine.handle_line(&line);
        writeln!(writer, "{reply}")
            .and_then(|()| writer.flush())
            .map_err(|e| format!("write: {e}"))?;
        if should_exit {
            break;
        }
    }
    engine.close_all();
    Ok(())
}
