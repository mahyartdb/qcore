//! Psiphon/Cfon sidecar supervisor (FR-001a/001b, constitution Sidecar Trust
//! Boundary).
//!
//! The Psiphon client is an external hop process exposing a local proxy; the
//! Rust core dials it (research R6, Oblivion/warp-plus shape). Bounded
//! supervision: explicit executable path (never resolved from PATH), minimal
//! environment, stdout readiness handshake before use, capped restarts, secret
//! delivery via stdin (never argv), teardown on session end and on drop.
//! Restarts exhausted or readiness failed => fail closed naming sidecar,
//! cause, and exhausted bound.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Readiness announcement the sidecar MUST print on stdout:
/// `QCORE_SIDECAR_READY socks5=127.0.0.1:PORT`
pub const READY_PREFIX: &str = "QCORE_SIDECAR_READY socks5=";

/// How a secret reaches the sidecar. Stdin is implemented (write-once at
/// spawn, handle kept open); never argv (FR-001b). Debug never leaks bytes
/// (not even the length: secret length is a side channel). The payload
/// wipes via vetted `ZeroizeOnDrop` (#13: pre-v1 it was a plain `Vec<u8>`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SidecarSecret {
    pub payload: Vec<u8>,
}

impl std::fmt::Debug for SidecarSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<redacted>")
    }
}

/// Sidecar launch configuration.
#[derive(Debug, Clone)]
pub struct SidecarConfig {
    /// Explicit executable path. Never resolved from PATH by default.
    pub exe_path: PathBuf,
    pub args: Vec<String>,
    /// Secret bytes delivered on stdin (never argv).
    pub secret: Option<SidecarSecret>,
    pub ready_timeout: Duration,
    /// Restart cap. Exhaustion fails the session closed (FR-001a).
    pub max_restarts: u32,
}

impl SidecarConfig {
    pub fn new(exe_path: PathBuf) -> Self {
        SidecarConfig {
            exe_path,
            args: Vec::new(),
            secret: None,
            ready_timeout: Duration::from_secs(20),
            max_restarts: 3,
        }
    }
}

/// A running, ready sidecar.
pub struct RunningSidecar {
    child: Option<tokio::process::Child>,
    socks_addr: SocketAddr,
    restarts_used: u32,
    max_restarts: u32,
    exe_label: String,
    /// Owned stdin handle: keeps the pipe open (some clients block on EOF)
    /// and closes it on teardown. Never forgotten (a forgotten handle would
    /// leak the fd and break the EOF-on-teardown contract).
    _stdin: Option<tokio::process::ChildStdin>,
}

/// Bounded supervisor (cloneable so a running hop can retain it for revival).
#[derive(Debug, Clone)]
pub struct SidecarSupervisor {
    config: SidecarConfig,
}

impl SidecarSupervisor {
    pub fn new(config: SidecarConfig) -> Self {
        SidecarSupervisor { config }
    }

    /// Spawn + readiness handshake. Fails closed naming sidecar + cause.
    pub async fn spawn(&self) -> Result<RunningSidecar, String> {
        self.spawn_attempt(0).await
    }

    async fn spawn_attempt(&self, restarts_used: u32) -> Result<RunningSidecar, String> {
        let label = self.config.exe_path.display().to_string();
        if !self.config.exe_path.is_file() {
            return Err(format!(
                "sidecar `{label}`: executable not found (explicit path required)"
            ));
        }
        let mut cmd = tokio::process::Command::new(&self.config.exe_path);
        cmd.args(&self.config.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            // Minimal environment: inherit nothing secret-bearing.
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env(
                "SYSTEMROOT",
                std::env::var_os("SYSTEMROOT").unwrap_or_default(),
            )
            .kill_on_drop(true);
        // Secrets travel on stdin, never argv: assert none of the args looks
        // secret-bearing is the caller's job; the supervisor never appends any.
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("sidecar `{label}`: spawn: {e}"))?;

        // Deliver the secret on stdin first (write-once). The handle is
        // kept in `RunningSidecar`: stdin stays open (some clients block on
        // EOF) and closes on teardown.
        //
        // Delivery is bounded by the readiness deadline: it runs before
        // the handshake timer exists, and a sidecar that reads stdin only
        // after its own init plus a secret larger than the pipe buffer
        // would otherwise park this write indefinitely.
        let kept_stdin = if let Some(secret) = &self.config.secret {
            if let Some(mut stdin) = child.stdin.take() {
                let deliver = async {
                    stdin.write_all(&secret.payload).await?;
                    stdin.write_all(b"\n").await
                };
                let delivered = tokio::time::timeout(self.config.ready_timeout, deliver).await;
                let failure = match delivered {
                    Ok(Ok(())) => None,
                    Ok(Err(e)) => Some(format!("sidecar `{label}`: stdin secret delivery: {e}")),
                    Err(_) => Some(format!(
                        "sidecar `{label}`: stdin secret delivery timed out after {:?}",
                        self.config.ready_timeout
                    )),
                };
                if let Some(msg) = failure {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err(msg);
                }
                Some(stdin)
            } else {
                None
            }
        } else {
            // No secret: close stdin so sidecars waiting on a secret line see
            // EOF instead of blocking serve forever.
            drop(child.stdin.take());
            None
        };

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| format!("sidecar `{label}`: no stdout pipe for readiness handshake"))?;
        // The pipe's read end must outlive the handshake: dropping it when
        // READY arrived closed the pipe under a sidecar that logs to stdout
        // after announcing readiness, and its next write ended the process.
        // One reader task owns the pipe for the sidecar's whole life: it
        // looks for the READY line, reports it once, then keeps draining so
        // later output is discarded, never blocked. It ends at the child's
        // EOF (kill, exit, or teardown).
        let (ready_tx, ready_rx) =
            tokio::sync::oneshot::channel::<Result<Option<SocketAddr>, String>>();
        tokio::spawn(async move {
            let mut lines = tokio::io::BufReader::new(stdout).lines();
            let mut ready_tx = Some(ready_tx);
            let mut socks_addr = None;
            loop {
                let line = lines.next_line().await;
                match line {
                    Ok(Some(l)) => {
                        if socks_addr.is_some() {
                            continue; // past READY: drain and discard
                        }
                        if let Some(addr) = l.strip_prefix(READY_PREFIX) {
                            // Sidecar must bind loopback; a non-loopback
                            // announcement is not a readiness.
                            socks_addr = addr
                                .trim()
                                .parse::<SocketAddr>()
                                .ok()
                                .filter(|a| a.ip().is_loopback());
                            if let Some(addr) = socks_addr {
                                if let Some(tx) = ready_tx.take() {
                                    let _ = tx.send(Ok(Some(addr)));
                                }
                            }
                        }
                    }
                    // EOF before READY: the caller tells an early exit from
                    // a timeout.
                    Ok(None) => break,
                    Err(e) => {
                        if let Some(tx) = ready_tx.take() {
                            let _ = tx.send(Err(e.to_string()));
                        }
                        return;
                    }
                }
            }
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Ok(None));
            }
        });
        let deadline = tokio::time::sleep(self.config.ready_timeout);
        tokio::pin!(deadline);
        tokio::select! {
            _ = &mut deadline => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                Err(format!(
                    "sidecar `{label}`: readiness handshake timed out after {:?}",
                    self.config.ready_timeout
                ))
            }
            ready = ready_rx => match ready {
                // The reader task is never aborted and always sends exactly
                // one verdict, so a dropped sender cannot happen; fail
                // closed anyway rather than guess a readiness.
                Err(_) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    Err(format!(
                        "sidecar `{label}`: stdout reader ended before the handshake"
                    ))
                }
                Ok(Err(e)) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    Err(format!("sidecar `{label}`: stdout: {e}"))
                }
                Ok(Ok(Some(socks_addr))) => Ok(RunningSidecar {
                    child: Some(child),
                    socks_addr,
                    restarts_used,
                    max_restarts: self.config.max_restarts,
                    exe_label: label,
                    _stdin: kept_stdin,
                }),
                Ok(Ok(None)) => {
                    // EOF before READY: exited early? The exit wait is a
                    // readiness path too — bound it by the remaining budget
                    // (a wedged child cannot hang spawn past the handshake
                    // deadline).
                    match tokio::select! {
                        status = child.wait() => Some(status),
                        _ = &mut deadline => None,
                    } {
                        Some(status) => Err(format!(
                            "sidecar `{label}`: exited before readiness (status={status:?})"
                        )),
                        None => {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            Err(format!(
                                "sidecar `{label}`: readiness handshake timed out after {:?} (no exit after stdout EOF)",
                                self.config.ready_timeout
                            ))
                        }
                    }
                }
            },
        }
    }

    /// Restart policy hook: revive an exited sidecar while restarts remain,
    /// else fail closed naming the exhausted bound (FR-001a).
    pub async fn ensure_running(&self, running: &mut RunningSidecar) -> Result<(), String> {
        let alive = match running.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        };
        if alive {
            return Ok(());
        }
        if running.restarts_used >= running.max_restarts {
            return Err(format!(
                "sidecar `{}`: exited; restart cap {} exhausted (fail closed)",
                running.exe_label, running.max_restarts
            ));
        }
        let mut revived = self.spawn_attempt(running.restarts_used + 1).await?;
        running.child = revived.child.take();
        running.socks_addr = revived.socks_addr;
        running.restarts_used = revived.restarts_used;
        // Move the stdin handle too: dropping `revived` with it still inside
        // would EOF the fresh sidecar's stdin immediately.
        running._stdin = revived._stdin.take();
        Ok(())
    }
}

impl RunningSidecar {
    pub fn socks_addr(&self) -> SocketAddr {
        self.socks_addr
    }

    pub fn is_running(&mut self) -> bool {
        match self.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// Teardown on session end (kill-on-drop covers the rest).
    pub async fn teardown(mut self) {
        self.shutdown().await;
    }

    /// Orderly shutdown without consuming (for `stop()` behind a lock).
    pub async fn shutdown(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }
}

impl Drop for RunningSidecar {
    fn drop(&mut self) {
        // Best-effort synchronous kill; teardown() is the orderly path.
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize;

    #[test]
    fn sidecar_secret_debug_never_leaks() {
        let s = SidecarSecret {
            payload: b"hunter2-secret".to_vec(),
        };
        assert_eq!(format!("{s:?}"), "<redacted>");
    }

    #[test]
    fn sidecar_secret_zeroizes() {
        // The stdin payload is key material in transit: the vetted
        // `zeroize` impl must wipe it in place, not a hand-rolled loop.
        let mut s = SidecarSecret {
            payload: b"hunter2-secret".to_vec(),
        };
        s.zeroize();
        assert!(s.payload.iter().all(|&b| b == 0));
    }
}
