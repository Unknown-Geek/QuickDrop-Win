//! Per-user Windows named-pipe IPC allowing Explorer multi-select (`MultiSelectModel=Player`)
//! invocations of `quickdrop-win.exe --send "<file>" --to "<id>"` to hand paths off
//! to the already-running daemon and batch them into a single transfer session.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Debounce delay after the latest file arrives for a target before sending the batch.
pub const BATCH_DEBOUNCE: Duration = Duration::from_millis(300);

/// Maximum wait from the first file in a burst for a target so large selections flush promptly.
pub const BATCH_MAX_WAIT: Duration = Duration::from_millis(1500);

/// Maximum serialized JSON payload accepted per pipe connection (64 KiB).
pub const MAX_IPC_MESSAGE_BYTES: usize = 64 * 1024;

/// Maximum time a short-lived Explorer client retries when the pipe is momentarily busy.
#[cfg(windows)]
const CLIENT_RETRY_TIMEOUT: Duration = Duration::from_millis(1500);

/// Retry backoff when Windows returns `ERROR_PIPE_BUSY` (231) during a multi-file burst.
#[cfg(windows)]
const CLIENT_RETRY_DELAY: Duration = Duration::from_millis(15);

/// JSON line payload sent from a short-lived `--send` client to the running daemon.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SendIpcRequest {
    pub target: String,
    pub files: Vec<PathBuf>,
}

/// Sanitizes a username or identifier into a safe named-pipe suffix.
pub fn sanitize_pipe_suffix(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if cleaned.is_empty() {
        "default".to_string()
    } else {
        cleaned
    }
}

/// Returns the per-user Windows named pipe path used by the daemon and `--send` clients.
pub fn default_pipe_name() -> String {
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default();
    format!(
        r"\\.\pipe\QuickDrop.Windows.SendPipe.{}",
        sanitize_pipe_suffix(&user)
    )
}

#[derive(Debug)]
struct PendingBatch {
    first_at: Instant,
    last_at: Instant,
    files: Vec<PathBuf>,
}

impl PendingBatch {
    fn deadline(&self, debounce: Duration, max_wait: Duration) -> Instant {
        (self.last_at + debounce).min(self.first_at + max_wait)
    }
}

/// Pure per-target batcher that coalesces rapid file-send requests into one
/// transfer session per target endpoint ID.
#[derive(Debug)]
pub struct SendBatcher {
    debounce: Duration,
    max_wait: Duration,
    pending: BTreeMap<String, PendingBatch>,
}

impl Default for SendBatcher {
    fn default() -> Self {
        Self::new(BATCH_DEBOUNCE, BATCH_MAX_WAIT)
    }
}

impl SendBatcher {
    pub fn new(debounce: Duration, max_wait: Duration) -> Self {
        Self {
            debounce,
            max_wait,
            pending: BTreeMap::new(),
        }
    }

    /// Adds `files` for `target`, preserving order and deduplicating identical paths.
    pub fn push(&mut self, target: String, files: Vec<PathBuf>, now: Instant) {
        if target.trim().is_empty() || files.is_empty() {
            return;
        }
        let entry = self.pending.entry(target).or_insert_with(|| PendingBatch {
            first_at: now,
            last_at: now,
            files: Vec::new(),
        });
        entry.last_at = now;
        for path in files {
            if !entry.files.contains(&path) {
                entry.files.push(path);
            }
        }
    }

    /// Earliest deadline among all pending target batches.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.pending
            .values()
            .map(|b| b.deadline(self.debounce, self.max_wait))
            .min()
    }

    /// Drains all target batches whose deadline has been reached by `now`.
    pub fn drain_ready(&mut self, now: Instant) -> Vec<(String, Vec<PathBuf>)> {
        let ready_keys: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, batch)| batch.deadline(self.debounce, self.max_wait) <= now)
            .map(|(key, _)| key.clone())
            .collect();
        let mut ready = Vec::with_capacity(ready_keys.len());
        for key in ready_keys {
            if let Some(batch) = self.pending.remove(&key) {
                if !batch.files.is_empty() {
                    ready.push((key, batch.files));
                }
            }
        }
        ready
    }
}

/// Parses a single bounded JSON line into a [`SendIpcRequest`].
pub fn parse_ipc_request_line(line: &str) -> Option<SendIpcRequest> {
    if line.len() > MAX_IPC_MESSAGE_BYTES {
        return None;
    }
    let req: SendIpcRequest = serde_json::from_str(line.trim()).ok()?;
    if req.target.trim().is_empty() || req.files.is_empty() {
        return None;
    }
    Some(req)
}

/// Attempts to hand off `(target, files)` to the already-running daemon over
/// the default per-user named pipe.
///
/// Returns `Ok(true)` if the daemon accepted the request, `Ok(false)` if no
/// daemon pipe is listening, and `Err` on unexpected serialization/I/O failures.
pub fn try_send_to_daemon(target: &str, files: &[PathBuf]) -> anyhow::Result<bool> {
    #[cfg(windows)]
    {
        try_send_to_pipe(&default_pipe_name(), target, files)
    }
    #[cfg(not(windows))]
    {
        let _ = (target, files);
        Ok(false)
    }
}

/// Attempts to send `(target, files)` to a specific Windows named pipe using a
/// lightweight synchronous client (avoids spinning up a Tokio runtime per file).
#[cfg(windows)]
pub fn try_send_to_pipe(pipe_name: &str, target: &str, files: &[PathBuf]) -> anyhow::Result<bool> {
    use std::fs::OpenOptions;
    use std::io::{ErrorKind, Write};

    let req = SendIpcRequest {
        target: target.to_string(),
        files: files.to_vec(),
    };
    let mut payload = serde_json::to_vec(&req)?;
    if payload.len() >= MAX_IPC_MESSAGE_BYTES {
        anyhow::bail!("IPC send request exceeds {MAX_IPC_MESSAGE_BYTES} bytes");
    }
    payload.push(b'\n');

    let deadline = Instant::now() + CLIENT_RETRY_TIMEOUT;
    let mut file = loop {
        match OpenOptions::new().write(true).open(pipe_name) {
            Ok(f) => break f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) if e.raw_os_error() == Some(231) && Instant::now() < deadline => {
                // ERROR_PIPE_BUSY: wait briefly for the daemon accept loop to spin up the next instance.
                std::thread::sleep(CLIENT_RETRY_DELAY);
            }
            Err(e) => return Err(e.into()),
        }
    };

    file.write_all(&payload)?;
    file.flush()?;
    Ok(true)
}

/// Spawns the named-pipe server and per-target batching loop inside the daemon.
///
/// Each ready `(target_endpoint_id, files)` batch is delivered to `on_batch`.
#[cfg(windows)]
pub fn spawn_send_ipc_server<F>(pipe_name: String, on_batch: F)
where
    F: Fn(String, Vec<PathBuf>) + Send + Sync + 'static,
{
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
    use tokio::net::windows::named_pipe::ServerOptions;
    use tokio::sync::mpsc;

    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<SendIpcRequest>();

    let accept_pipe_name = pipe_name.clone();
    tokio::spawn(async move {
        let mut server = match ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&accept_pipe_name)
        {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("failed to create Explorer send IPC pipe {accept_pipe_name}: {e}");
                return;
            }
        };

        loop {
            if let Err(e) = server.connect().await {
                tracing::debug!("send IPC pipe connect error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }

            let connected = server;
            let next_server = match ServerOptions::new()
                .reject_remote_clients(true)
                .create(&accept_pipe_name)
            {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(
                        "failed to recreate Explorer send IPC pipe {accept_pipe_name}: {e}"
                    );
                    return;
                }
            };
            server = next_server;

            let tx = req_tx.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(connected.take((MAX_IPC_MESSAGE_BYTES + 1) as u64));
                let mut line = String::new();
                match reader.read_line(&mut line).await {
                    Ok(0) => {}
                    Ok(_) => {
                        if let Some(req) = parse_ipc_request_line(&line) {
                            let _ = tx.send(req);
                        } else {
                            tracing::debug!("ignoring malformed or oversized send IPC message");
                        }
                    }
                    Err(e) => {
                        tracing::debug!("failed to read send IPC request: {e}");
                    }
                }
            });
        }
    });

    tokio::spawn(async move {
        let mut batcher = SendBatcher::default();
        loop {
            let next_deadline = batcher.next_deadline();
            match next_deadline {
                Some(deadline) => {
                    let sleep_dur = deadline.saturating_duration_since(Instant::now());
                    tokio::select! {
                        maybe_req = req_rx.recv() => match maybe_req {
                            Some(req) => batcher.push(req.target, req.files, Instant::now()),
                            None => break,
                        },
                        _ = tokio::time::sleep(sleep_dur) => {
                            for (target, files) in batcher.drain_ready(Instant::now()) {
                                on_batch(target, files);
                            }
                        }
                    }
                }
                None => match req_rx.recv().await {
                    Some(req) => batcher.push(req.target, req.files, Instant::now()),
                    None => break,
                },
            }
        }
    });
}

#[cfg(not(windows))]
pub fn spawn_send_ipc_server<F>(_pipe_name: String, _on_batch: F)
where
    F: Fn(String, Vec<PathBuf>) + Send + Sync + 'static,
{
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_pipe_suffix_keeps_safe_chars_and_falls_back() {
        assert_eq!(sanitize_pipe_suffix("Shravan_01-PC"), "Shravan_01-PC");
        assert_eq!(sanitize_pipe_suffix(r"a\b/c:d*e?"), "abcde");
        assert_eq!(sanitize_pipe_suffix("!!!"), "default");
        assert_eq!(sanitize_pipe_suffix(&"x".repeat(60)).len(), 32);
    }

    #[test]
    fn send_batcher_debounces_deduplicates_and_caps_max_wait() {
        let mut batcher = SendBatcher::new(Duration::from_millis(300), Duration::from_millis(1000));
        let t0 = Instant::now();
        assert!(batcher.next_deadline().is_none());

        batcher.push("J5nP".into(), vec![PathBuf::from("a.png")], t0);
        assert_eq!(
            batcher.next_deadline(),
            Some(t0 + Duration::from_millis(300))
        );
        assert!(batcher
            .drain_ready(t0 + Duration::from_millis(299))
            .is_empty());

        // Second file resets debounce window and deduplicates repeated path.
        batcher.push(
            "J5nP".into(),
            vec![PathBuf::from("a.png"), PathBuf::from("b.png")],
            t0 + Duration::from_millis(200),
        );
        assert_eq!(
            batcher.next_deadline(),
            Some(t0 + Duration::from_millis(500))
        );

        // Continuous arrivals cannot exceed max_wait from first_at.
        batcher.push(
            "J5nP".into(),
            vec![PathBuf::from("c.png")],
            t0 + Duration::from_millis(850),
        );
        assert_eq!(
            batcher.next_deadline(),
            Some(t0 + Duration::from_millis(1000))
        );

        let ready = batcher.drain_ready(t0 + Duration::from_millis(1000));
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].0, "J5nP");
        assert_eq!(
            ready[0].1,
            vec![
                PathBuf::from("a.png"),
                PathBuf::from("b.png"),
                PathBuf::from("c.png"),
            ]
        );
        assert!(batcher.next_deadline().is_none());
    }

    #[test]
    fn parse_ipc_request_line_validates_payload() {
        let ok = parse_ipc_request_line(r#"{"target":"J5nP","files":["C:\\a.txt"]}"#).unwrap();
        assert_eq!(ok.target, "J5nP");
        assert_eq!(ok.files, vec![PathBuf::from(r"C:\a.txt")]);

        assert!(parse_ipc_request_line(r#"{"target":"","files":["a"]}"#).is_none());
        assert!(parse_ipc_request_line(r#"{"target":"J5nP","files":[]}"#).is_none());
        assert!(parse_ipc_request_line("not json").is_none());
        assert!(parse_ipc_request_line(&"a".repeat(MAX_IPC_MESSAGE_BYTES + 1)).is_none());
    }
}
