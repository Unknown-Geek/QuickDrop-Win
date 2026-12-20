//! Rolling file logging configuration under `%APPDATA%\QuickDrop`.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use tracing_subscriber::EnvFilter;

use crate::storage;

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone)]
struct LogMakeWriter {
    file: Option<Arc<Mutex<File>>>,
}

struct LogWriter {
    file: Option<Arc<Mutex<File>>>,
}

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(debug_assertions)]
        {
            let _ = io::stdout().write_all(buf);
        }
        if let Some(file) = self.file.as_ref() {
            if let Ok(mut guard) = file.lock() {
                let _ = guard.write_all(buf);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        #[cfg(debug_assertions)]
        {
            let _ = io::stdout().flush();
        }
        if let Some(file) = self.file.as_ref() {
            if let Ok(mut guard) = file.lock() {
                let _ = guard.flush();
            }
        }
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogMakeWriter {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter {
            file: self.file.clone(),
        }
    }
}

fn open_log_file() -> Option<Arc<Mutex<File>>> {
    let data_dir = storage::app_data_dir();
    if storage::ensure_dir(&data_dir).is_err() {
        return None;
    }
    let log_path = data_dir.join("quickdrop-win.log");
    if let Ok(meta) = std::fs::metadata(&log_path) {
        if meta.len() > MAX_LOG_BYTES {
            let prev = data_dir.join("quickdrop-win.log.prev");
            let _ = std::fs::rename(&log_path, &prev);
        }
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .ok()
        .map(|file| Arc::new(Mutex::new(file)))
}

/// Configures rolling file logging under `%APPDATA%\QuickDrop\quickdrop-win.log`
/// (and stdout in debug builds).
pub fn init_tracing() {
    let file = open_log_file();
    let writer = LogMakeWriter { file };
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("quickdrop_win=debug,info")),
        )
        .with_ansi(cfg!(debug_assertions))
        .with_writer(writer)
        .init();
}

