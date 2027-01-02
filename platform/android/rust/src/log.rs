//! The node log of the app, `<dataDir>/node.log`, with one older file,
//! `node.log.1`, so that it stays small.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, Once, PoisonError};

use tracing_subscriber::EnvFilter;

const LOG_FILE: &str = "node.log";
const OLD_LOG_FILE: &str = "node.log.1";
/// At this size the log moves to `node.log.1`.
const MAX_BYTES: u64 = 1024 * 1024;
/// The most lines [`tail`] hands out.
const MAX_LINES: usize = 10_000;

/// Where the log goes; held while a line is written.
static DIRECTORY: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Write the log of this process to `data_dir` from now on.
pub fn to(data_dir: &Path) {
    *DIRECTORY.lock().unwrap_or_else(PoisonError::into_inner) = Some(data_dir.to_path_buf());
    static SET_UP: Once = Once::new();
    SET_UP.call_once(|| {
        // The file is opened for each line, so that leaving a domain, which
        // removes the folder, does not leave the log writing into nothing.
        let _ = dds_node::log_text::subscriber()
            .with_env_filter(EnvFilter::new("info"))
            .with_ansi(false)
            .with_writer(|| Sink)
            .try_init();
        let earlier = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic| {
            tracing::error!("internal error: {panic}");
            earlier(panic);
        }));
    });
}

struct Sink;

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(directory) = DIRECTORY
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_deref()
        {
            // A log that cannot be written must not stop the node.
            let _ = append(directory, bytes, MAX_BYTES);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn append(directory: &Path, bytes: &[u8], limit: u64) -> io::Result<()> {
    let path = directory.join(LOG_FILE);
    if std::fs::metadata(&path).is_ok_and(|m| m.len() + bytes.len() as u64 > limit) {
        std::fs::rename(&path, directory.join(OLD_LOG_FILE))?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

/// The last `max_lines` lines of the log, oldest first.
pub fn tail(data_dir: &Path, max_lines: usize) -> Vec<String> {
    let mut text = Vec::new();
    for name in [OLD_LOG_FILE, LOG_FILE] {
        if let Ok(bytes) = std::fs::read(data_dir.join(name)) {
            text.extend(bytes);
        }
    }
    let text = String::from_utf8_lossy(&text);
    let lines: Vec<&str> = text.lines().collect();
    let wanted = max_lines.min(MAX_LINES);
    lines[lines.len().saturating_sub(wanted)..]
        .iter()
        .map(|line| line.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_keeps_one_older_file_and_reads_across_both() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        assert!(tail(dir, 10).is_empty());
        for n in 0..100 {
            append(dir, format!("line {n:03}\n").as_bytes(), 200).unwrap();
        }
        for name in [LOG_FILE, OLD_LOG_FILE] {
            let len = std::fs::metadata(dir.join(name)).unwrap().len();
            assert!(len <= 200, "{name}: {len}");
        }
        assert_eq!(tail(dir, 2), ["line 098", "line 099"]);
        // 22 lines fit in one file.
        let all = tail(dir, 1000);
        assert!(all.len() > 22 && all.len() <= 44, "{}", all.len());
        assert!(tail(dir, 0).is_empty());
    }
}
