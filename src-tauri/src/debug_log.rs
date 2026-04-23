//! Lightweight append-only debug logger. Writes to a user-visible file so we
//! can diagnose field issues without re-running the app under a debugger.
//!
//! Location:
//!   Windows: %APPDATA%\NSC Studio\nsc-studio-debug.log
//!   macOS:   ~/Library/Application Support/NSC Studio/nsc-studio-debug.log
//!   Linux:   ~/.config/NSC Studio/nsc-studio-debug.log
//!
//! The file is always append-only, is truncated to the last ~1 MB on startup
//! (checked cheaply on first write), and timestamped per line.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static LOG_FILE: Mutex<Option<PathBuf>> = Mutex::new(None);

fn log_path() -> Option<PathBuf> {
    if let Some(p) = LOG_FILE.lock().ok().and_then(|g| g.clone()) {
        return Some(p);
    }
    // Windows first since it's the primary target.
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map(|h| {
            let mut p = PathBuf::from(h);
            p.push("Library/Application Support");
            p
        })
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| {
                    let mut p = PathBuf::from(h);
                    p.push(".config");
                    p
                })
            })
    }?;
    let mut path = base;
    path.push("NSC Studio");
    std::fs::create_dir_all(&path).ok()?;
    path.push("nsc-studio-debug.log");

    // Truncate on startup if larger than 1 MB.
    if let Ok(md) = std::fs::metadata(&path) {
        if md.len() > 1_000_000 {
            let _ = File::create(&path);
        }
    }

    if let Ok(mut g) = LOG_FILE.lock() {
        *g = Some(path.clone());
    }
    Some(path)
}

fn timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

/// Append a single line to the debug log. Never panics; swallows I/O errors.
pub fn log(scope: &str, msg: impl AsRef<str>) {
    let Some(path) = log_path() else { return };
    let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) else {
        return;
    };
    let _ = writeln!(f, "{} [{scope}] {}", timestamp(), msg.as_ref());
}

/// Return the on-disk path to the debug log for surfacing in error messages.
pub fn log_path_display() -> String {
    log_path()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "(unknown)".into())
}
