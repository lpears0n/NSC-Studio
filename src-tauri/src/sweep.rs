//! Sweep mode: watch a folder for Switch files, wait for downloads to
//! settle, then deep-verify every eligible file in batch. Designed for
//! blast-radius testing in a quarantine VM.
//!
//! Design:
//! - A single `SweepSession` owns one `notify::RecommendedWatcher` and a
//!   background coordinator task. The coordinator drains file-system events
//!   into a `last_change` timestamp and, every second, asks "has the folder
//!   been quiet for `settle_ms`?". When yes, it transitions from `Arming`
//!   to `Scanning`, enumerates eligible files, and runs them through
//!   `run_one` sequentially.
//! - Results are kept in memory and streamed to the frontend via two
//!   Tauri events:
//!   `sweep:update` for session-level changes and `sweep:item` for
//!   per-file transitions (started, progress, done, error).
//! - NSZ / XCZ are auto-decompressed to a scratch dir, deep-verified, and
//!   their scratch file removed.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::RwLock;
use serde::Serialize;
use tauri::{AppHandle, Emitter};

use crate::error::{AppError, AppResult};
use crate::formats::{self, VerifyResult};
use crate::keys::KeySet;

const ELIGIBLE_EXTENSIONS: &[&str] = &["nsp", "xci", "nsz", "xcz", "nca"];
const POLL_INTERVAL: Duration = Duration::from_millis(750);

#[derive(Clone, Serialize, Debug)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
pub enum SweepStatus {
    Idle,
    Arming,
    Scanning,
    Done,
    Stopped,
    Error,
}

#[derive(Clone, Serialize, Debug)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
pub enum ItemStatus {
    Pending,
    Decompressing,
    Verifying,
    Done,
    Error,
    Skipped,
}

#[derive(Clone, Serialize, Debug)]
pub struct SweepItem {
    pub id: String,
    pub path: String,
    pub file_name: String,
    pub size: u64,
    pub kind: String, // "nsp" | "xci" | "nsz" | "xcz" | "nca"
    pub status: ItemStatus,
    pub progress: f32,
    pub duration_ms: u64,
    pub result: Option<VerifyResult>,
    pub error: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Clone, Serialize, Debug)]
pub struct SweepSnapshot {
    pub watch_folder: String,
    pub settle_ms: u64,
    pub deep: bool,
    pub status: SweepStatus,
    pub started_at_ms: u64,
    pub armed_at_ms: u64,
    pub finished_at_ms: u64,
    pub seconds_until_scan: Option<u64>,
    /// Wall-time-accurate countdown in milliseconds. The frontend anchors
    /// this to `performance.now()` / `Date.now()` at receive time and
    /// interpolates via requestAnimationFrame so the displayed countdown
    /// doesn't jitter between backend polls.
    pub ms_until_scan: Option<u64>,
    pub items: Vec<SweepItem>,
    pub error: Option<String>,
}

struct SessionInner {
    watch_folder: PathBuf,
    settle_ms: u64,
    deep: bool,
    status: SweepStatus,
    started_at: Option<Instant>,
    armed_at: Option<Instant>,
    finished_at: Option<Instant>,
    last_change: Option<Instant>,
    items: Vec<SweepItem>,
    error: Option<String>,
    /// Stop flag toggled by `stop()` so the coordinator exits ASAP.
    stop: bool,
}

pub struct SweepSession {
    inner: Arc<RwLock<SessionInner>>,
    _watcher: RecommendedWatcher,
}

impl SweepSession {
    pub fn start(
        app: AppHandle,
        folder: PathBuf,
        settle_ms: u64,
        deep: bool,
        keys: Option<KeySet>,
    ) -> AppResult<Self> {
        if !folder.is_dir() {
            return Err(AppError::Other(format!(
                "sweep folder does not exist or is not a directory: {}",
                folder.display()
            )));
        }

        let inner = Arc::new(RwLock::new(SessionInner {
            watch_folder: folder.clone(),
            settle_ms,
            deep,
            status: SweepStatus::Arming,
            started_at: Some(Instant::now()),
            armed_at: None,
            finished_at: None,
            last_change: Some(Instant::now()),
            items: Vec::new(),
            error: None,
            stop: false,
        }));

        // File-system watcher. Any create / write / remove in the folder
        // bumps `last_change`, which resets the quiet-period timer.
        let inner_w = Arc::clone(&inner);
        let mut watcher = notify::recommended_watcher(
            move |res: notify::Result<notify::Event>| {
                if let Ok(ev) = res {
                    use notify::EventKind;
                    if matches!(
                        ev.kind,
                        EventKind::Create(_)
                            | EventKind::Modify(_)
                            | EventKind::Remove(_)
                    ) {
                        inner_w.write().last_change = Some(Instant::now());
                    }
                }
            },
        )
        .map_err(|e| AppError::Other(format!("failed to start folder watcher: {e}")))?;

        watcher
            .watch(&folder, RecursiveMode::NonRecursive)
            .map_err(|e| AppError::Other(format!("failed to watch folder: {e}")))?;

        emit_update(&app, &inner.read());

        // Stash the current KeySet in the process-wide session slot so the
        // coordinator thread (which outlives any single command invocation)
        // can pick it up without wrestling with `State<'_, _>` Send bounds.
        *SESSION_KEYS.write() = keys;

        // Coordinator task. Polls the inner state, waits for the settle
        // window to pass, then runs the batch sequentially.
        let coord_inner = Arc::clone(&inner);
        let coord_app = app.clone();
        std::thread::spawn(move || {
            coordinate(coord_app, coord_inner);
        });

        Ok(SweepSession {
            inner,
            _watcher: watcher,
        })
    }

    pub fn stop(&self) {
        let mut g = self.inner.write();
        g.stop = true;
        if matches!(g.status, SweepStatus::Arming) {
            g.status = SweepStatus::Stopped;
            g.finished_at = Some(Instant::now());
        }
    }

    pub fn snapshot(&self) -> SweepSnapshot {
        snapshot_of(&self.inner.read())
    }
}

/// Side-channel for the active KeySet so the coordinator thread (which
/// outlives any single command invocation) can pull it without fighting
/// Send bounds on the Tauri `State<'_, _>`. Protected by RwLock; only
/// `SweepSession::start` writes, coordinator only reads.
static SESSION_KEYS: once_cell::sync::Lazy<RwLock<Option<KeySet>>> =
    once_cell::sync::Lazy::new(|| RwLock::new(None));

fn coordinate(app: AppHandle, inner: Arc<RwLock<SessionInner>>) {
    // Phase 1: arming. Wait for the quiet period to pass.
    loop {
        std::thread::sleep(POLL_INTERVAL);

        let (stop, last_change, settle_ms, status_arming) = {
            let g = inner.read();
            (
                g.stop,
                g.last_change.unwrap_or_else(Instant::now),
                g.settle_ms,
                matches!(g.status, SweepStatus::Arming),
            )
        };

        if stop || !status_arming {
            return;
        }

        let quiet_for = last_change.elapsed();
        let settle = Duration::from_millis(settle_ms);
        if quiet_for >= settle {
            let mut g = inner.write();
            g.status = SweepStatus::Scanning;
            g.armed_at = Some(Instant::now());
        } else {
            // snapshot_of() recomputes the remaining time with ms
            // precision at emit time, so we don't need to pass it in.
            emit_update(&app, &inner.read());
            continue;
        }

        emit_update(&app, &inner.read());
        break;
    }

    // Phase 2: scanning. Enumerate eligible files, run each.
    let folder = inner.read().watch_folder.clone();
    let deep = inner.read().deep;
    let files = enumerate_eligible(&folder);

    let mut items: Vec<SweepItem> = files
        .iter()
        .enumerate()
        .map(|(idx, p)| make_item(idx, p))
        .collect();
    inner.write().items = items.clone();
    emit_update(&app, &inner.read());

    let keys_opt = SESSION_KEYS.read().clone();

    #[allow(clippy::needless_range_loop)]
    for idx in 0..items.len() {
        if inner.read().stop {
            break;
        }

        // Mark item as verifying (or decompressing if it needs a prepass).
        let path = PathBuf::from(&items[idx].path);
        let kind = items[idx].kind.clone();
        let needs_decompress = matches!(kind.as_str(), "nsz" | "xcz");

        {
            let g = &mut inner.write();
            let item = &mut g.items[idx];
            item.status = if needs_decompress {
                ItemStatus::Decompressing
            } else {
                ItemStatus::Verifying
            };
            items[idx] = item.clone();
        }
        emit_item(&app, &items[idx]);

        let started = Instant::now();
        let outcome = run_one(&app, idx, &path, &kind, deep, keys_opt.as_ref(), &inner);
        let elapsed_ms = started.elapsed().as_millis() as u64;

        let mut g = inner.write();
        let item = &mut g.items[idx];
        item.duration_ms = elapsed_ms;
        match outcome {
            Ok(result) => {
                item.progress = 1.0;
                item.status = ItemStatus::Done;
                item.result = Some(result);
            }
            Err(err) => {
                item.status = ItemStatus::Error;
                item.error = Some(err.to_string());
            }
        }
        let snap = item.clone();
        drop(g);
        emit_item(&app, &snap);
        emit_update(&app, &inner.read());
    }

    // Phase 3: done.
    let mut g = inner.write();
    g.finished_at = Some(Instant::now());
    g.status = if g.stop {
        SweepStatus::Stopped
    } else {
        SweepStatus::Done
    };
    drop(g);
    emit_update(&app, &inner.read());
}

fn run_one(
    app: &AppHandle,
    idx: usize,
    path: &Path,
    kind: &str,
    deep: bool,
    keys: Option<&KeySet>,
    inner: &Arc<RwLock<SessionInner>>,
) -> AppResult<VerifyResult> {
    // For NSZ / XCZ: decompress to a scratch NSP, verify that, clean up.
    let (verify_path, _cleanup) = if matches!(kind, "nsz" | "xcz") {
        let scratch_dir = scratch_dir_for_sweep()?;
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("sweep-item");
        let out = scratch_dir.join(format!("{stem}.nsp"));

        let inner_for_progress = Arc::clone(inner);
        let app_for_progress = app.clone();
        let decomp_progress = move |p: f32| {
            // Decompression takes up the first 40% of the item's progress.
            let p = p.clamp(0.0, 1.0) * 0.40;
            let mut g = inner_for_progress.write();
            if let Some(it) = g.items.get_mut(idx) {
                it.progress = p;
                let snap = it.clone();
                drop(g);
                emit_item(&app_for_progress, &snap);
            }
        };

        match kind {
            "nsz" => formats::convert::nsz_to_nsp(path, &scratch_dir, &decomp_progress)?,
            "xcz" => formats::convert::xcz_to_nsp(path, &scratch_dir, &decomp_progress)?,
            _ => unreachable!(),
        };

        // `nsz_to_nsp` / `xcz_to_nsp` picked their own output filename.
        // Find it: the first .nsp whose stem matches or otherwise the
        // newest .nsp in the scratch dir.
        let emitted = find_latest_nsp(&scratch_dir).unwrap_or(out);
        let snap = {
            let mut g = inner.write();
            let item = &mut g.items[idx];
            item.status = ItemStatus::Verifying;
            item.progress = 0.40;
            item.clone()
        };
        emit_item(app, &snap);
        (emitted.clone(), Some(ScratchFile(emitted)))
    } else {
        (path.to_path_buf(), None)
    };

    let inner_for_progress = Arc::clone(inner);
    let app_for_progress = app.clone();
    let base: f32 = if matches!(kind, "nsz" | "xcz") { 0.40 } else { 0.0 };
    let span: f32 = 1.0 - base;
    let verify_progress = move |p: f32| {
        let p = base + span * p.clamp(0.0, 1.0);
        let mut g = inner_for_progress.write();
        if let Some(it) = g.items.get_mut(idx) {
            it.progress = p;
            let snap = it.clone();
            drop(g);
            emit_item(&app_for_progress, &snap);
        }
    };

    let result = formats::verify_path(&verify_path, keys, deep, &verify_progress)?;
    Ok(result)
}

struct ScratchFile(PathBuf);
impl Drop for ScratchFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn enumerate_eligible(folder: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    if let Ok(rd) = std::fs::read_dir(folder) {
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if ELIGIBLE_EXTENSIONS.contains(&ext.as_str()) && seen.insert(p.clone()) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn make_item(idx: usize, path: &Path) -> SweepItem {
    let kind = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "unknown".into());
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    SweepItem {
        id: format!("sweep-{idx}"),
        path: path.to_string_lossy().into_owned(),
        file_name: path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("(?)")
            .to_string(),
        size,
        kind,
        status: ItemStatus::Pending,
        progress: 0.0,
        duration_ms: 0,
        result: None,
        error: None,
        notes: Vec::new(),
    }
}

fn snapshot_of(g: &SessionInner) -> SweepSnapshot {
    let now = Instant::now();
    let elapsed_ms = |t: Option<Instant>| t.map(|s| now.saturating_duration_since(s).as_millis() as u64).unwrap_or(0);
    let quiet_for = g.last_change.map(|t| now.saturating_duration_since(t));
    let (seconds_until_scan, ms_until_scan) = match (matches!(g.status, SweepStatus::Arming), quiet_for) {
        (true, Some(q)) => {
            let settle = Duration::from_millis(g.settle_ms);
            let remaining = settle.saturating_sub(q);
            (Some(remaining.as_secs()), Some(remaining.as_millis() as u64))
        }
        _ => (None, None),
    };
    SweepSnapshot {
        watch_folder: g.watch_folder.to_string_lossy().into_owned(),
        settle_ms: g.settle_ms,
        deep: g.deep,
        status: g.status.clone(),
        started_at_ms: elapsed_ms(g.started_at),
        armed_at_ms: elapsed_ms(g.armed_at),
        finished_at_ms: elapsed_ms(g.finished_at),
        seconds_until_scan,
        ms_until_scan,
        items: g.items.clone(),
        error: g.error.clone(),
    }
}

fn emit_update(app: &AppHandle, g: &SessionInner) {
    let snap = snapshot_of(g);
    let _ = app.emit("sweep:update", &snap);
}

fn emit_item(app: &AppHandle, item: &SweepItem) {
    let _ = app.emit("sweep:item", item);
}

fn find_latest_nsp(dir: &Path) -> Option<PathBuf> {
    let rd = std::fs::read_dir(dir).ok()?;
    let mut best: Option<(PathBuf, std::time::SystemTime)> = None;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("nsp"))
        {
            if let Ok(meta) = std::fs::metadata(&p) {
                if let Ok(modified) = meta.modified() {
                    match &best {
                        Some((_, bm)) if modified <= *bm => {}
                        _ => best = Some((p.clone(), modified)),
                    }
                }
            }
        }
    }
    best.map(|(p, _)| p)
}

/// Scratch directory for sweep decompression. Prefers
/// `cache_dir/NSC Studio/sweep-scratch/` so SteamOS/tmpfs users don't
/// blow out RAM on a multi-GB NSZ, with a fallback chain to temp.
fn scratch_dir_for_sweep() -> AppResult<PathBuf> {
    let base = dirs_cache_dir()
        .or_else(|| Some(std::env::temp_dir()))
        .ok_or_else(|| AppError::Other("no writable scratch location".into()))?;
    let dir = base.join("NSC Studio").join("sweep-scratch");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn dirs_cache_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    }
    #[cfg(target_os = "macos")]
    {
        dirs_home_subdir("Library/Caches")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
            return Some(PathBuf::from(xdg));
        }
        dirs_home_subdir(".cache")
    }
}

#[cfg(unix)]
fn dirs_home_subdir(sub: &str) -> Option<PathBuf> {
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(sub))
}

// CSV export ---------------------------------------------------------------

pub fn export_csv(snapshot: &SweepSnapshot) -> String {
    let mut out = String::new();
    out.push_str("file_name,path,kind,size_bytes,status,duration_ms,valid,title_name,title_id,version,content_count,error\n");
    for it in &snapshot.items {
        let (valid, title_name, title_id, version, content_count) = match &it.result {
            Some(r) => (
                if r.valid { "yes" } else { "no" }.to_string(),
                r.title
                    .as_ref()
                    .and_then(|t| t.title_name.clone())
                    .unwrap_or_default(),
                r.title
                    .as_ref()
                    .map(|t| t.title_id.clone())
                    .unwrap_or_default(),
                r.title
                    .as_ref()
                    .map(|t| t.title_version.clone())
                    .unwrap_or_default(),
                r.title
                    .as_ref()
                    .map(|t| t.content_count.to_string())
                    .unwrap_or_default(),
            ),
            None => (String::new(), String::new(), String::new(), String::new(), String::new()),
        };
        let status_s = serde_json::to_string(&it.status).unwrap_or_default();
        out.push_str(&csv_row(&[
            &it.file_name,
            &it.path,
            &it.kind,
            &it.size.to_string(),
            status_s.trim_matches('"'),
            &it.duration_ms.to_string(),
            &valid,
            &title_name,
            &title_id,
            &version,
            &content_count,
            it.error.as_deref().unwrap_or(""),
        ]));
        out.push('\n');
    }
    out
}

fn csv_row(cells: &[&str]) -> String {
    cells
        .iter()
        .map(|c| csv_escape(c))
        .collect::<Vec<_>>()
        .join(",")
}

fn csv_escape(s: &str) -> String {
    let needs = s.contains(',') || s.contains('"') || s.contains('\n');
    if needs {
        let escaped = s.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        s.to_string()
    }
}
