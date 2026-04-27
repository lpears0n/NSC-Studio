use std::path::PathBuf;

use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

use crate::error::AppResult;
use crate::formats::{self, VerifyResult};
use crate::formats::analyze::{self as fmt_analyze, AnalysisReport};
use crate::formats::compare::{self as fmt_compare, CompareResult};
use crate::formats::convert::{self as fmt_convert, ConvertResult};
use crate::formats::extract::{self as fmt_extract, ExtractResult};
use crate::state::AppState;

#[derive(Serialize)]
pub struct KeysStatus {
    path: Option<String>,
    loaded: bool,
    key_count: usize,
}

#[tauri::command]
pub fn get_keys_status(state: State<'_, AppState>) -> KeysStatus {
    let (path, loaded, key_count) = state.keys_status();
    KeysStatus { path, loaded, key_count }
}

#[tauri::command]
pub fn get_debug_log_path() -> String {
    crate::debug_log::log_path_display()
}

#[tauri::command]
pub fn get_app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[tauri::command]
pub fn set_keys_path(path: String, state: State<'_, AppState>) -> AppResult<()> {
    state.set_keys_path(&PathBuf::from(path))?;
    Ok(())
}

#[tauri::command]
pub async fn verify_file(
    path: String,
    job_id: String,
    deep: Option<bool>,
    state: State<'_, AppState>,
    app: AppHandle,
) -> AppResult<VerifyResult> {
    let keys = state.keys();
    let path_buf = PathBuf::from(path);
    let deep = deep.unwrap_or(false);

    let progress_emitter = {
        let app = app.clone();
        let job_id = job_id.clone();
        move |progress: f32| {
            let _ = app.emit(
                "verify:progress",
                serde_json::json!({
                    "job_id": job_id,
                    "progress": progress,
                }),
            );
        }
    };

    tokio::task::spawn_blocking(move || {
        formats::verify_path(&path_buf, keys.as_ref(), deep, &progress_emitter)
    })
    .await
    .map_err(|e| crate::error::AppError::Other(format!("task join: {e}")))?
}

#[tauri::command]
pub async fn extract_file(
    path: String,
    output_dir: String,
    job_id: String,
    app: AppHandle,
) -> AppResult<ExtractResult> {
    let source = PathBuf::from(path);
    let out = PathBuf::from(output_dir);

    let progress_emitter = {
        let app = app.clone();
        let job_id = job_id.clone();
        move |progress: f32| {
            let _ = app.emit(
                "extract:progress",
                serde_json::json!({
                    "job_id": job_id,
                    "progress": progress,
                }),
            );
        }
    };

    tokio::task::spawn_blocking(move || {
        fmt_extract::extract_path(&source, &out, &progress_emitter)
    })
    .await
    .map_err(|e| crate::error::AppError::Other(format!("task join: {e}")))?
}

#[tauri::command]
pub async fn analyze_file(
    path: String,
    job_id: String,
    app: AppHandle,
) -> AppResult<AnalysisReport> {
    let source = PathBuf::from(path);

    // Scratch directory under the OS temp, unique per job so concurrent
    // analyses can't stomp on each other and the user can easily find it.
    let mut scratch = std::env::temp_dir();
    scratch.push("nsc-studio");
    scratch.push("analysis");
    scratch.push(&job_id);

    let progress_emitter = {
        let app = app.clone();
        let job_id = job_id.clone();
        move |progress: f32| {
            let _ = app.emit(
                "analyze:progress",
                serde_json::json!({
                    "job_id": job_id,
                    "progress": progress,
                }),
            );
        }
    };

    tokio::task::spawn_blocking(move || {
        fmt_analyze::analyze_path(&source, &scratch, &progress_emitter)
    })
    .await
    .map_err(|e| crate::error::AppError::Other(format!("task join: {e}")))?
}

#[tauri::command]
pub async fn convert_file(
    path: String,
    output_dir: String,
    op: String,
    job_id: String,
    state: State<'_, AppState>,
    app: AppHandle,
) -> AppResult<ConvertResult> {
    let source = PathBuf::from(path);
    let out = PathBuf::from(output_dir);
    let keys = state.keys();

    let progress_emitter = {
        let app = app.clone();
        let job_id = job_id.clone();
        move |progress: f32| {
            let _ = app.emit(
                "convert:progress",
                serde_json::json!({
                    "job_id": job_id,
                    "progress": progress,
                }),
            );
        }
    };

    tokio::task::spawn_blocking(move || match op.as_str() {
        "xci_to_nsp" => fmt_convert::xci_to_nsp(&source, &out, &progress_emitter),
        "nsp_to_xci" => fmt_convert::nsp_to_xci(
            &source,
            &out,
            keys.as_ref(),
            &progress_emitter,
        ),
        "trim_xci" => fmt_convert::trim_xci(&source, &out, &progress_emitter),
        "auto_rename" => fmt_convert::auto_rename(&source, keys.as_ref(), false),
        "nsz_decompress" => fmt_convert::nsz_to_nsp(&source, &out, &progress_emitter),
        "xcz_decompress" => fmt_convert::xcz_to_nsp(&source, &out, &progress_emitter),
        other => Err(crate::error::AppError::Other(format!(
            "unknown convert op: {other}"
        ))),
    })
    .await
    .map_err(|e| crate::error::AppError::Other(format!("task join: {e}")))?
}

// ---------------------------------------------------------------------------
// Compare mode
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn compare_files(
    left_path: String,
    right_path: String,
    job_id: String,
    state: State<'_, AppState>,
    app: AppHandle,
) -> AppResult<CompareResult> {
    let keys = state.keys();
    let left = PathBuf::from(left_path);
    let right = PathBuf::from(right_path);

    let progress_emitter = {
        let app = app.clone();
        let job_id = job_id.clone();
        move |progress: f32| {
            let _ = app.emit(
                "compare:progress",
                serde_json::json!({
                    "job_id": job_id,
                    "progress": progress,
                }),
            );
        }
    };

    tokio::task::spawn_blocking(move || {
        fmt_compare::compare_paths(&left, &right, keys.as_ref(), &progress_emitter)
    })
    .await
    .map_err(|e| crate::error::AppError::Other(format!("task join: {e}")))?
}

// ---------------------------------------------------------------------------
// Sweep mode
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn sweep_start(
    folder: String,
    settle_ms: Option<u64>,
    deep: Option<bool>,
    state: State<'_, AppState>,
) -> AppResult<crate::sweep::SweepSnapshot> {
    state.clear_sweep();
    let session = crate::sweep::SweepSession::start(
        state.app_handle(),
        PathBuf::from(folder),
        settle_ms.unwrap_or(30_000),
        deep.unwrap_or(true),
        state.keys(),
    )?;
    let snap = session.snapshot();
    state.set_sweep(session);
    Ok(snap)
}

#[tauri::command]
pub fn sweep_stop(state: State<'_, AppState>) -> AppResult<()> {
    state.clear_sweep();
    Ok(())
}

#[tauri::command]
pub fn sweep_status(state: State<'_, AppState>) -> Option<crate::sweep::SweepSnapshot> {
    state.sweep_snapshot()
}

#[tauri::command]
pub fn sweep_export_csv(
    output_path: String,
    state: State<'_, AppState>,
) -> AppResult<String> {
    let snap = state
        .sweep_snapshot()
        .ok_or_else(|| crate::error::AppError::Other("no sweep session active".into()))?;
    let csv = crate::sweep::export_csv(&snap);
    let out = PathBuf::from(&output_path);
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    std::fs::write(&out, &csv).map_err(|e| {
        crate::error::AppError::Other(format!("writing csv to {}: {}", output_path, e))
    })?;
    Ok(output_path)
}

/// Reveal the given path in the system's file explorer. Used by the
/// forensic analysis panel so the user can inspect extracted files.
#[tauri::command]
pub fn open_in_explorer(path: String) -> AppResult<()> {
    use std::process::Command;
    let p = PathBuf::from(&path);
    if !p.exists() {
        return Err(crate::error::AppError::Other(format!(
            "path does not exist: {path}"
        )));
    }
    #[cfg(target_os = "windows")]
    {
        Command::new("explorer")
            .arg(&p)
            .spawn()
            .map_err(|e| crate::error::AppError::Other(format!("explorer: {e}")))?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(&p)
            .spawn()
            .map_err(|e| crate::error::AppError::Other(format!("open: {e}")))?;
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(&p)
            .spawn()
            .map_err(|e| crate::error::AppError::Other(format!("xdg-open: {e}")))?;
    }
    Ok(())
}
