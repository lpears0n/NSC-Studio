mod commands;
mod crypto;
mod debug_log;
mod error;
mod formats;
mod keys;
mod state;
mod sweep;

use state::AppState;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_store::Builder::new().build())
        .setup(|app| {
            let state = AppState::new(app.handle().clone());
            state.try_autoload_keys();
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_keys_status,
            commands::get_debug_log_path,
            commands::get_app_version,
            commands::set_keys_path,
            commands::verify_file,
            commands::extract_file,
            commands::analyze_file,
            commands::compare_files,
            commands::convert_file,
            commands::open_in_explorer,
            commands::sweep_start,
            commands::sweep_stop,
            commands::sweep_status,
            commands::sweep_export_csv,
        ])
        .run(tauri::generate_context!())
        .expect("error while running NSC Studio");
}
