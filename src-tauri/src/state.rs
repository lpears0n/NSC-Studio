use std::path::{Path, PathBuf};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::keys::KeySet;

const CONFIG_FILE: &str = "nsc-studio.json";

#[derive(Default, Serialize, Deserialize)]
struct PersistedConfig {
    keys_path: Option<String>,
}

pub struct AppState {
    app: AppHandle,
    keys: RwLock<Option<KeySet>>,
    keys_path: RwLock<Option<PathBuf>>,
}

impl AppState {
    pub fn new(app: AppHandle) -> Self {
        Self {
            app,
            keys: RwLock::new(None),
            keys_path: RwLock::new(None),
        }
    }

    fn config_path(&self) -> Option<PathBuf> {
        self.app
            .path()
            .app_config_dir()
            .ok()
            .map(|p| p.join(CONFIG_FILE))
    }

    fn load_config(&self) -> PersistedConfig {
        self.config_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_config(&self, cfg: &PersistedConfig) {
        if let Some(path) = self.config_path() {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(s) = serde_json::to_string_pretty(cfg) {
                let _ = std::fs::write(path, s);
            }
        }
    }

    pub fn try_autoload_keys(&self) {
        let cfg = self.load_config();
        if let Some(path_str) = cfg.keys_path {
            let path = PathBuf::from(path_str);
            if path.exists() {
                if let Ok(keys) = KeySet::load_from_file(&path) {
                    *self.keys.write() = Some(keys);
                    *self.keys_path.write() = Some(path);
                }
            }
        }
    }

    pub fn set_keys_path(&self, path: &Path) -> Result<(), crate::error::AppError> {
        let keys = KeySet::load_from_file(path)?;
        *self.keys.write() = Some(keys);
        *self.keys_path.write() = Some(path.to_path_buf());
        self.save_config(&PersistedConfig {
            keys_path: Some(path.to_string_lossy().into_owned()),
        });
        Ok(())
    }

    pub fn keys(&self) -> Option<KeySet> {
        self.keys.read().clone()
    }

    #[allow(dead_code)]
    pub fn keys_path(&self) -> Option<PathBuf> {
        self.keys_path.read().clone()
    }

    pub fn keys_status(&self) -> (Option<String>, bool, usize) {
        let path = self.keys_path.read().as_ref().map(|p| p.to_string_lossy().into_owned());
        let guard = self.keys.read();
        let (loaded, count) = match guard.as_ref() {
            Some(k) => (true, k.raw_count()),
            None => (false, 0),
        };
        (path, loaded, count)
    }
}
