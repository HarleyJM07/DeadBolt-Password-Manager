//! App state shared by all commands: the remembered vault path and, while
//! unlocked, the open [`UnlockedVault`]. Locking drops the session, which
//! wipes the vault key and every secret field.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use vault_core::UnlockedVault;
use vault_core::store::DEFAULT_BACKUP_COUNT;

use crate::error::{ApiError, ApiResult};

/// Non-secret settings, stored as JSON in the app config directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppConfig {
    pub last_vault_path: Option<PathBuf>,
    pub backup_count: usize,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            last_vault_path: None,
            backup_count: DEFAULT_BACKUP_COUNT,
        }
    }
}

#[derive(Debug)]
pub struct AppState {
    inner: Mutex<Inner>,
}

#[derive(Debug)]
struct Inner {
    config: AppConfig,
    config_path: Option<PathBuf>,
    session: Option<UnlockedVault>,
}

impl AppState {
    pub fn load(config_path: Option<PathBuf>) -> Self {
        let config = config_path
            .as_deref()
            .and_then(|p| fs::read(p).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self {
            inner: Mutex::new(Inner {
                config,
                config_path,
                session: None,
            }),
        }
    }

    fn lock_inner(&self) -> MutexGuard<'_, Inner> {
        // A panic while holding the lock leaves nothing half-written that
        // matters here, so keep going rather than wedging the app.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn config(&self) -> AppConfig {
        self.lock_inner().config.clone()
    }

    pub fn is_unlocked(&self) -> bool {
        self.lock_inner().session.is_some()
    }

    /// Install an unlocked session and remember its path for next time.
    pub fn set_session(&self, session: UnlockedVault) -> ApiResult<()> {
        let mut inner = self.lock_inner();
        inner.config.last_vault_path = Some(session.path().to_path_buf());
        inner.session = Some(session);
        let Inner {
            config,
            config_path,
            ..
        } = &*inner;
        if let Some(path) = config_path {
            save_config(path, config)?;
        }
        Ok(())
    }

    pub fn lock(&self) {
        self.lock_inner().session = None;
    }

    /// Run `f` against the unlocked session.
    pub fn with_session<T>(
        &self,
        f: impl FnOnce(&mut UnlockedVault) -> ApiResult<T>,
    ) -> ApiResult<T> {
        let mut inner = self.lock_inner();
        let has_vault = inner.config.last_vault_path.is_some();
        match inner.session.as_mut() {
            Some(session) => f(session),
            None if has_vault => Err(ApiError::Locked),
            None => Err(ApiError::NoVault),
        }
    }

    /// Run `f` against the vault, then save. If saving fails the change
    /// stays in memory, so the user can retry or overwrite.
    pub fn mutate<T>(
        &self,
        f: impl FnOnce(&mut vault_core::model::Vault) -> ApiResult<T>,
    ) -> ApiResult<T> {
        self.with_session(|session| {
            let result = f(session.vault_mut())?;
            session.save()?;
            Ok(result)
        })
    }
}

fn save_config(path: &Path, config: &AppConfig) -> ApiResult<()> {
    let write = || -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let json = serde_json::to_vec_pretty(config).map_err(std::io::Error::other)?;
        fs::write(path, json)
    };
    write().map_err(|e| ApiError::Internal(format!("Couldn't save settings: {e}")))
}
