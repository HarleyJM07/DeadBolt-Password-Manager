//! App state shared by all commands: settings, the remembered vault path
//! and, while unlocked, the open [`UnlockedVault`]. Locking drops the
//! session, which wipes the vault key and every secret field.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use vault_core::UnlockedVault;
use vault_core::store::DEFAULT_BACKUP_COUNT;

use crate::clipboard::SecretClipboard;
use crate::error::{ApiError, ApiResult};

/// Non-secret settings, stored as JSON in the app config directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppConfig {
    pub last_vault_path: Option<PathBuf>,
    pub backup_count: usize,
    /// Clear a copied secret after this many seconds; 0 = only on lock.
    pub clipboard_clear_seconds: u64,
    /// Lock after this many minutes without activity; 0 = never.
    pub auto_lock_minutes: u64,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            last_vault_path: None,
            backup_count: DEFAULT_BACKUP_COUNT,
            clipboard_clear_seconds: 30,
            auto_lock_minutes: 5,
        }
    }
}

impl AppConfig {
    pub fn clipboard_clear_after(&self) -> Option<Duration> {
        (self.clipboard_clear_seconds > 0)
            .then(|| Duration::from_secs(self.clipboard_clear_seconds))
    }
}

/// When the user last did something. Both clocks are kept: the monotonic
/// one ignores wall-clock changes, but on Linux it stops while the machine
/// is suspended, which the wall clock catches.
#[derive(Debug, Clone, Copy)]
struct Activity {
    monotonic: Instant,
    wall: SystemTime,
}

impl Activity {
    fn now() -> Self {
        Self {
            monotonic: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    fn idle_at_least(&self, limit: Duration) -> bool {
        let wall_idle = SystemTime::now()
            .duration_since(self.wall)
            .unwrap_or_default();
        self.monotonic.elapsed() >= limit || wall_idle >= limit
    }
}

#[derive(Debug)]
pub struct AppState {
    inner: Mutex<Inner>,
    activity: Mutex<Activity>,
    pub clipboard: SecretClipboard,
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
            activity: Mutex::new(Activity::now()),
            clipboard: SecretClipboard::default(),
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

    /// Change settings and save them.
    pub fn update_config(&self, f: impl FnOnce(&mut AppConfig)) -> ApiResult<AppConfig> {
        let mut inner = self.lock_inner();
        f(&mut inner.config);
        let Inner {
            config,
            config_path,
            ..
        } = &*inner;
        if let Some(path) = config_path {
            save_config(path, config)?;
        }
        Ok(config.clone())
    }

    pub fn is_unlocked(&self) -> bool {
        self.lock_inner().session.is_some()
    }

    /// Install an unlocked session and remember its path for next time.
    pub fn set_session(&self, session: UnlockedVault) -> ApiResult<()> {
        self.touch();
        let path = session.path().to_path_buf();
        self.lock_inner().session = Some(session);
        self.update_config(|c| c.last_vault_path = Some(path))
            .map(|_| ())
    }

    /// Drop the session (wiping keys and secrets) and clear the clipboard
    /// if it still holds a secret we copied.
    /// Drop the decrypted vault and clear our clipboard contents. Returns
    /// whether a vault was unlocked.
    pub fn lock(&self) -> bool {
        let was_unlocked = self.lock_inner().session.take().is_some();
        self.clipboard.clear_if_ours(None);
        was_unlocked
    }

    /// Record user activity, postponing auto-lock.
    pub fn touch(&self) {
        *self.activity.lock().unwrap_or_else(PoisonError::into_inner) = Activity::now();
    }

    /// Lock if auto-lock is on and the user has been idle long enough.
    /// Returns whether it locked.
    pub fn lock_if_idle(&self) -> bool {
        let minutes = {
            let inner = self.lock_inner();
            if inner.session.is_none() {
                return false;
            }
            inner.config.auto_lock_minutes
        };
        let activity = *self.activity.lock().unwrap_or_else(PoisonError::into_inner);
        minutes > 0 && activity.idle_at_least(Duration::from_secs(minutes * 60)) && self.lock()
    }

    /// Run `f` against the unlocked session. Counts as activity.
    pub fn with_session<T>(
        &self,
        f: impl FnOnce(&mut UnlockedVault) -> ApiResult<T>,
    ) -> ApiResult<T> {
        self.touch();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_detection_uses_either_clock() {
        let limit = Duration::from_secs(300);
        assert!(!Activity::now().idle_at_least(limit));

        // Monotonic clock says idle (normal case).
        let old = Activity {
            monotonic: Instant::now() - Duration::from_secs(301),
            wall: SystemTime::now(),
        };
        assert!(old.idle_at_least(limit));

        // Only the wall clock moved, as after a suspend on Linux.
        let after_suspend = Activity {
            monotonic: Instant::now(),
            wall: SystemTime::now() - Duration::from_secs(3600),
        };
        assert!(after_suspend.idle_at_least(limit));
    }

    fn make_idle(state: &AppState) {
        *state.activity.lock().unwrap() = Activity {
            monotonic: Instant::now() - Duration::from_secs(3600),
            wall: SystemTime::now() - Duration::from_secs(3600),
        };
    }

    #[test]
    fn auto_lock_respects_setting_and_session() {
        use vault_core::crypto::KdfParams;

        let state = AppState::load(None);
        make_idle(&state);
        assert!(!state.lock_if_idle(), "nothing to lock without a session");

        let dir = tempfile::tempdir().unwrap();
        let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
        let session = UnlockedVault::create(dir.path().join("v.vault"), "pw", kdf, 0).unwrap();
        state.set_session(session).unwrap();
        assert!(!state.lock_if_idle(), "just unlocked counts as activity");

        state.update_config(|c| c.auto_lock_minutes = 0).unwrap();
        make_idle(&state);
        assert!(!state.lock_if_idle(), "auto-lock off");

        state.update_config(|c| c.auto_lock_minutes = 5).unwrap();
        assert!(state.lock_if_idle());
        assert!(!state.is_unlocked());
        assert!(matches!(
            state.with_session(|_| Ok(())),
            Err(ApiError::Locked)
        ));
    }
}
