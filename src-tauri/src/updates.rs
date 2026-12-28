//! Update checks (SPEC.md §2 "Updates"). The only network access the app
//! makes. Everything runs in Rust; the webview has no updater permissions,
//! only the `update_*` commands.
//!
//! The plugin verifies each downloaded package against the public key in
//! `tauri.conf.json`, and with `requireSignedVersion` also checks that the
//! signature was made for the version the server announced, so a tampered
//! response can't pass off an older signed release as an update.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;
use tauri::utils::config::BundleType;
use tauri::utils::platform::bundle_type;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_updater::{Update, UpdaterExt};

use crate::error::{ApiError, ApiResult};
use crate::state::{AppConfig, AppState};

/// Sent to the UI when a startup check finds an update.
pub const UPDATE_EVENT: &str = "update-available";

/// Automatic checks run at most this often.
pub const CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum InstallMode {
    /// AppImage and MSI replace themselves.
    InApp,
    /// `.deb`/`.rpm` (the package manager owns the files; the plugin would
    /// ask for the user's sudo password itself if `pkexec` is missing) and
    /// unpackaged dev builds: announce the update, don't install it.
    NotifyOnly,
}

pub fn install_mode() -> InstallMode {
    match bundle_type() {
        Some(BundleType::AppImage | BundleType::Msi | BundleType::Nsis) => InstallMode::InApp,
        _ => InstallMode::NotifyOnly,
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub version: String,
    /// Release notes from the update manifest, shown as plain text.
    pub notes: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateStatus {
    pub current_version: String,
    pub install_mode: InstallMode,
    /// Unix seconds of the last check, 0 if never.
    pub last_check: u64,
    pub available: Option<UpdateInfo>,
}

/// The update found by the last check, kept for `install`.
#[derive(Default)]
pub struct Updates {
    pending: Mutex<Option<Update>>,
    installing: AtomicBool,
}

impl std::fmt::Debug for Updates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Updates").finish_non_exhaustive()
    }
}

impl Updates {
    fn pending(&self) -> std::sync::MutexGuard<'_, Option<Update>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn available(&self) -> Option<UpdateInfo> {
        self.pending().as_ref().map(info)
    }
}

fn info(update: &Update) -> UpdateInfo {
    UpdateInfo {
        version: update.version.clone(),
        notes: update.body.clone().filter(|n| !n.trim().is_empty()),
    }
}

/// Whether an automatic check is due. A last-check time in the future (the
/// clock was set back) counts as due rather than postponing checks.
pub fn due(config: &AppConfig, now: u64) -> bool {
    config.check_for_updates
        && (now < config.last_update_check || now - config.last_update_check >= CHECK_INTERVAL_SECS)
}

fn failed(e: tauri_plugin_updater::Error) -> ApiError {
    ApiError::Update(e.to_string())
}

/// Ask the update server whether there is a newer version.
pub async fn check(app: &AppHandle) -> ApiResult<Option<UpdateInfo>> {
    let state = app.state::<AppState>();
    state.update_config(|c| c.last_update_check = vault_core::unix_now())?;
    let handle = app.clone();
    let update = app
        .updater_builder()
        // Windows only: the plugin runs this, then ends the process itself,
        // so the app's exit handler never does. Replaces the plugin's own
        // hook, which is the second line.
        .on_before_exit(move || {
            handle.state::<AppState>().lock_before_exit();
            handle.cleanup_before_exit();
        })
        .build()
        .map_err(failed)?
        .check()
        .await
        .map_err(failed)?;
    let found = update.as_ref().map(info);
    *app.state::<Updates>().pending() = update;
    Ok(found)
}

/// The startup check: runs if enabled and a day has passed, and tells the UI
/// if it finds something. Failures (offline, say) are silent; the next
/// start tries again after the interval.
pub async fn check_on_startup(app: AppHandle) {
    if !due(&app.state::<AppState>().config(), vault_core::unix_now()) {
        return;
    }
    if let Ok(Some(found)) = check(&app).await {
        let _ = app.emit(UPDATE_EVENT, found);
    }
}

/// Download, verify and install the pending update, then restart. Locks
/// the vault first: the vault is saved after every change, so nothing is
/// lost, and the restarted app asks for the password again.
pub async fn install(app: &AppHandle) -> ApiResult<()> {
    if install_mode() != InstallMode::InApp {
        return Err(ApiError::Invalid(
            "This copy of DeadBolt is updated by your package manager.".into(),
        ));
    }
    let updates = app.state::<Updates>();
    let Some(update) = updates.pending().clone() else {
        return Err(ApiError::Invalid("There is no update to install.".into()));
    };
    if updates.installing.swap(true, Ordering::SeqCst) {
        return Err(ApiError::Invalid(
            "The update is already being installed.".into(),
        ));
    }
    let result = update.download_and_install(|_, _| {}, || {}).await;
    updates.installing.store(false, Ordering::SeqCst);
    result.map_err(failed)?;
    // On Windows the app has already locked and closed (see `check`).
    app.state::<AppState>().lock();
    // Best effort: otherwise the old AppImage's helper process stays around
    // until the new version closes.
    let _ = platform::keep_files_from_children();
    app.restart()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_are_daily_and_can_be_turned_off() {
        const NOW: u64 = 1_800_000_000;
        let mut config = AppConfig::default();
        assert!(config.check_for_updates, "on by default");
        assert!(due(&config, NOW), "never checked");
        config.last_update_check = NOW;
        assert!(!due(&config, NOW + CHECK_INTERVAL_SECS - 1));
        assert!(due(&config, NOW + CHECK_INTERVAL_SECS));
        assert!(due(&config, NOW - 1), "clock set back");
        config.check_for_updates = false;
        assert!(!due(&config, NOW + 10 * CHECK_INTERVAL_SECS));
    }
}
