//! Files the user chooses. Rust shows the dialogs and keeps the answers, and
//! the commands that read or write a file use only those: the web view says
//! what a file is for, never where it is.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::Deserialize;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::DialogExt;
use vault_core::{store, unix_now};

use crate::error::{ApiError, ApiResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FilePurpose {
    CreateVault,
    OpenVault,
    ExportBackup,
    ImportBitwarden,
}

/// The last file chosen for each purpose, until it was used.
#[derive(Debug, Default)]
pub struct ChosenFiles {
    files: Mutex<HashMap<FilePurpose, PathBuf>>,
}

impl ChosenFiles {
    fn lock(&self) -> MutexGuard<'_, HashMap<FilePurpose, PathBuf>> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, purpose: FilePurpose, path: PathBuf) {
        self.lock().insert(purpose, path);
    }

    /// The file chosen for `purpose`. It stays chosen, so that the user can
    /// correct a wrong password: call [`Self::used`] when done with it.
    pub fn get(&self, purpose: FilePurpose) -> ApiResult<PathBuf> {
        self.lock()
            .get(&purpose)
            .cloned()
            .ok_or_else(|| ApiError::Invalid("Choose a file first.".into()))
    }

    pub fn used(&self, purpose: FilePurpose) {
        self.lock().remove(&purpose);
    }
}

/// Ask the user for a file and remember it. `None` if they cancel, which
/// keeps an earlier choice. Call from a blocking thread.
pub fn choose(
    app: &AppHandle,
    chosen: &ChosenFiles,
    purpose: FilePurpose,
) -> ApiResult<Option<PathBuf>> {
    let mut dialog = app.dialog().file();
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&window);
    }
    let vault = |d: tauri_plugin_dialog::FileDialogBuilder<_>| d.add_filter("Vault", &["vault"]);
    let picked = match purpose {
        FilePurpose::CreateVault => vault(dialog)
            .set_file_name("passwords.vault")
            .blocking_save_file(),
        FilePurpose::ExportBackup => vault(dialog)
            .set_file_name(format!(
                "passwords-backup-{}.vault",
                store::utc_date(unix_now())
            ))
            .blocking_save_file(),
        FilePurpose::OpenVault => vault(dialog).blocking_pick_file(),
        FilePurpose::ImportBitwarden => dialog
            .add_filter("Bitwarden export", &["json", "csv"])
            .blocking_pick_file(),
    };
    let Some(picked) = picked else {
        return Ok(None);
    };
    let mut path = picked
        .into_path()
        .map_err(|e| ApiError::Invalid(e.to_string()))?;
    if matches!(
        purpose,
        FilePurpose::CreateVault | FilePurpose::ExportBackup
    ) {
        path = with_vault_extension(path)?;
    }
    chosen.set(purpose, path.clone());
    Ok(Some(path))
}

/// Add `.vault` if it was left out. The dialog asked about replacing the
/// file under the name as typed, so the longer name must be free.
fn with_vault_extension(path: PathBuf) -> ApiResult<PathBuf> {
    if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("vault"))
    {
        return Ok(path);
    }
    let mut name = path.into_os_string();
    name.push(".vault");
    let path = PathBuf::from(name);
    if path.try_exists().unwrap_or(true) {
        let name = Path::new(path.file_name().unwrap_or_default()).display();
        return Err(ApiError::Invalid(format!(
            "“{name}” already exists. Choose another name, or select that file to replace it."
        )));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_chosen_file_is_available_and_only_for_its_purpose() {
        let chosen = ChosenFiles::default();
        assert!(chosen.get(FilePurpose::OpenVault).is_err());
        chosen.set(FilePurpose::OpenVault, "a.vault".into());
        for _ in 0..2 {
            let path = chosen.get(FilePurpose::OpenVault).unwrap();
            assert_eq!(path, Path::new("a.vault"));
        }
        assert!(chosen.get(FilePurpose::ExportBackup).is_err());
        chosen.used(FilePurpose::OpenVault);
        assert!(chosen.get(FilePurpose::OpenVault).is_err());
    }

    #[test]
    fn a_missing_extension_is_added_but_never_replaces_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        for (typed, expected) in [
            ("a", "a.vault"),
            ("a.b", "a.b.vault"),
            ("a.vault", "a.vault"),
            ("a.VAULT", "a.VAULT"),
        ] {
            assert_eq!(with_vault_extension(path(typed)).unwrap(), path(expected));
        }
        std::fs::write(path("a.vault"), b"precious").unwrap();
        assert!(with_vault_extension(path("a")).is_err());
        // The dialog asked about this one.
        assert!(with_vault_extension(path("a.vault")).is_ok());
    }
}
