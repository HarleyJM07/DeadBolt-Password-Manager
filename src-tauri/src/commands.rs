//! IPC commands. Every one must also be listed in `build.rs` and allowed in
//! `capabilities/default.json`, or the webview can't call it.
//!
//! Commands that run Argon2 (create, open, unlock) are async and do the work
//! on a blocking thread so the window stays responsive.

use std::path::PathBuf;

use tauri::{AppHandle, Manager, State};
use uuid::Uuid;
use vault_core::crypto::KdfParams;
use vault_core::model::EntrySummary;
use vault_core::secret::SecretString;
use vault_core::{UnlockedVault, generator, unix_now};

use crate::dto::{
    EntryInput, EntryView, FieldRef, FolderView, GeneratedDto, Settings, Status, VaultState,
};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> ApiResult<T> + Send + 'static,
) -> ApiResult<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| ApiError::Internal(format!("Background task failed: {e}")))?
}

/// Purge Trash older than the retention period right after unlocking.
fn after_unlock(mut session: UnlockedVault) -> ApiResult<UnlockedVault> {
    if session.vault_mut().purge_expired_trash(unix_now()) > 0 {
        session.save()?;
    }
    Ok(session)
}

// ---- vault lifecycle ---------------------------------------------------------

#[tauri::command]
pub fn app_status(state: State<'_, AppState>) -> Status {
    let config = state.config();
    let state = match (&config.last_vault_path, state.is_unlocked()) {
        (_, true) => VaultState::Unlocked,
        (Some(_), false) => VaultState::Locked,
        (None, false) => VaultState::NoVault,
    };
    Status {
        state,
        vault_path: config
            .last_vault_path
            .map(|p| p.to_string_lossy().into_owned()),
    }
}

#[tauri::command]
pub async fn create_vault(app: AppHandle, path: PathBuf, password: SecretString) -> ApiResult<()> {
    let state = app.state::<AppState>();
    let backups = state.config().backup_count;
    let session = blocking(move || {
        Ok(UnlockedVault::create(
            path,
            password.expose(),
            KdfParams::default(),
            backups,
        )?)
    })
    .await?;
    state.set_session(session)
}

#[tauri::command]
pub async fn open_vault(app: AppHandle, path: PathBuf, password: SecretString) -> ApiResult<()> {
    let state = app.state::<AppState>();
    let backups = state.config().backup_count;
    let session =
        blocking(move || after_unlock(UnlockedVault::open(path, password.expose(), backups)?))
            .await?;
    state.set_session(session)
}

#[tauri::command]
pub async fn unlock(app: AppHandle, password: SecretString) -> ApiResult<()> {
    let state = app.state::<AppState>();
    let config = state.config();
    let path = config.last_vault_path.ok_or(ApiError::NoVault)?;
    let backups = config.backup_count;
    let session =
        blocking(move || after_unlock(UnlockedVault::open(path, password.expose(), backups)?))
            .await?;
    state.set_session(session)
}

#[tauri::command]
pub fn lock(state: State<'_, AppState>) {
    state.lock();
}

/// Save even though the file changed on disk (after the user confirms).
#[tauri::command]
pub fn overwrite_vault_file(state: State<'_, AppState>) -> ApiResult<()> {
    state.with_session(|s| Ok(s.save_overwriting()?))
}

// ---- reading -------------------------------------------------------------------

#[tauri::command]
pub fn list_entries(
    state: State<'_, AppState>,
    query: Option<String>,
    trash: bool,
) -> ApiResult<Vec<EntrySummary>> {
    state.with_session(|s| {
        let vault = s.vault();
        Ok(match (trash, query.as_deref().map(str::trim)) {
            (true, _) => vault.trash_summaries(),
            (false, Some(q)) if !q.is_empty() => vault.search(q),
            (false, _) => vault.summaries(),
        })
    })
}

#[tauri::command]
pub fn list_folders(state: State<'_, AppState>) -> ApiResult<Vec<FolderView>> {
    state.with_session(|s| Ok(s.vault().folders().iter().map(FolderView::from).collect()))
}

#[tauri::command]
pub fn list_tags(state: State<'_, AppState>) -> ApiResult<Vec<String>> {
    state.with_session(|s| Ok(s.vault().all_tags()))
}

#[tauri::command]
pub fn get_entry(state: State<'_, AppState>, id: Uuid) -> ApiResult<EntryView> {
    state.with_session(|s| {
        s.vault()
            .entry(id)
            .map(EntryView::from)
            .ok_or(ApiError::EntryNotFound)
    })
}

/// The one way a secret value reaches the webview, on explicit user action.
#[tauri::command]
pub fn reveal_field(
    state: State<'_, AppState>,
    id: Uuid,
    field: FieldRef,
) -> ApiResult<SecretString> {
    state.with_session(|s| {
        let entry = s.vault().entry(id).ok_or(ApiError::EntryNotFound)?;
        field
            .get(entry.content())
            .cloned()
            .ok_or(ApiError::NoSuchField)
    })
}

// ---- editing -------------------------------------------------------------------

/// Create (`id` = null) or update an entry. Returns its id.
#[tauri::command]
pub fn save_entry(
    state: State<'_, AppState>,
    id: Option<Uuid>,
    input: EntryInput,
) -> ApiResult<Uuid> {
    let now = unix_now();
    state.mutate(|vault| {
        let folder_id = input.folder_id;
        let tags = input.tags.clone();
        match id {
            None => Ok(vault.add_entry(input.into_content(None), folder_id, tags, now)?),
            Some(id) => {
                let existing = vault.entry(id).ok_or(ApiError::EntryNotFound)?;
                let content = input.into_content(Some(existing.content()));
                vault.update_entry(id, content, now)?;
                vault.set_entry_folder(id, folder_id, now)?;
                vault.set_entry_tags(id, tags, now)?;
                Ok(id)
            }
        }
    })
}

#[tauri::command]
pub fn set_favorite(state: State<'_, AppState>, id: Uuid, favorite: bool) -> ApiResult<()> {
    state.mutate(|vault| {
        let mut content = vault
            .entry(id)
            .ok_or(ApiError::EntryNotFound)?
            .content()
            .clone();
        content.favorite = favorite;
        Ok(vault.update_entry(id, content, unix_now())?)
    })
}

#[tauri::command]
pub fn trash_entry(state: State<'_, AppState>, id: Uuid) -> ApiResult<()> {
    state.mutate(|vault| Ok(vault.trash_entry(id, unix_now())?))
}

#[tauri::command]
pub fn restore_entry(state: State<'_, AppState>, id: Uuid) -> ApiResult<()> {
    state.mutate(|vault| Ok(vault.restore_entry(id, unix_now())?))
}

#[tauri::command]
pub fn delete_entry(state: State<'_, AppState>, id: Uuid) -> ApiResult<()> {
    state.mutate(|vault| Ok(vault.delete_entry_permanently(id)?))
}

#[tauri::command]
pub fn empty_trash(state: State<'_, AppState>) -> ApiResult<usize> {
    state.mutate(|vault| Ok(vault.empty_trash()))
}

#[tauri::command]
pub fn create_folder(
    state: State<'_, AppState>,
    name: String,
    parent_id: Option<Uuid>,
) -> ApiResult<Uuid> {
    state.mutate(|vault| Ok(vault.create_folder(&name, parent_id)?))
}

#[tauri::command]
pub fn rename_folder(state: State<'_, AppState>, id: Uuid, name: String) -> ApiResult<()> {
    state.mutate(|vault| Ok(vault.rename_folder(id, &name)?))
}

#[tauri::command]
pub fn delete_folder(state: State<'_, AppState>, id: Uuid) -> ApiResult<()> {
    state.mutate(|vault| Ok(vault.delete_folder(id, unix_now())?))
}

// ---- generator -----------------------------------------------------------------

#[tauri::command]
pub fn generate_password(options: generator::PasswordOptions) -> ApiResult<GeneratedDto> {
    let g = generator::password(&options)?;
    Ok(GeneratedDto {
        value: g.value,
        entropy_bits: g.entropy_bits,
    })
}

#[tauri::command]
pub fn generate_passphrase(options: generator::PassphraseOptions) -> ApiResult<GeneratedDto> {
    let g = generator::passphrase(&options)?;
    Ok(GeneratedDto {
        value: g.value,
        entropy_bits: g.entropy_bits,
    })
}

// ---- clipboard -------------------------------------------------------------------

/// Copy a secret field from Rust; it never passes through the webview.
/// Cleared after the configured delay (if unchanged) and on lock.
#[tauri::command]
pub fn copy_field(state: State<'_, AppState>, id: Uuid, field: FieldRef) -> ApiResult<()> {
    let value = state.with_session(|s| {
        let entry = s.vault().entry(id).ok_or(ApiError::EntryNotFound)?;
        field
            .get(entry.content())
            .cloned()
            .ok_or(ApiError::NoSuchField)
    })?;
    let clear_after = state.config().clipboard_clear_after();
    state
        .clipboard
        .copy(&value, clear_after)
        .map_err(|e| ApiError::Internal(e.to_string()))
}

/// Copy a non-secret value the UI already shows (username, URL). Never
/// auto-cleared.
#[tauri::command]
pub fn copy_text(state: State<'_, AppState>, value: String) -> ApiResult<()> {
    state.touch();
    state
        .clipboard
        .copy_plain(&value)
        .map_err(|e| ApiError::Internal(e.to_string()))
}

// ---- activity & settings ----------------------------------------------------------

/// The UI reports keyboard/mouse activity (throttled) to postpone auto-lock.
#[tauri::command]
pub fn report_activity(state: State<'_, AppState>) {
    state.touch();
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Settings {
    Settings::from(&state.config())
}

#[tauri::command]
pub fn update_settings(state: State<'_, AppState>, settings: Settings) -> ApiResult<Settings> {
    settings.validate()?;
    let config = state.update_config(|c| {
        c.clipboard_clear_seconds = settings.clipboard_clear_seconds;
        c.auto_lock_minutes = settings.auto_lock_minutes;
    })?;
    Ok(Settings::from(&config))
}
