//! IPC commands. Every one must also be listed in `build.rs` and allowed in
//! `capabilities/default.json`, or the webview can't call it.
//!
//! Commands that run Argon2 (create, open, unlock) are async and do the work
//! on a blocking thread so the window stays responsive.

use std::path::PathBuf;
use std::time::Duration;

use tauri::{AppHandle, Emitter, Manager, State};
use uuid::Uuid;
use vault_core::crypto::{KdfParams, RecoveryKey};
use vault_core::format::FormatError;
use vault_core::import::{self, ImportSummary};
use vault_core::model::EntrySummary;
use vault_core::secret::SecretString;
use vault_core::{UnlockedVault, generator, unix_now};
use zeroize::Zeroizing;

use crate::LOCKED_EVENT;
use crate::dto::{
    BrowserStatus, EntryInput, EntryView, FieldRef, FolderView, GeneratedDto, QuickUnlockStatus,
    Settings, Status, UnlockCost, VaultState, keystore_kind_name,
};
use crate::error::{ApiError, ApiResult};
use crate::files::{self, FilePurpose};
use crate::helper;
use crate::password;
use crate::questions::OpenQuestion;
use crate::quick_unlock;
use crate::state::{AppState, UnlockMethod, UnlockTicket};
use crate::updates;

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> ApiResult<T> + Send + 'static,
) -> ApiResult<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| ApiError::Internal(format!("Background task failed: {e}")))?
}

/// Measure this computer to pick Argon2 settings (SPEC.md §4). Can take
/// several seconds, so never call it with the state lock held.
fn calibrate(target: Duration) -> ApiResult<KdfParams> {
    Ok(KdfParams::calibrate(target)
        .map_err(FormatError::from)
        .map_err(vault_core::Error::from)?)
}

/// Purge Trash older than the retention period right after unlocking.
fn after_unlock(mut session: UnlockedVault) -> UnlockedVault {
    if session.vault_mut().purge_expired_trash(unix_now()) > 0 {
        // Best effort: a vault on a full or read-only disk must still open.
        // The purge is saved with the next change, or done again next time.
        let _ = session.save();
    }
    session
}

/// Install a freshly unlocked session. If the vault was locked while it was
/// being opened, tell the UI, which may not be on the unlock screen.
fn finish_unlock(
    app: &AppHandle,
    session: UnlockedVault,
    method: UnlockMethod,
    ticket: UnlockTicket,
) -> ApiResult<()> {
    let result = app.state::<AppState>().set_session(session, method, ticket);
    if matches!(result, Err(ApiError::LockedMeanwhile)) {
        let _ = app.emit(LOCKED_EVENT, "locked-meanwhile");
    }
    result
}

/// Run `f` on the unlocked vault, for things that need the master password.
/// `f` checks it; wrong ones count towards the same throttle as unlocking.
async fn with_password<T: Send + 'static>(
    app: &AppHandle,
    f: impl FnOnce(&mut UnlockedVault) -> ApiResult<T> + Send + 'static,
) -> ApiResult<T> {
    let app = app.clone();
    blocking(move || {
        let state = app.state::<AppState>();
        let path = state.with_session(|s| Ok(s.path().to_path_buf()))?;
        // Holds the state lock for the KDF runs (about a second each), but
        // not for the throttle's wait; other commands wait rather than see a
        // half-changed vault.
        state
            .password_throttle
            .attempt(&path, || state.with_session(f))
    })
    .await
}

// ---- vault lifecycle ---------------------------------------------------------

#[tauri::command]
pub fn app_status(state: State<'_, AppState>) -> Status {
    let config = state.config();
    let must_change_password = state.must_change_password();
    let older_version = state.older_version();
    let state = match (&config.last_vault_path, state.is_unlocked()) {
        (_, true) => VaultState::Unlocked,
        (Some(_), false) => VaultState::Locked,
        (None, false) => VaultState::NoVault,
    };
    Status {
        state,
        must_change_password,
        older_version,
        vault_path: config
            .last_vault_path
            .map(|p| p.to_string_lossy().into_owned()),
    }
}

/// Let the user choose a file, for the command that `purpose` names to use.
/// Returns its path to show, or null if they cancel.
#[tauri::command]
pub async fn choose_file(app: AppHandle, purpose: FilePurpose) -> ApiResult<Option<String>> {
    blocking(move || {
        let path = files::choose(&app, &app.state::<AppState>().files, purpose)?;
        Ok(path.map(|p| p.to_string_lossy().into_owned()))
    })
    .await
}

/// Create a vault in the file chosen for it.
#[tauri::command]
pub async fn create_vault(
    app: AppHandle,
    password: SecretString,
    accept_weak: bool,
) -> ApiResult<()> {
    password::check_new(&password, accept_weak)?;
    let state = app.state::<AppState>();
    let path = state.files.get(FilePurpose::CreateVault)?;
    let ticket = state.unlock_ticket();
    let backups = state.config().backup_count;
    let session = blocking(move || {
        let kdf = calibrate(KdfParams::DEFAULT_TARGET)?;
        Ok(UnlockedVault::create(
            path,
            password.expose(),
            kdf,
            backups,
        )?)
    })
    .await?;
    state.files.used(FilePurpose::CreateVault);
    finish_unlock(&app, session, UnlockMethod::Password, ticket)
}

/// Open the vault in the file chosen for it.
#[tauri::command]
pub async fn open_vault(app: AppHandle, password: SecretString) -> ApiResult<()> {
    let files = &app.state::<AppState>().files;
    let path = files.get(FilePurpose::OpenVault)?;
    unlock_with_password(&app, path, password).await?;
    files.used(FilePurpose::OpenVault);
    Ok(())
}

#[tauri::command]
pub async fn unlock(app: AppHandle, password: SecretString) -> ApiResult<()> {
    let state = app.state::<AppState>();
    let path = state.config().last_vault_path.ok_or(ApiError::NoVault)?;
    unlock_with_password(&app, path, password).await
}

/// Every master-password unlock goes through the wrong-password throttle.
async fn unlock_with_password(
    app: &AppHandle,
    path: PathBuf,
    password: SecretString,
) -> ApiResult<()> {
    let state = app.state::<AppState>();
    let ticket = state.unlock_ticket();
    let backups = state.config().backup_count;
    let handle = app.clone();
    let session = blocking(move || {
        let state = handle.state::<AppState>();
        state.password_throttle.attempt(&path, || {
            let session = UnlockedVault::open(&path, password.expose(), backups)?;
            Ok(after_unlock(session))
        })
    })
    .await?;
    finish_unlock(app, session, UnlockMethod::Password, ticket)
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

/// Go on with a vault file that is older than one seen here before.
#[tauri::command]
pub fn accept_older_version(state: State<'_, AppState>) -> ApiResult<()> {
    state.accept_older_version()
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
pub fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: Settings,
) -> ApiResult<Settings> {
    settings.validate()?;
    let config = state.update_config(|c| {
        c.clipboard_clear_seconds = settings.clipboard_clear_seconds;
        c.auto_lock_minutes = settings.auto_lock_minutes;
        c.quick_unlock_days = settings.quick_unlock_days;
        c.check_for_updates = settings.check_for_updates;
        c.keep_running = settings.keep_running;
    })?;
    crate::tray::update(&app);
    Ok(Settings::from(&config))
}

// ---- quick unlock (SPEC.md §5) ----------------------------------------------------

#[tauri::command]
pub async fn quick_unlock_status(app: AppHandle) -> QuickUnlockStatus {
    let state = app.state::<AppState>();
    let available = platform::keystore::available()
        .await
        .map(keystore_kind_name);
    let enabled = state
        .quick_unlock_vault_id()
        .is_some_and(|id| state.quick_unlock_enabled(&id));
    let ready = available.is_some() && enabled && state.quick_unlock_plan().is_ok();
    QuickUnlockStatus {
        available,
        enabled,
        ready,
    }
}

/// Turn on quick unlock for the unlocked vault. Needs the master password,
/// then shows the OS prompt (Windows Hello; on Linux, maybe a keyring unlock).
#[tauri::command]
pub async fn enable_quick_unlock(app: AppHandle, password: SecretString) -> ApiResult<()> {
    let state = app.state::<AppState>();
    let vault_id = with_password(&app, move |s| {
        s.check_password(password.expose())?;
        Ok(quick_unlock::vault_id(s.header()))
    })
    .await?;
    let secret = platform::keystore::create(&vault_id).await?;
    // The vault may have locked while the prompt was open.
    let wrap = state.with_session(|s| Ok(s.quick_unlock_wrap(&secret)?));
    drop(secret);
    match wrap {
        Ok(wrap) => state.add_quick_unlock(vault_id, quick_unlock::Record::new(&wrap, unix_now())),
        Err(e) => {
            let _ = platform::keystore::delete(&vault_id).await;
            Err(e)
        }
    }
}

#[tauri::command]
pub async fn disable_quick_unlock(app: AppHandle) -> ApiResult<()> {
    let state = app.state::<AppState>();
    let vault_id = state.quick_unlock_vault_id().ok_or(ApiError::Locked)?;
    state.remove_quick_unlock(&vault_id)?;
    platform::keystore::delete(&vault_id).await?;
    Ok(())
}

/// Unlock with the OS keystore instead of the master password.
#[tauri::command]
pub async fn quick_unlock(app: AppHandle) -> ApiResult<()> {
    let state = app.state::<AppState>();
    let ticket = state.unlock_ticket();
    let plan = match state.quick_unlock_plan() {
        Ok(plan) => plan,
        Err((error, stale)) => {
            if let Some(id) = stale {
                let _ = platform::keystore::delete(&id).await;
            }
            return Err(error);
        }
    };
    let result = async {
        let secret = platform::keystore::get(&plan.vault_id).await?;
        let (path, wrap, backups) = (plan.path.clone(), plan.wrap.clone(), plan.backups);
        blocking(move || {
            let session = UnlockedVault::open_with_quick_unlock(path, &secret, &wrap, backups)?;
            Ok(after_unlock(session))
        })
        .await
    }
    .await;
    match result {
        Ok(session) => finish_unlock(&app, session, UnlockMethod::QuickUnlock, ticket),
        Err(e) => {
            // The keystore secret or the wrap no longer fit (password
            // changed, keyring item deleted): turn quick unlock off.
            if matches!(
                e,
                ApiError::Vault(vault_core::Error::QuickUnlockRejected)
                    | ApiError::Keystore(platform::keystore::KeystoreError::NotFound)
            ) {
                let _ = state.remove_quick_unlock(&plan.vault_id);
                let _ = platform::keystore::delete(&plan.vault_id).await;
            }
            Err(e)
        }
    }
}

// ---- browser extension (SPEC.md §12) ----------------------------------------------

#[tauri::command]
pub fn browser_status(state: State<'_, AppState>) -> BrowserStatus {
    BrowserStatus {
        available: helper::available(),
        enabled: state.config().browser_extension,
        browsers: state.browsers.list(),
    }
}

/// Let browsers reach DeadBolt. Needs the master password, since it opens a
/// lasting way to the passwords.
#[tauri::command]
pub async fn enable_browser_extension(app: AppHandle, password: SecretString) -> ApiResult<()> {
    if !helper::available() {
        return Err(ApiError::Invalid(
            "There is no browser extension yet.".into(),
        ));
    }
    with_password(&app, move |s| Ok(s.check_password(password.expose())?)).await?;
    set_browser_extension(&app, true).inspect_err(|_| {
        let _ = set_browser_extension(&app, false);
    })
}

/// Also disconnects every browser.
#[tauri::command]
pub fn disable_browser_extension(app: AppHandle, state: State<'_, AppState>) -> ApiResult<()> {
    // Each of them ends the access, so do both even if one fails.
    let off = set_browser_extension(&app, false);
    state.browsers.disconnect_all().and(off)
}

fn set_browser_extension(app: &AppHandle, on: bool) -> ApiResult<()> {
    app.state::<AppState>()
        .update_config(|c| c.browser_extension = on)?;
    helper::update(app)
        .map_err(|e| ApiError::Internal(format!("Couldn't update the browsers' settings: {e}")))
}

#[tauri::command]
pub fn disconnect_browser(state: State<'_, AppState>, id: Uuid) -> ApiResult<()> {
    state.browsers.disconnect(id)
}

/// What a browser's request asks the user at the moment, if anything.
#[tauri::command]
pub fn browser_question(state: State<'_, AppState>) -> Option<OpenQuestion> {
    state.questions.open()
}

#[tauri::command]
pub fn answer_browser_question(state: State<'_, AppState>, id: u64, allow: bool) {
    state.touch();
    state.questions.answer(id, allow);
}

// ---- master password & recovery key (SPEC.md §4, §5) -------------------------

/// How hard a password is to guess, 0–4, for the strength meter.
#[tauri::command(async)] // off the main thread: called while typing
pub fn password_strength(password: SecretString) -> u8 {
    password::score(&password)
}

#[tauri::command]
pub fn has_recovery_key(state: State<'_, AppState>) -> ApiResult<bool> {
    state.with_session(|s| Ok(s.has_recovery_key()))
}

/// A new recovery key for the user to write down. The one kind of key that
/// leaves Rust: it has to be shown once.
fn show_once(key: &RecoveryKey) -> SecretString {
    SecretString::new(key.display().to_string())
}

/// Create the vault's first recovery key. Needs the master password, since
/// the key gives lasting access.
#[tauri::command]
pub async fn create_recovery_key(
    app: AppHandle,
    password: SecretString,
) -> ApiResult<SecretString> {
    with_password(&app, move |s| {
        s.check_password(password.expose())?;
        Ok(show_once(&s.create_recovery_key()?))
    })
    .await
}

/// Replace the recovery key. Needs the master password, since the whole
/// vault is re-keyed so that the old recovery key is worthless.
#[tauri::command]
pub async fn replace_recovery_key(
    app: AppHandle,
    password: SecretString,
) -> ApiResult<SecretString> {
    rekey(&app, move |s| {
        Ok(show_once(&s.replace_recovery_key(password.expose())?))
    })
    .await
}

/// Remove the recovery key. As [`replace_recovery_key`].
#[tauri::command]
pub async fn remove_recovery_key(app: AppHandle, password: SecretString) -> ApiResult<()> {
    rekey(&app, move |s| Ok(s.remove_recovery_key(password.expose())?)).await
}

/// Run an operation that gives the vault a new key, then turn quick unlock
/// off, since it can't open the vault any more.
async fn rekey<T: Send + 'static>(
    app: &AppHandle,
    f: impl FnOnce(&mut UnlockedVault) -> ApiResult<T> + Send + 'static,
) -> ApiResult<T> {
    let (result, vault_id) = with_password(app, move |s| {
        let result = f(s)?;
        Ok((result, quick_unlock::vault_id(s.header())))
    })
    .await?;
    rekeyed(app, &vault_id).await;
    Ok(result)
}

async fn rekeyed(app: &AppHandle, vault_id: &str) {
    app.state::<AppState>().password_changed(vault_id);
    let _ = platform::keystore::delete(vault_id).await;
}

/// Delete the rolling backups, which still open with the passwords and
/// recovery keys they were made under. Returns how many there were.
#[tauri::command]
pub fn delete_backups(state: State<'_, AppState>) -> ApiResult<usize> {
    state.with_session(|s| Ok(s.delete_backups()?))
}

#[tauri::command]
pub async fn unlock_with_recovery_key(app: AppHandle, recovery_key: SecretString) -> ApiResult<()> {
    let state = app.state::<AppState>();
    let ticket = state.unlock_ticket();
    let config = state.config();
    let path = config.last_vault_path.ok_or(ApiError::NoVault)?;
    let key =
        RecoveryKey::parse(recovery_key.expose()).map_err(|e| ApiError::Invalid(e.to_string()))?;
    drop(recovery_key);
    let backups = config.backup_count;
    let session = blocking(move || {
        let session = UnlockedVault::open_with_recovery_key(path, &key, backups)?;
        Ok(after_unlock(session))
    })
    .await?;
    finish_unlock(&app, session, UnlockMethod::RecoveryKey, ticket)
}

/// Change the master password. Needs the current one, except right after
/// a recovery-key unlock. Turns quick unlock off. If the vault has a
/// recovery key, that stops working and the new one is returned.
#[tauri::command]
pub async fn change_master_password(
    app: AppHandle,
    current: Option<SecretString>,
    new_password: SecretString,
    accept_weak: bool,
) -> ApiResult<Option<SecretString>> {
    let state = app.state::<AppState>();
    let need_current = !state.must_change_password();
    if need_current && current.as_ref().is_none_or(SecretString::is_empty) {
        return Err(ApiError::Invalid(
            "Enter your current master password.".into(),
        ));
    }
    password::check_new(&new_password, accept_weak)?;
    let change = move |s: &mut UnlockedVault| {
        let kdf = s.header().kdf.at_least_default();
        let recovery = s.change_password(new_password.expose(), kdf)?;
        Ok(recovery.as_ref().map(show_once))
    };
    if let Some(current) = current.filter(|_| need_current) {
        return rekey(&app, move |s| {
            s.check_password(current.expose())?;
            change(s)
        })
        .await;
    }
    let handle = app.clone();
    let (recovery, vault_id) = blocking(move || {
        handle.state::<AppState>().with_recovered_session(|s| {
            let recovery = change(s)?;
            Ok((recovery, quick_unlock::vault_id(s.header())))
        })
    })
    .await?;
    rekeyed(&app, &vault_id).await;
    Ok(recovery)
}

/// How much work each master-password guess takes for the open vault.
#[tauri::command]
pub fn get_unlock_cost(state: State<'_, AppState>) -> ApiResult<UnlockCost> {
    state.with_session(|s| Ok(UnlockCost::from(&s.header().kdf)))
}

/// Unlock times the user can ask for, in seconds.
const UNLOCK_SECONDS: std::ops::RangeInclusive<u64> = 1..=5;

/// Re-key the vault so unlocking takes about `seconds` on this computer.
/// Needs the master password. If the cost changed, quick unlock is turned
/// off (it is bound to the old password wrap).
#[tauri::command]
pub async fn set_unlock_cost(
    app: AppHandle,
    password: SecretString,
    seconds: u64,
) -> ApiResult<UnlockCost> {
    if !UNLOCK_SECONDS.contains(&seconds) {
        return Err(ApiError::Invalid(format!(
            "The unlock time must be {}–{} seconds.",
            UNLOCK_SECONDS.start(),
            UNLOCK_SECONDS.end()
        )));
    }
    let state = app.state::<AppState>();
    if !state.is_unlocked() {
        return Err(ApiError::Locked);
    }
    let kdf = blocking(move || calibrate(Duration::from_secs(seconds))).await?;
    // Checks the password and re-keys under one lock, so the password can't
    // change in between.
    let (cost, changed_vault) = with_password(&app, move |s| {
        let changed = s.change_kdf(password.expose(), kdf)?;
        let id = changed.then(|| quick_unlock::vault_id(s.header()));
        Ok((UnlockCost::from(&s.header().kdf), id))
    })
    .await?;
    if let Some(vault_id) = changed_vault {
        state.password_changed(&vault_id);
        let _ = platform::keystore::delete(&vault_id).await;
    }
    Ok(cost)
}

// ---- import (SPEC.md §8) ----------------------------------------------------------

/// Read and parse the export file chosen for it, keep the result in Rust, and
/// return a preview (counts and skipped item names; no secrets).
#[tauri::command]
pub async fn import_preview(app: AppHandle) -> ApiResult<ImportSummary> {
    let state = app.state::<AppState>();
    if !state.is_unlocked() {
        return Err(ApiError::Locked);
    }
    let path = state.files.get(FilePurpose::ImportBitwarden)?;
    state.files.used(FilePurpose::ImportBitwarden);
    let plan = blocking(move || {
        let bytes = read_export(&path)?;
        Ok(import::parse_bitwarden(&bytes)?)
    })
    .await?;
    state.stage_import(plan)
}

/// Read a whole file into one allocation sized up front, so no partial
/// copies of the plaintext are left behind by reallocation; wiped on drop.
fn read_export(path: &std::path::Path) -> ApiResult<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let read_err = |e: std::io::Error| ApiError::Invalid(format!("Couldn't read the file: {e}"));
    let mut file = std::fs::File::open(path).map_err(read_err)?;
    let len = file.metadata().map_err(read_err)?.len();
    if len > import::MAX_IMPORT_BYTES as u64 {
        return Err(import::ImportError::TooLarge.into());
    }
    // One spare byte so read_to_end can detect EOF without growing.
    let mut bytes = Zeroizing::new(Vec::with_capacity(len as usize + 1));
    file.read_to_end(&mut bytes).map_err(read_err)?;
    if bytes.len() > import::MAX_IMPORT_BYTES {
        return Err(import::ImportError::TooLarge.into());
    }
    Ok(bytes)
}

#[tauri::command]
pub fn import_commit(state: State<'_, AppState>) -> ApiResult<usize> {
    state.commit_import()
}

#[tauri::command]
pub fn import_cancel(state: State<'_, AppState>) {
    state.cancel_import();
}

// ---- encrypted backup export (SPEC.md §8) ------------------------------------------

/// Write an encrypted copy of the vault, protected by `password` only.
/// Needs the `master` password: the copy opens without it from then on.
/// It goes to the file chosen for it, and the dialog has already confirmed
/// replacing an existing one.
#[tauri::command]
pub async fn export_backup(
    app: AppHandle,
    master: SecretString,
    password: SecretString,
    accept_weak: bool,
) -> ApiResult<()> {
    password::check_new(&password, accept_weak)?;
    let state = app.state::<AppState>();
    let path = state.files.get(FilePurpose::ExportBackup)?;
    // A snapshot, so the state lock isn't held during the KDF runs.
    let (vault, open_path, kdf) = with_password(&app, move |s| {
        s.check_password(master.expose())?;
        let kdf = s.header().kdf.at_least_default();
        Ok((s.vault().clone(), s.path().to_path_buf(), kdf))
    })
    .await?;
    if same_file(&path, &open_path) {
        return Err(ApiError::Invalid(
            "Choose a different file: that's the vault you have open.".into(),
        ));
    }
    blocking(move || {
        Ok(vault_core::session::export_copy(
            &vault,
            &path,
            password.expose(),
            kdf,
            true,
        )?)
    })
    .await?;
    state.files.used(FilePurpose::ExportBackup);
    Ok(())
}

/// Whether two paths name the same file. `candidate` may not exist yet, so
/// compare canonical parent directories plus file names.
fn same_file(candidate: &std::path::Path, existing: &std::path::Path) -> bool {
    let canonical = |p: &std::path::Path| {
        p.canonicalize().ok().or_else(|| {
            let parent = p.parent()?.canonicalize().ok()?;
            Some(parent.join(p.file_name()?))
        })
    };
    match (canonical(candidate), canonical(existing)) {
        (Some(a), Some(b)) => a == b,
        _ => candidate == existing,
    }
}

// ---- updates (SPEC.md §2) ---------------------------------------------------------

#[tauri::command]
pub fn update_status(app: AppHandle) -> updates::UpdateStatus {
    updates::UpdateStatus {
        current_version: app.package_info().version.to_string(),
        install_mode: updates::install_mode(),
        last_check: app.state::<AppState>().config().last_update_check,
        available: app.state::<updates::Updates>().available(),
    }
}

/// A check the user asked for: runs even if automatic checks are off.
#[tauri::command]
pub async fn check_for_updates(app: AppHandle) -> ApiResult<Option<updates::UpdateInfo>> {
    updates::check(&app).await
}

#[tauri::command]
pub async fn install_update(app: AppHandle) -> ApiResult<()> {
    updates::install(&app).await
}

#[cfg(test)]
mod tests {
    use super::same_file;

    #[cfg(unix)]
    #[test]
    fn expired_trash_does_not_keep_a_read_only_vault_shut() {
        use std::os::unix::fs::PermissionsExt;
        use vault_core::UnlockedVault;

        use super::after_unlock;
        use vault_core::crypto::KdfParams;
        use vault_core::model::{EntryContent, EntryKind, Login};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.vault");
        let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
        let mut v = UnlockedVault::create(&path, "pw", kdf, 0).unwrap();
        let content = EntryContent::new("Old", EntryKind::Login(Login::default()));
        let id = v.vault_mut().add_entry(content, None, vec![], 0).unwrap();
        v.vault_mut().trash_entry(id, 1).unwrap();
        v.save().unwrap();

        let mode = |m| std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(m));
        mode(0o500).unwrap();
        let opened = after_unlock(UnlockedVault::open(&path, "pw", 0).unwrap());
        mode(0o700).unwrap();
        assert!(opened.vault().trash_summaries().is_empty());
    }

    #[test]
    fn same_file_sees_through_dot_dot_and_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("my.vault");
        std::fs::write(&vault, b"x").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();

        assert!(same_file(&vault, &vault));
        assert!(same_file(&dir.path().join("sub/../my.vault"), &vault));
        assert!(
            !same_file(&dir.path().join("backup.vault"), &vault),
            "new file elsewhere"
        );
        assert!(
            !same_file(&dir.path().join("sub/my.vault"), &vault),
            "same name, other dir"
        );
    }
}
