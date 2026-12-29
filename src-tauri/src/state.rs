//! App state shared by all commands: settings, the remembered vault path
//! and, while unlocked, the open [`UnlockedVault`]. Locking drops the
//! session, which wipes the vault key and every secret field.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use vault_core::import::{ImportPlan, ImportSummary};
use vault_core::store::DEFAULT_BACKUP_COUNT;
use vault_core::{UnlockedVault, unix_now};

use crate::clipboard::SecretClipboard;
use crate::connected::Browsers;
use crate::error::{ApiError, ApiResult};
use crate::files::ChosenFiles;
use crate::history::History;
use crate::questions::Questions;
use crate::quick_unlock::{self, Records};
use crate::throttle::PasswordThrottle;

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
    /// Quick unlock stops working this many days after the last
    /// master-password unlock.
    pub quick_unlock_days: u64,
    /// Check for updates at startup, at most once a day.
    pub check_for_updates: bool,
    /// Unix seconds of the last update check, 0 if never.
    pub last_update_check: u64,
    /// Closing the window hides it instead of quitting.
    pub keep_running: bool,
    /// The user was told what that means when it first happened.
    pub keep_running_explained: bool,
    /// The browser extension may reach DeadBolt.
    pub browser_extension: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            last_vault_path: None,
            backup_count: DEFAULT_BACKUP_COUNT,
            clipboard_clear_seconds: 30,
            auto_lock_minutes: 5,
            quick_unlock_days: 14,
            check_for_updates: true,
            last_update_check: 0,
            keep_running: false,
            keep_running_explained: false,
            browser_extension: false,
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
    pub password_throttle: PasswordThrottle,
    pub files: ChosenFiles,
    pub browsers: Browsers,
    pub questions: Questions,
}

#[derive(Debug)]
struct Inner {
    config: AppConfig,
    config_path: Option<PathBuf>,
    session: Option<UnlockedVault>,
    /// How many times the vault was locked: see [`UnlockTicket`].
    locks: u64,
    quick_unlock: Records,
    /// The vault (hex ID) unlocked with its master password during this
    /// run. Quick unlock only works for it: the password is always needed
    /// first after the app starts (SPEC.md §5).
    password_unlocked: Option<String>,
    /// Unlocked with the recovery key: the user must set a new master
    /// password, and until then nothing else works (SPEC.md §5).
    must_change_password: bool,
    history: History,
    /// The open file is an older version than one seen here before, and the
    /// user hasn't said that is fine.
    older_version: bool,
    /// A parsed import waiting for the user to confirm the preview. Holds
    /// secrets, so it is dropped on lock.
    pending_import: Option<ImportPlan>,
}

/// How a session was unlocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockMethod {
    Password,
    QuickUnlock,
    RecoveryKey,
}

/// Taken when an unlock starts, which can be many seconds before it is done.
/// If the vault is locked in between, there is no session to drop yet, so
/// [`AppState::set_session`] refuses the outdated ticket instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnlockTicket(u64);

/// Everything needed to try quick unlock, gathered under the state lock.
#[derive(Debug)]
pub struct QuickUnlockPlan {
    pub path: PathBuf,
    pub vault_id: String,
    pub wrap: vault_core::crypto::WrappedKey,
    pub backups: usize,
}

impl AppState {
    pub fn load(
        config_path: Option<PathBuf>,
        quick_unlock_path: Option<PathBuf>,
        history_path: Option<PathBuf>,
        browsers_path: Option<PathBuf>,
    ) -> Self {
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
                locks: 0,
                quick_unlock: Records::load(quick_unlock_path),
                password_unlocked: None,
                must_change_password: false,
                history: History::load(history_path),
                older_version: false,
                pending_import: None,
            }),
            activity: Mutex::new(Activity::now()),
            clipboard: SecretClipboard::default(),
            password_throttle: PasswordThrottle::default(),
            files: ChosenFiles::default(),
            browsers: Browsers::load(browsers_path),
            questions: Questions::default(),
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

    /// Call before starting to unlock.
    pub fn unlock_ticket(&self) -> UnlockTicket {
        UnlockTicket(self.lock_inner().locks)
    }

    /// Install an unlocked session and remember its path for next time.
    /// Fails, dropping the session, if the vault was locked since `ticket`.
    pub fn set_session(
        &self,
        session: UnlockedVault,
        method: UnlockMethod,
        ticket: UnlockTicket,
    ) -> ApiResult<()> {
        self.touch();
        let path = session.path().to_path_buf();
        {
            let mut inner = self.lock_inner();
            if inner.locks != ticket.0 {
                drop(inner);
                // Still remembered: it may be a vault that was just created.
                self.update_config(|c| c.last_vault_path = Some(path))?;
                return Err(ApiError::LockedMeanwhile);
            }
            if method == UnlockMethod::Password {
                let id = quick_unlock::vault_id(session.header());
                // Restarts the expiry clock. Failing to save that only
                // makes quick unlock expire sooner, so don't fail the unlock.
                let _ = inner.quick_unlock.password_unlocked(&id, unix_now());
                inner.password_unlocked = Some(id);
            }
            inner.must_change_password = method == UnlockMethod::RecoveryKey;
            // Failing to record the version only means a later warning may
            // be missed, so don't fail the unlock.
            inner.older_version = inner.history.opened(&session).unwrap_or(false);
            inner.session = Some(session);
        }
        self.update_config(|c| c.last_vault_path = Some(path))
            .map(|_| ())
    }

    /// Drop the decrypted vault and clear our clipboard contents. Returns
    /// whether a vault was unlocked.
    pub fn lock(&self) -> bool {
        let was_unlocked = self.drop_session();
        self.clipboard.clear(None);
        was_unlocked
    }

    /// Lock because the process is about to end. Waits for a save in
    /// progress, and may pause briefly to let the clipboard clear.
    pub fn lock_before_exit(&self) {
        self.drop_session();
        self.clipboard.clear_before_exit();
    }

    fn drop_session(&self) -> bool {
        let mut inner = self.lock_inner();
        inner.locks += 1;
        inner.pending_import = None;
        inner.must_change_password = false;
        inner.older_version = false;
        inner.session.take().is_some()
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

    /// Run `f` against the unlocked session. Counts as activity. Fails if
    /// a new master password must be set first.
    pub fn with_session<T>(
        &self,
        f: impl FnOnce(&mut UnlockedVault) -> ApiResult<T>,
    ) -> ApiResult<T> {
        self.touch();
        self.run(false, f)
    }

    /// Like [`Self::with_session`], but doesn't count as activity.
    pub fn peek<T>(&self, f: impl FnOnce(&UnlockedVault) -> ApiResult<T>) -> ApiResult<T> {
        self.run(false, |session| f(session))
    }

    /// Like [`Self::with_session`], but only right after a recovery-key
    /// unlock. For setting the new master password without the old one.
    pub fn with_recovered_session<T>(
        &self,
        f: impl FnOnce(&mut UnlockedVault) -> ApiResult<T>,
    ) -> ApiResult<T> {
        self.touch();
        self.run(true, f)
    }

    fn run<T>(
        &self,
        recovered: bool,
        f: impl FnOnce(&mut UnlockedVault) -> ApiResult<T>,
    ) -> ApiResult<T> {
        let mut inner = self.lock_inner();
        let Inner {
            session,
            history,
            config,
            must_change_password,
            ..
        } = &mut *inner;
        let session = match session {
            Some(session) => session,
            None if config.last_vault_path.is_some() => return Err(ApiError::Locked),
            None => return Err(ApiError::NoVault),
        };
        match (*must_change_password, recovered) {
            (true, false) => return Err(ApiError::MustChangePassword),
            // It was locked and unlocked again in the meantime.
            (false, true) => return Err(ApiError::Locked),
            _ => {}
        }
        let before = session.fingerprint();
        let result = f(session);
        if session.fingerprint() != before {
            let _ = history.saved(session); // best effort, as on unlock
        }
        result
    }

    pub fn older_version(&self) -> bool {
        let inner = self.lock_inner();
        inner.session.is_some() && inner.older_version
    }

    /// The user wants to go on with the older version that is open.
    pub fn accept_older_version(&self) -> ApiResult<()> {
        self.with_session(|_| Ok(()))?;
        let mut inner = self.lock_inner();
        let Inner {
            session, history, ..
        } = &mut *inner;
        if let Some(session) = session {
            history
                .accept(session)
                .map_err(|e| ApiError::Internal(format!("Couldn't save that: {e}")))?;
        }
        inner.older_version = false;
        Ok(())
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

impl AppState {
    /// The vault quick unlock applies to: the unlocked one, else the one
    /// unlocked with its password earlier in this run.
    pub fn quick_unlock_vault_id(&self) -> Option<String> {
        let inner = self.lock_inner();
        match &inner.session {
            Some(s) => Some(quick_unlock::vault_id(s.header())),
            None => inner.password_unlocked.clone(),
        }
    }

    /// Keep a parsed import for [`Self::commit_import`] and return its
    /// preview. Replaces any earlier pending import.
    pub fn stage_import(&self, plan: ImportPlan) -> ApiResult<ImportSummary> {
        self.touch();
        let mut inner = self.lock_inner();
        if inner.must_change_password {
            return Err(ApiError::MustChangePassword);
        }
        let summary = match &inner.session {
            Some(session) => plan.summary(session.vault()),
            None => return Err(ApiError::Locked),
        };
        inner.pending_import = Some(plan);
        Ok(summary)
    }

    /// Apply the staged import and save. Returns the number of entries added.
    pub fn commit_import(&self) -> ApiResult<usize> {
        let plan = self
            .lock_inner()
            .pending_import
            .take()
            .ok_or_else(|| ApiError::Invalid("There is no import to confirm.".into()))?;
        self.mutate(|vault| Ok(plan.apply(vault, unix_now())?))
    }

    pub fn cancel_import(&self) {
        self.lock_inner().pending_import = None;
    }

    pub fn must_change_password(&self) -> bool {
        let inner = self.lock_inner();
        inner.session.is_some() && inner.must_change_password
    }

    /// After the master password changed: the user now knows it, and
    /// quick unlock no longer works (its KEK is bound to the old password
    /// wrap), so drop its record. The caller deletes the keystore secret.
    pub fn password_changed(&self, vault_id: &str) {
        let mut inner = self.lock_inner();
        inner.must_change_password = false;
        inner.password_unlocked = Some(vault_id.to_owned());
        let _ = inner.quick_unlock.remove(vault_id);
    }

    pub fn quick_unlock_enabled(&self, vault_id: &str) -> bool {
        self.lock_inner().quick_unlock.get(vault_id).is_some()
    }

    pub fn add_quick_unlock(
        &self,
        vault_id: String,
        record: quick_unlock::Record,
    ) -> ApiResult<()> {
        self.lock_inner().quick_unlock.insert(vault_id, record)
    }

    pub fn remove_quick_unlock(&self, vault_id: &str) -> ApiResult<()> {
        self.lock_inner().quick_unlock.remove(vault_id)
    }

    /// Check quick unlock may be used now and gather what it needs. An
    /// expired or malformed record is removed; the caller should then also
    /// delete the keystore secret (returned as `Err((error, Some(id)))`).
    pub fn quick_unlock_plan(&self) -> Result<QuickUnlockPlan, (ApiError, Option<String>)> {
        let mut inner = self.lock_inner();
        if inner.session.is_some() {
            return Err((
                ApiError::Invalid("The vault is already unlocked".into()),
                None,
            ));
        }
        let path = inner
            .config
            .last_vault_path
            .clone()
            .ok_or((ApiError::NoVault, None))?;
        let not_ready = |why: &str| Err((ApiError::QuickUnlockNotReady(why.into()), None));
        let Some(vault_id) = inner.password_unlocked.clone() else {
            return not_ready("Unlock with your master password first after starting the app.");
        };
        let Some(record) = inner.quick_unlock.get(&vault_id).cloned() else {
            return not_ready("Quick unlock isn't turned on for this vault.");
        };
        let max_days = inner.config.quick_unlock_days;
        let wrap = match record.wrap() {
            Some(wrap) if !record.expired(unix_now(), max_days) => wrap,
            malformed_or_expired => {
                let _ = inner.quick_unlock.remove(&vault_id);
                let why = if malformed_or_expired.is_some() {
                    format!(
                        "Quick unlock expired: it needs your master password at least every {max_days} days. Turn it on again after unlocking."
                    )
                } else {
                    "Quick unlock data was damaged. Turn it on again after unlocking.".into()
                };
                return Err((ApiError::QuickUnlockNotReady(why), Some(vault_id)));
            }
        };
        Ok(QuickUnlockPlan {
            path,
            vault_id,
            wrap,
            backups: inner.config.backup_count,
        })
    }
}

fn save_config(path: &Path, config: &AppConfig) -> ApiResult<()> {
    crate::private_file::write_json(path, config)
        .map_err(|e| ApiError::Internal(format!("Couldn't save settings: {e}")))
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

    #[test]
    fn exiting_drops_the_session() {
        use vault_core::crypto::KdfParams;

        let dir = tempfile::tempdir().unwrap();
        let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
        let session = UnlockedVault::create(dir.path().join("v.vault"), "pw", kdf, 0).unwrap();
        let state = AppState::load(None, None, None, None);
        unlocked(&state, session, UnlockMethod::Password);
        state.lock_before_exit();
        assert!(!state.is_unlocked());
    }

    #[test]
    fn locking_during_an_unlock_wins() {
        use vault_core::crypto::KdfParams;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.vault");
        let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
        let state = AppState::load(None, None, None, None);
        let ticket = state.unlock_ticket();
        let session = UnlockedVault::create(&path, "pw", kdf, 0).unwrap();
        assert!(!state.lock(), "nothing to drop yet");
        assert!(matches!(
            state.set_session(session, UnlockMethod::Password, ticket),
            Err(ApiError::LockedMeanwhile)
        ));
        assert!(!state.is_unlocked());
        assert_eq!(state.config().last_vault_path.as_ref(), Some(&path));

        let session = UnlockedVault::open(&path, "pw", 0).unwrap();
        unlocked(&state, session, UnlockMethod::Password);
        assert!(state.is_unlocked());
    }

    /// Install a session with a fresh ticket.
    fn unlocked(state: &AppState, session: UnlockedVault, method: UnlockMethod) {
        let ticket = state.unlock_ticket();
        state.set_session(session, method, ticket).unwrap();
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

        let state = AppState::load(None, None, None, None);
        make_idle(&state);
        assert!(!state.lock_if_idle(), "nothing to lock without a session");

        let dir = tempfile::tempdir().unwrap();
        let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
        let session = UnlockedVault::create(dir.path().join("v.vault"), "pw", kdf, 0).unwrap();
        unlocked(&state, session, UnlockMethod::Password);
        assert!(!state.lock_if_idle(), "just unlocked counts as activity");

        state.update_config(|c| c.auto_lock_minutes = 0).unwrap();
        make_idle(&state);
        assert!(!state.lock_if_idle(), "auto-lock off");

        state.update_config(|c| c.auto_lock_minutes = 5).unwrap();
        state.peek(|_| Ok(())).unwrap(); // a browser's request isn't activity
        assert!(state.lock_if_idle());
        assert!(!state.is_unlocked());
        assert!(matches!(
            state.with_session(|_| Ok(())),
            Err(ApiError::Locked)
        ));
    }

    #[test]
    fn quick_unlock_needs_password_first_and_expires() {
        use vault_core::crypto::KdfParams;

        let dir = tempfile::tempdir().unwrap();
        let records = dir.path().join("quick-unlock.json");
        let vault = dir.path().join("v.vault");
        let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
        let not_ready = |state: &AppState| {
            matches!(
                state.quick_unlock_plan(),
                Err((ApiError::QuickUnlockNotReady(_), None))
            )
        };

        // Run 1: unlock with the password, enrol, lock: quick unlock is ready.
        let state = AppState::load(None, Some(records.clone()), None, None);
        let session = UnlockedVault::create(&vault, "pw", kdf, 0).unwrap();
        let id = quick_unlock::vault_id(session.header());
        let wrap = session.quick_unlock_wrap(&[1u8; 32]).unwrap();
        unlocked(&state, session, UnlockMethod::Password);
        state
            .add_quick_unlock(id.clone(), quick_unlock::Record::new(&wrap, unix_now()))
            .unwrap();
        assert!(
            matches!(state.quick_unlock_plan(), Err((ApiError::Invalid(_), None))),
            "not while unlocked"
        );
        state.lock();
        let plan = state.quick_unlock_plan().unwrap();
        assert_eq!((plan.vault_id.as_str(), &plan.wrap), (id.as_str(), &wrap));

        // Run 2 (app restarted): the record is still there, but the master
        // password is needed first.
        let state = AppState::load(None, Some(records.clone()), None, None);
        state
            .update_config(|c| c.last_vault_path = Some(vault.clone()))
            .unwrap();
        assert!(state.quick_unlock_enabled(&id));
        assert!(not_ready(&state));
        let session = UnlockedVault::open(&vault, "pw", 0).unwrap();
        unlocked(&state, session, UnlockMethod::Password);
        state.lock();
        assert!(state.quick_unlock_plan().is_ok());

        // A quick unlock doesn't restart the expiry clock; past it, the
        // record is removed and the keystore secret should be deleted too.
        state
            .add_quick_unlock(
                id.clone(),
                quick_unlock::Record::new(&wrap, unix_now() - 15 * 24 * 60 * 60),
            )
            .unwrap();
        assert!(matches!(
            state.quick_unlock_plan(),
            Err((ApiError::QuickUnlockNotReady(_), Some(stale))) if stale == id
        ));
        assert!(!state.quick_unlock_enabled(&id));
        assert!(not_ready(&state));
    }

    #[test]
    fn recovery_unlock_forces_a_new_password() {
        use vault_core::crypto::KdfParams;

        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("v.vault");
        let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
        let state = AppState::load(None, Some(dir.path().join("qu.json")), None, None);

        let mut session = UnlockedVault::create(&vault, "pw", kdf, 0).unwrap();
        let key = session.create_recovery_key().unwrap();
        let id = quick_unlock::vault_id(session.header());
        let wrap = session.quick_unlock_wrap(&[1u8; 32]).unwrap();
        unlocked(&state, session, UnlockMethod::Password);
        state
            .add_quick_unlock(id.clone(), quick_unlock::Record::new(&wrap, unix_now()))
            .unwrap();
        assert!(!state.must_change_password());
        state.lock();

        // App restarted, password forgotten: recover.
        let state = AppState::load(None, Some(dir.path().join("qu.json")), None, None);
        state
            .update_config(|c| c.last_vault_path = Some(vault.clone()))
            .unwrap();
        let session = UnlockedVault::open_with_recovery_key(&vault, &key, 0).unwrap();
        unlocked(&state, session, UnlockMethod::RecoveryKey);
        assert!(state.must_change_password());
        state.lock();
        assert!(
            !state.must_change_password(),
            "only meaningful while unlocked"
        );
        assert!(
            state.quick_unlock_plan().is_err(),
            "a recovery unlock doesn't arm quick unlock"
        );

        let session = UnlockedVault::open_with_recovery_key(&vault, &key, 0).unwrap();
        unlocked(&state, session, UnlockMethod::RecoveryKey);
        // Until then, only setting the password works.
        let blocked = |r: ApiResult<()>| matches!(r, Err(ApiError::MustChangePassword));
        assert!(blocked(state.with_session(|_| Ok(()))));
        assert!(blocked(state.mutate(|_| Ok(()))));
        let plan = vault_core::import::parse_bitwarden(br#"{"encrypted": false, "items": []}"#);
        assert!(blocked(state.stage_import(plan.unwrap()).map(|_| ())));
        state
            .with_recovered_session(|s| Ok(s.change_password("new", kdf)?))
            .unwrap();
        state.password_changed(&id);
        assert!(!state.must_change_password());
        state.with_session(|_| Ok(())).unwrap();
        assert!(
            state.with_recovered_session(|_| Ok(())).is_err(),
            "not a way around the current password"
        );
        assert!(!state.quick_unlock_enabled(&id), "quick unlock dropped");
    }

    #[test]
    fn import_is_staged_dropped_on_lock_and_committed_with_a_save() {
        use vault_core::crypto::KdfParams;
        use vault_core::import::parse_bitwarden;

        const EXPORT: &str = r#"{"encrypted": false, "folders": [], "items": [
            {"type": 1, "name": "Imported", "login": {"username": "u", "password": "p"}}]}"#;
        let plan = || parse_bitwarden(EXPORT.as_bytes()).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("v.vault");
        let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
        let state = AppState::load(None, None, None, None);
        assert!(matches!(
            state.stage_import(plan()),
            Err(ApiError::NoVault | ApiError::Locked)
        ));

        let session = UnlockedVault::create(&vault, "pw", kdf, 0).unwrap();
        unlocked(&state, session, UnlockMethod::Password);
        assert_eq!(state.stage_import(plan()).unwrap().logins, 1);
        state.lock();
        let session = UnlockedVault::open(&vault, "pw", 0).unwrap();
        unlocked(&state, session, UnlockMethod::Password);
        assert!(
            state.commit_import().is_err(),
            "locking dropped the staged import"
        );

        state.stage_import(plan()).unwrap();
        assert_eq!(state.commit_import().unwrap(), 1);
        assert!(state.commit_import().is_err(), "only once");
        let saved = UnlockedVault::open(&vault, "pw", 0).unwrap();
        assert_eq!(saved.vault().summaries()[0].title, "Imported");
    }

    #[test]
    fn an_older_vault_file_is_reported_until_accepted() {
        use vault_core::crypto::KdfParams;

        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("v.vault");
        let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
        let state = AppState::load(None, None, Some(dir.path().join("history.json")), None);
        let session = UnlockedVault::create(&vault, "pw", kdf, 0).unwrap();
        unlocked(&state, session, UnlockMethod::Password);
        let old = fs::read(&vault).unwrap();
        // Every save is recorded, without the command having to ask for it.
        state.mutate(|_| Ok(())).unwrap();
        state.lock();
        let reopen = || {
            let session = UnlockedVault::open(&vault, "pw", 0).unwrap();
            unlocked(&state, session, UnlockMethod::Password);
        };
        reopen();
        assert!(!state.older_version());

        state.lock();
        fs::write(&vault, &old).unwrap();
        reopen();
        assert!(state.older_version());
        state.lock();
        assert!(!state.older_version(), "only while unlocked");
        reopen();
        state.accept_older_version().unwrap();
        assert!(!state.older_version());
        state.lock();
        reopen();
        assert!(!state.older_version());
    }
}
