//! [`UnlockedVault`]: an open vault file. Ties together the header, the
//! vault key, the decrypted model and durable storage. This is the API the
//! app layer uses.

use std::path::{Path, PathBuf};

use crate::Error;
use crate::crypto::{self, CryptoError, KdfParams, RecoveryKey, SecretKey, WrapKind, WrappedKey};
use crate::format::{self, FormatError, VaultHeader};
use crate::model::Vault;
use crate::store::{self, Fingerprint};

#[derive(Debug)]
pub struct UnlockedVault {
    path: PathBuf,
    header: VaultHeader,
    key: SecretKey,
    vault: Vault,
    /// The file as last read or written, to detect outside changes on save.
    fingerprint: Fingerprint,
    backups: usize,
}

impl UnlockedVault {
    /// Create a new, empty vault file at `path`. Fails if the file exists.
    pub fn create(
        path: impl Into<PathBuf>,
        password: &str,
        kdf: KdfParams,
        backups: usize,
    ) -> Result<Self, Error> {
        let path = path.into();
        if path.try_exists().map_err(store::StoreError::from)? {
            return Err(store::StoreError::AlreadyExists.into());
        }
        let (header, key) = VaultHeader::create(password, kdf)?;
        let vault = Vault::new();
        let bytes = format::seal(&header, &key, &vault.to_bytes()?)?;
        let fingerprint = store::write_new(&path, &bytes)?;
        Ok(Self {
            path,
            header,
            key,
            vault,
            fingerprint,
            backups,
        })
    }

    /// Open and decrypt an existing vault file.
    pub fn open(path: impl Into<PathBuf>, password: &str, backups: usize) -> Result<Self, Error> {
        Self::open_with(path.into(), backups, |header| {
            match header.unlock_with_password(password) {
                Err(FormatError::Crypto(CryptoError::Decrypt)) => Err(Error::WrongPassword),
                other => Ok(other?),
            }
        })
    }

    /// Open with a quick-unlock secret from the OS keystore and the wrap
    /// made by [`quick_unlock_wrap`](Self::quick_unlock_wrap). Fails with
    /// [`Error::QuickUnlockRejected`] if they don't fit this vault, e.g.
    /// because the master password changed since.
    pub fn open_with_quick_unlock(
        path: impl Into<PathBuf>,
        secret: &[u8],
        wrap: &WrappedKey,
        backups: usize,
    ) -> Result<Self, Error> {
        Self::open_with(path.into(), backups, |header| {
            let kek = quick_unlock_kek(header, secret)?;
            crypto::unwrap_key(&kek, wrap, WrapKind::QuickUnlock)
                .map_err(|_| Error::QuickUnlockRejected)
        })
    }

    /// Open with the recovery key. The caller should then make the user
    /// set a new master password (SPEC.md §5).
    pub fn open_with_recovery_key(
        path: impl Into<PathBuf>,
        recovery_key: &RecoveryKey,
        backups: usize,
    ) -> Result<Self, Error> {
        Self::open_with(path.into(), backups, |header| {
            let wrap = header.recovery_wrap.as_ref().ok_or(Error::NoRecoveryKey)?;
            let kek = recovery_key
                .derive_kek(&header.vault_id)
                .map_err(FormatError::from)?;
            crypto::unwrap_key(&kek, wrap, WrapKind::Recovery).map_err(|_| Error::WrongRecoveryKey)
        })
    }

    /// Check `password` against the current master password (runs the
    /// KDF). For confirming the user before sensitive changes.
    pub fn check_password(&self, password: &str) -> Result<(), Error> {
        match self.header.unlock_with_password(password) {
            Ok(_) => Ok(()),
            Err(FormatError::Crypto(CryptoError::Decrypt)) => Err(Error::WrongPassword),
            Err(e) => Err(e.into()),
        }
    }

    pub fn has_recovery_key(&self) -> bool {
        self.header.recovery_wrap.is_some()
    }

    /// Create the vault's first recovery key and save. Show the result to
    /// the user once; it can't be retrieved again. Fails if there is one
    /// already: see [`Self::replace_recovery_key`].
    pub fn create_recovery_key(&mut self) -> Result<RecoveryKey, Error> {
        if self.has_recovery_key() {
            return Err(Error::RecoveryKeyExists);
        }
        let key = RecoveryKey::generate().map_err(FormatError::from)?;
        self.set_recovery_key(&key)?;
        Ok(key)
    }

    fn set_recovery_key(&mut self, key: &RecoveryKey) -> Result<(), Error> {
        let mut header = self.header.clone();
        header.recovery_wrap = Some(recovery_wrap(&header, key, &self.key)?);
        self.write(&header, Some(self.fingerprint))?;
        self.header = header;
        Ok(())
    }

    /// Replace the recovery key and save, with a new vault key so the old
    /// one is worthless even together with an older copy of the file.
    /// `password` must be the current master password. On failure, the old
    /// key stays in effect. Quick unlock stops working.
    pub fn replace_recovery_key(&mut self, password: &str) -> Result<RecoveryKey, Error> {
        self.check_password(password)?;
        let key = RecoveryKey::generate().map_err(FormatError::from)?;
        self.rotate_vault_key(password, self.header.kdf, Some(&key))?;
        Ok(key)
    }

    /// Remove the recovery key and save. Otherwise like
    /// [`Self::replace_recovery_key`].
    pub fn remove_recovery_key(&mut self, password: &str) -> Result<(), Error> {
        self.check_password(password)?;
        self.rotate_vault_key(password, self.header.kdf, None)
    }

    /// Wrap the vault key for quick unlock under a secret kept by the OS
    /// (SPEC.md §5). The wrap is stored outside the vault file, and stops
    /// working when the master password changes.
    pub fn quick_unlock_wrap(&self, secret: &[u8]) -> Result<WrappedKey, Error> {
        let kek = quick_unlock_kek(&self.header, secret)?;
        Ok(crypto::wrap_key(&kek, &self.key, WrapKind::QuickUnlock).map_err(FormatError::from)?)
    }

    /// Read, unwrap the key with `unlock`, and decrypt. The header is not
    /// authenticated until the payload decrypts, so `unlock` must not
    /// trust it beyond deriving the key.
    fn open_with(
        path: PathBuf,
        backups: usize,
        unlock: impl FnOnce(&VaultHeader) -> Result<SecretKey, Error>,
    ) -> Result<Self, Error> {
        let (bytes, fingerprint) = store::read(&path)?;
        let sealed = format::parse(&bytes)?;
        let key = unlock(sealed.header())?;
        // Past this point a decryption failure means corruption, not a
        // wrong password: the key unwrapped correctly.
        let plaintext = sealed.open(&key)?;
        let vault = Vault::from_bytes(&plaintext)?;
        // Authenticated by `open`, so now safe to keep.
        let header = sealed.header().clone();
        Ok(Self {
            path,
            header,
            key,
            vault,
            fingerprint,
            backups,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn header(&self) -> &VaultHeader {
        &self.header
    }

    /// Of the file as last read or written: names this version of it.
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Edit the vault in memory. Call [`Self::save`] to persist.
    pub fn vault_mut(&mut self) -> &mut Vault {
        &mut self.vault
    }

    pub fn set_backup_count(&mut self, backups: usize) {
        self.backups = backups;
    }

    /// Encrypt and write the vault, keeping rolling backups. Fails with
    /// [`store::StoreError::ChangedOnDisk`] if another program changed the
    /// file since it was opened or last saved.
    pub fn save(&mut self) -> Result<(), Error> {
        self.write(&self.header.clone(), Some(self.fingerprint))
    }

    /// Save even though the file changed on disk, replacing those changes.
    /// Only for when the user has explicitly chosen to.
    pub fn save_overwriting(&mut self) -> Result<(), Error> {
        self.write(&self.header.clone(), None)
    }

    /// Change how much work a password guess takes, keeping the password,
    /// and save. `password` must be the current master password: it is
    /// checked first, so a typo can't become the new one. Returns false,
    /// changing nothing, if the vault already uses `kdf`. Otherwise quick
    /// unlock stops working, as after a password change.
    pub fn change_kdf(&mut self, password: &str, kdf: KdfParams) -> Result<bool, Error> {
        self.check_password(password)?;
        if self.header.kdf == kdf {
            return Ok(false);
        }
        // The password stays valid, so nothing is being revoked and the
        // vault key (and with it the recovery key) can stay too.
        let mut header = self.header.clone();
        header.set_password(&self.key, password, kdf)?;
        self.write(&header, Some(self.fingerprint))?;
        self.header = header;
        Ok(true)
    }

    /// Change the master password and save, with a new vault key: whoever
    /// knew the old password could have taken the old vault key from any
    /// earlier copy of the file. On failure, the old password stays in
    /// effect both in memory and on disk.
    ///
    /// If the vault has a recovery key, it stops working and its
    /// replacement is returned, to show to the user once. It can't be
    /// carried over: only its holder can derive the KEK for the new wrap.
    pub fn change_password(
        &mut self,
        new_password: &str,
        kdf: KdfParams,
    ) -> Result<Option<RecoveryKey>, Error> {
        let recovery = if self.has_recovery_key() {
            Some(RecoveryKey::generate().map_err(FormatError::from)?)
        } else {
            None
        };
        self.rotate_vault_key(new_password, kdf, recovery.as_ref())?;
        Ok(recovery)
    }

    /// Re-encrypt the vault under a new vault key, wrapped only for
    /// `password` and `recovery`, and save. Every earlier credential, and
    /// any vault key taken from an older copy, stops opening the vault.
    fn rotate_vault_key(
        &mut self,
        password: &str,
        kdf: KdfParams,
        recovery: Option<&RecoveryKey>,
    ) -> Result<(), Error> {
        let key = SecretKey::generate().map_err(FormatError::from)?;
        let mut header = self.header.clone();
        header.set_password(&key, password, kdf)?;
        header.recovery_wrap = recovery
            .map(|r| recovery_wrap(&header, r, &key))
            .transpose()?;
        let bytes = format::seal(&header, &key, &self.vault.to_bytes()?)?;
        self.store(&bytes, Some(self.fingerprint))?;
        self.header = header;
        self.key = key;
        Ok(())
    }

    /// Delete the rolling backups, which open with the credentials they
    /// were made under. Returns how many were deleted.
    pub fn delete_backups(&self) -> Result<usize, Error> {
        Ok(store::delete_backups(&self.path)?)
    }

    fn write(&mut self, header: &VaultHeader, expected: Option<Fingerprint>) -> Result<(), Error> {
        let bytes = format::seal(header, &self.key, &self.vault.to_bytes()?)?;
        self.store(&bytes, expected)
    }

    fn store(&mut self, bytes: &[u8], expected: Option<Fingerprint>) -> Result<(), Error> {
        self.fingerprint = store::write(&self.path, bytes, expected.as_ref(), self.backups)?;
        Ok(())
    }
}

/// `vault_key` wrapped for the holder of `recovery`.
fn recovery_wrap(
    header: &VaultHeader,
    recovery: &RecoveryKey,
    vault_key: &SecretKey,
) -> Result<WrappedKey, Error> {
    let kek = recovery
        .derive_kek(&header.vault_id)
        .map_err(FormatError::from)?;
    Ok(crypto::wrap_key(&kek, vault_key, WrapKind::Recovery).map_err(FormatError::from)?)
}

/// Write an encrypted copy of `vault` to `path` (SPEC.md §8, "Export"): a
/// normal vault file with its own vault key, salt and vault ID, protected
/// by `password` only (no recovery key), so "Open vault" can open it.
///
/// `overwrite` allows replacing an existing file (the user confirmed it
/// in the save dialog). The copy is read back and decrypted before this
/// returns, so a success means the backup opens with `password`.
pub fn export_copy(
    vault: &Vault,
    path: &Path,
    password: &str,
    kdf: KdfParams,
    overwrite: bool,
) -> Result<(), Error> {
    let (header, key) = VaultHeader::create(password, kdf)?;
    let bytes = format::seal(&header, &key, &vault.to_bytes()?)?;
    if overwrite {
        store::write(path, &bytes, None, 0)?;
    } else {
        store::write_new(path, &bytes)?;
    }

    let (written, _) = store::read(path)?;
    let sealed = format::parse(&written)?;
    let check_key = sealed.header().unlock_with_password(password)?;
    let copy = Vault::from_bytes(&sealed.open(&check_key)?)?;
    if &copy != vault {
        return Err(FormatError::Crypto(CryptoError::Decrypt).into());
    }
    Ok(())
}

/// Quick-unlock secrets must carry at least this much entropy: HKDF does
/// no stretching.
pub const MIN_QUICK_UNLOCK_SECRET_LEN: usize = 16;

/// `KEK_qu = HKDF-SHA256(secret, info = "pwm/v1/quick-unlock" ‖ vault_id ‖
/// password-wrap nonce)`. The nonce is fresh on every password change, so
/// changing the password invalidates quick unlock everywhere.
fn quick_unlock_kek(header: &VaultHeader, secret: &[u8]) -> Result<SecretKey, Error> {
    if secret.len() < MIN_QUICK_UNLOCK_SECRET_LEN {
        return Err(Error::QuickUnlockRejected);
    }
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(b"pwm/v1/quick-unlock");
    info.extend_from_slice(&header.vault_id);
    info.extend_from_slice(&header.password_wrap.nonce);
    Ok(crypto::derive_kek_from_secret(secret, &info).map_err(FormatError::from)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryContent, EntryKind, Login};
    use crate::store::StoreError;

    const PW: &str = "correct horse battery staple";

    /// The cheapest parameters `parse` accepts; each test pays one or two
    /// 64 MiB Argon2 runs.
    fn kdf() -> KdfParams {
        KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap()
    }

    fn add_login(v: &mut UnlockedVault, title: &str) {
        let content = EntryContent::new(title, EntryKind::Login(Login::default()));
        v.vault_mut().add_entry(content, None, vec![], 0).unwrap();
    }

    #[test]
    fn create_save_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        let mut v = UnlockedVault::create(&path, PW, kdf(), 2).unwrap();
        add_login(&mut v, "GitHub");
        v.save().unwrap();
        add_login(&mut v, "GitLab");
        v.save().unwrap();

        let reopened = UnlockedVault::open(&path, PW, 2).unwrap();
        assert_eq!(reopened.vault(), v.vault());
        assert_eq!(reopened.header(), v.header());
        assert_eq!(store::list_backups(&path).unwrap().len(), 2);

        assert!(matches!(
            UnlockedVault::create(&path, PW, kdf(), 2),
            Err(Error::Store(StoreError::AlreadyExists))
        ));
    }

    #[test]
    fn quick_unlock_round_trip_and_invalidation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        let mut v = UnlockedVault::create(&path, PW, kdf(), 0).unwrap();
        add_login(&mut v, "GitHub");
        v.save().unwrap();
        let secret = [42u8; 32];
        let wrap = v.quick_unlock_wrap(&secret).unwrap();

        let q = UnlockedVault::open_with_quick_unlock(&path, &secret, &wrap, 0).unwrap();
        assert_eq!(q.vault(), v.vault());

        let reject = |secret: &[u8], wrap: &WrappedKey| {
            matches!(
                UnlockedVault::open_with_quick_unlock(&path, secret, wrap, 0),
                Err(Error::QuickUnlockRejected)
            )
        };
        assert!(reject(&[43u8; 32], &wrap), "wrong secret");
        assert!(reject(&[42u8; 8], &wrap), "too short");
        let mut tampered = wrap.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(reject(&secret, &tampered), "tampered wrap");

        // Bound to the vault: the same secret can't open another vault.
        let other = dir.path().join("other.vault");
        UnlockedVault::create(&other, PW, kdf(), 0).unwrap();
        assert!(matches!(
            UnlockedVault::open_with_quick_unlock(&other, &secret, &wrap, 0),
            Err(Error::QuickUnlockRejected)
        ));

        // Changing the password invalidates it, even with the same secret.
        v.change_password("a new password", kdf()).unwrap();
        assert!(reject(&secret, &wrap), "after password change");
        let fresh = v.quick_unlock_wrap(&secret).unwrap();
        assert!(UnlockedVault::open_with_quick_unlock(&path, &secret, &fresh, 0).is_ok());
    }

    #[test]
    fn recovery_key_unlocks_and_is_replaced_by_a_password_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        let mut v = UnlockedVault::create(&path, PW, kdf(), 0).unwrap();
        add_login(&mut v, "GitHub");
        v.save().unwrap();
        let other = RecoveryKey::generate().unwrap();
        assert!(matches!(
            UnlockedVault::open_with_recovery_key(&path, &other, 0),
            Err(Error::NoRecoveryKey)
        ));

        assert!(!v.has_recovery_key());
        let key = v.create_recovery_key().unwrap();
        assert!(v.has_recovery_key());
        let parsed = RecoveryKey::parse(&key.display()).unwrap();
        let mut r = UnlockedVault::open_with_recovery_key(&path, &parsed, 0).unwrap();
        assert_eq!(r.vault(), v.vault());
        assert!(matches!(
            UnlockedVault::open_with_recovery_key(&path, &other, 0),
            Err(Error::WrongRecoveryKey)
        ));

        let stale = |key: &RecoveryKey| {
            matches!(
                UnlockedVault::open_with_recovery_key(&path, key, 0),
                Err(Error::WrongRecoveryKey)
            )
        };

        // The usual recovery flow: set a new password. That hands out a new
        // recovery key too.
        const NEW: &str = "brand new password";
        let second = r.change_password(NEW, kdf()).unwrap().expect("had one");
        assert!(stale(&key));
        assert!(UnlockedVault::open_with_recovery_key(&path, &second, 0).is_ok());
        assert!(UnlockedVault::open(&path, NEW, 0).is_ok());

        // Replacing or removing it needs the password.
        assert!(matches!(
            r.create_recovery_key(),
            Err(Error::RecoveryKeyExists)
        ));
        for wrong in [
            r.replace_recovery_key("a typo").map(|_| ()),
            r.remove_recovery_key("a typo"),
        ] {
            assert!(matches!(wrong, Err(Error::WrongPassword)));
        }
        let rotated = r.replace_recovery_key(NEW).unwrap();
        assert!(stale(&second));
        assert!(UnlockedVault::open_with_recovery_key(&path, &rotated, 0).is_ok());
        r.remove_recovery_key(NEW).unwrap();
        assert!(UnlockedVault::open(&path, NEW, 0).is_ok());
        assert!(matches!(
            UnlockedVault::open_with_recovery_key(&path, &rotated, 0),
            Err(Error::NoRecoveryKey)
        ));
    }

    /// The payload of the file at `path` opened with `key`, if it fits.
    fn opens(path: &Path, key: &SecretKey) -> bool {
        format::parse(&std::fs::read(path).unwrap())
            .unwrap()
            .open(key)
            .is_ok()
    }

    /// Someone who had the old password (or recovery key) and any earlier
    /// copy of the file, such as a rolling backup, has the old vault key.
    #[test]
    fn revoked_credentials_and_an_old_copy_do_not_open_the_current_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        let mut v = UnlockedVault::create(&path, PW, kdf(), 5).unwrap();
        let recovery = v.create_recovery_key().unwrap();
        add_login(&mut v, "before");
        v.save().unwrap();

        const NEW: &str = "a new password";
        v.change_password(NEW, kdf()).unwrap();
        let backup = store::list_backups(&path).unwrap().pop().unwrap();
        let old = UnlockedVault::open(&backup, PW, 0).unwrap();
        assert!(opens(&backup, &old.key));
        assert!(!opens(&path, &old.key), "old password");
        let old = UnlockedVault::open_with_recovery_key(&backup, &recovery, 0).unwrap();
        assert!(!opens(&path, &old.key), "old recovery key");

        // The open session carries on under the new key.
        add_login(&mut v, "after");
        v.save().unwrap();
        assert_eq!(
            UnlockedVault::open(&path, NEW, 0).unwrap().vault(),
            v.vault()
        );

        let rotations: [fn(&mut UnlockedVault); 2] = [
            |v| drop(v.replace_recovery_key(NEW).unwrap()),
            |v| v.remove_recovery_key(NEW).unwrap(),
        ];
        for rotate in rotations {
            let old = UnlockedVault::open(&path, NEW, 0).unwrap();
            rotate(&mut v);
            assert!(!opens(&path, &old.key), "replaced or removed recovery key");
        }

        assert_eq!(v.delete_backups().unwrap(), 5);
        assert!(store::list_backups(&path).unwrap().is_empty());
        assert!(UnlockedVault::open(&path, NEW, 0).is_ok());
    }

    #[test]
    fn a_failed_password_change_keeps_the_old_password_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        let mut v = UnlockedVault::create(&path, PW, kdf(), 0).unwrap();
        let recovery = v.create_recovery_key().unwrap();
        let ours = std::fs::read(&path).unwrap();
        std::fs::write(&path, b"changed by something else").unwrap();
        assert!(matches!(
            v.change_password("a new password", kdf()),
            Err(Error::Store(StoreError::ChangedOnDisk))
        ));
        std::fs::write(&path, ours).unwrap();
        add_login(&mut v, "still works");
        v.save().unwrap();
        assert!(UnlockedVault::open(&path, PW, 0).is_ok());
        assert!(UnlockedVault::open_with_recovery_key(&path, &recovery, 0).is_ok());
    }

    /// The fixed key in `tests/vectors/v1_recovery.vault`.
    const VECTOR_RECOVERY_KEY: &str =
        "AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4IB-CEQT-CQKR-MFYY-DENB-WHA5-DYPV-OMMV";

    fn recovery_vector_path() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/v1_recovery.vault")
    }

    #[test]
    fn reads_v1_recovery_vector() {
        let key = RecoveryKey::parse(VECTOR_RECOVERY_KEY).unwrap();
        let by_key =
            UnlockedVault::open_with_recovery_key(recovery_vector_path(), &key, 0).unwrap();
        let by_password = UnlockedVault::open(recovery_vector_path(), PW, 0).unwrap();
        assert_eq!(by_key.vault(), by_password.vault());
        assert_eq!(by_key.vault().summaries().len(), 1);
    }

    /// Writes the vector. Run once, by hand, and only for a new format
    /// version: `cargo test -p vault-core generate_v1_recovery_vector -- --ignored --nocapture`.
    #[test]
    #[ignore = "writes tests/vectors/v1_recovery.vault"]
    #[allow(clippy::print_stdout)] // prints the key for the README
    fn generate_v1_recovery_vector() {
        let path = recovery_vector_path();
        let _ = std::fs::remove_file(&path);
        let mut v = UnlockedVault::create(&path, PW, kdf(), 0).unwrap();
        add_login(&mut v, "Recovered");
        v.save().unwrap();
        let key = RecoveryKey::from_bytes(std::array::from_fn(|i| i as u8));
        v.set_recovery_key(&key).unwrap();
        println!("recovery key: {}", key.display().as_str());
    }

    #[test]
    fn export_copy_is_an_independent_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        let backup = dir.path().join("backup.vault");
        let mut v = UnlockedVault::create(&path, PW, kdf(), 0).unwrap();
        add_login(&mut v, "GitHub");
        let trashed = v
            .vault_mut()
            .add_entry(
                EntryContent::new("Old", EntryKind::Login(Login::default())),
                None,
                vec![],
                0,
            )
            .unwrap();
        v.vault_mut().trash_entry(trashed, 1).unwrap();
        v.save().unwrap();
        let recovery = v.create_recovery_key().unwrap();

        export_copy(v.vault(), &backup, "backup password", kdf(), false).unwrap();
        let copy = UnlockedVault::open(&backup, "backup password", 0).unwrap();
        assert_eq!(copy.vault(), v.vault(), "everything, Trash included");
        assert_ne!(copy.header().vault_id, v.header().vault_id);
        assert_ne!(copy.header().password_wrap, v.header().password_wrap);
        assert!(!copy.has_recovery_key());
        assert!(matches!(
            UnlockedVault::open(&backup, PW, 0),
            Err(Error::WrongPassword)
        ));
        assert!(matches!(
            UnlockedVault::open_with_recovery_key(&backup, &recovery, 0),
            Err(Error::NoRecoveryKey)
        ));
        // A copy of the vault key would open the backup; a fresh one doesn't.
        assert!(
            format::parse(&std::fs::read(&backup).unwrap())
                .unwrap()
                .open(&v.key)
                .is_err()
        );

        // Exporting over an existing file needs `overwrite`.
        assert!(matches!(
            export_copy(v.vault(), &backup, "again", kdf(), false),
            Err(Error::Store(StoreError::AlreadyExists))
        ));
        export_copy(v.vault(), &backup, "again", kdf(), true).unwrap();
        assert!(UnlockedVault::open(&backup, "again", 0).is_ok());
        assert!(
            store::list_backups(&backup).unwrap().is_empty(),
            "no rolling backups for exports"
        );
    }

    #[test]
    fn wrong_password_is_reported_as_such() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        UnlockedVault::create(&path, PW, kdf(), 0).unwrap();
        assert!(matches!(
            UnlockedVault::open(&path, "nope", 0),
            Err(Error::WrongPassword)
        ));
    }

    #[test]
    fn corruption_is_not_reported_as_wrong_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        UnlockedVault::create(&path, PW, kdf(), 0).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1; // payload tag
        std::fs::write(&path, bytes).unwrap();
        assert!(matches!(
            UnlockedVault::open(&path, PW, 0),
            Err(Error::Format(FormatError::Crypto(CryptoError::Decrypt)))
        ));
    }

    #[test]
    fn refuses_to_clobber_outside_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        let mut a = UnlockedVault::create(&path, PW, kdf(), 0).unwrap();
        let mut b = UnlockedVault::open(&path, PW, 0).unwrap();
        add_login(&mut b, "from b");
        b.save().unwrap();

        add_login(&mut a, "from a");
        assert!(matches!(
            a.save(),
            Err(Error::Store(StoreError::ChangedOnDisk))
        ));
        a.save_overwriting().unwrap();
        let reopened = UnlockedVault::open(&path, PW, 0).unwrap();
        assert_eq!(reopened.vault(), a.vault());
    }

    #[test]
    fn change_kdf_needs_the_password_and_keeps_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        let mut v = UnlockedVault::create(&path, PW, kdf(), 0).unwrap();
        add_login(&mut v, "kept");
        let recovery = v.create_recovery_key().unwrap();
        let secret = [42u8; 32];
        let wrap = v.quick_unlock_wrap(&secret).unwrap();
        let before = std::fs::read(&path).unwrap();
        let stronger = KdfParams::new(KdfParams::MIN_M_COST_KIB, 3, 1).unwrap();

        assert!(matches!(
            v.change_kdf("a typo", stronger),
            Err(Error::WrongPassword)
        ));
        assert!(!v.change_kdf(PW, kdf()).unwrap(), "already in use");
        assert_eq!(v.header().kdf, kdf());
        assert_eq!(std::fs::read(&path).unwrap(), before, "file untouched");

        assert!(v.change_kdf(PW, stronger).unwrap());
        let reopened = UnlockedVault::open(&path, PW, 0).unwrap();
        assert_eq!(reopened.header().kdf, stronger);
        assert_eq!(reopened.vault().summaries()[0].title, "kept");
        assert!(UnlockedVault::open_with_recovery_key(&path, &recovery, 0).is_ok());
        assert!(matches!(
            UnlockedVault::open_with_quick_unlock(&path, &secret, &wrap, 0),
            Err(Error::QuickUnlockRejected)
        ));
    }

    #[test]
    fn change_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        let mut v = UnlockedVault::create(&path, PW, kdf(), 0).unwrap();
        add_login(&mut v, "kept");
        assert!(v.change_password("new password", kdf()).unwrap().is_none());

        assert!(matches!(
            UnlockedVault::open(&path, PW, 0),
            Err(Error::WrongPassword)
        ));
        let reopened = UnlockedVault::open(&path, "new password", 0).unwrap();
        assert_eq!(reopened.vault().summaries()[0].title, "kept");
    }
}
