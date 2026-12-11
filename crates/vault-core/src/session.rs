//! [`UnlockedVault`]: an open vault file. Ties together the header, the
//! vault key, the decrypted model and durable storage. This is the API the
//! app layer uses.

use std::path::{Path, PathBuf};

use crate::Error;
use crate::crypto::{self, CryptoError, KdfParams, SecretKey, WrapKind, WrappedKey};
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

    /// Change the master password and save. On failure, the old password
    /// stays in effect both in memory and on disk.
    pub fn change_password(&mut self, new_password: &str, kdf: KdfParams) -> Result<(), Error> {
        let mut header = self.header.clone();
        header.set_password(&self.key, new_password, kdf)?;
        self.write(&header, Some(self.fingerprint))?;
        self.header = header;
        Ok(())
    }

    fn write(&mut self, header: &VaultHeader, expected: Option<Fingerprint>) -> Result<(), Error> {
        let bytes = format::seal(header, &self.key, &self.vault.to_bytes()?)?;
        self.fingerprint = store::write(&self.path, &bytes, expected.as_ref(), self.backups)?;
        Ok(())
    }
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
    fn change_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.vault");
        let mut v = UnlockedVault::create(&path, PW, kdf(), 0).unwrap();
        add_login(&mut v, "kept");
        v.change_password("new password", kdf()).unwrap();

        assert!(matches!(
            UnlockedVault::open(&path, PW, 0),
            Err(Error::WrongPassword)
        ));
        let reopened = UnlockedVault::open(&path, "new password", 0).unwrap();
        assert_eq!(reopened.vault().summaries()[0].title, "kept");
    }
}
