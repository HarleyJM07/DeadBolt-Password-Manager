//! [`UnlockedVault`]: an open vault file. Ties together the header, the
//! vault key, the decrypted model and durable storage. This is the API the
//! app layer uses.

use std::path::{Path, PathBuf};

use crate::Error;
use crate::crypto::{CryptoError, KdfParams, SecretKey};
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
        let path = path.into();
        let (bytes, fingerprint) = store::read(&path)?;
        let sealed = format::parse(&bytes)?;
        let key = match sealed.header().unlock_with_password(password) {
            Err(FormatError::Crypto(CryptoError::Decrypt)) => return Err(Error::WrongPassword),
            other => other?,
        };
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
