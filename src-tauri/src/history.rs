//! Notices when a vault file was replaced with an older version of itself
//! (SPEC.md §7). Someone who can write to a synced folder can't read or
//! forge a vault, but can put back an earlier copy, undoing later changes
//! and even a password change.
//!
//! This computer remembers fingerprints of the versions it opened or saved.
//! They say nothing about the contents. A version it never saw can't be
//! told from a newer one, and is accepted.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use vault_core::UnlockedVault;
use vault_core::store::Fingerprint;

/// Versions remembered per vault file, a good deal more than there are
/// backups. About 70 bytes each.
const MAX_VERSIONS: usize = 500;

#[derive(Debug, Default)]
pub struct History {
    path: Option<PathBuf>,
    /// Fingerprints per vault file, in the order they were first seen here.
    by_vault: BTreeMap<String, Vec<String>>,
}

impl History {
    /// A missing or unreadable file starts empty, and so without warnings.
    pub fn load(path: Option<PathBuf>) -> Self {
        let by_vault = path
            .as_deref()
            .and_then(|p| fs::read(p).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self { path, by_vault }
    }

    /// Call when a vault was unlocked. Returns whether a later version of
    /// the file was seen before; if so, nothing is recorded, so that the
    /// next unlock says so again.
    pub fn opened(&mut self, vault: &UnlockedVault) -> io::Result<bool> {
        let version = vault.fingerprint().to_hex();
        let seen = self.by_vault.entry(key(vault)).or_default();
        if seen.last() == Some(&version) {
            return Ok(false);
        }
        if seen.contains(&version) {
            return Ok(true);
        }
        self.saved(vault)?;
        Ok(false)
    }

    /// Call when a new version was written.
    pub fn saved(&mut self, vault: &UnlockedVault) -> io::Result<()> {
        let seen = self.by_vault.entry(key(vault)).or_default();
        seen.push(vault.fingerprint().to_hex());
        let excess = seen.len().saturating_sub(MAX_VERSIONS);
        seen.drain(..excess);
        self.save()
    }

    /// The user wants to go on from the version that is open. Forget the
    /// later ones: going back to those would not be going back in time.
    pub fn accept(&mut self, vault: &UnlockedVault) -> io::Result<()> {
        let version = vault.fingerprint().to_hex();
        let seen = self.by_vault.entry(key(vault)).or_default();
        if let Some(i) = seen.iter().position(|v| *v == version) {
            seen.truncate(i + 1);
        }
        self.save()
    }

    fn save(&self) -> io::Result<()> {
        match &self.path {
            Some(path) => crate::private_file::write_json(path, &self.by_vault),
            None => Ok(()),
        }
    }
}

/// One history per vault and place: opening an old backup from its own
/// folder is no surprise. Hashed, so the file doesn't list vault locations.
fn key(vault: &UnlockedVault) -> String {
    let mut id = vault.header().vault_id.to_vec();
    id.extend_from_slice(Path::as_os_str(vault.path()).as_encoded_bytes());
    Fingerprint::of(&id).to_hex()
}

#[cfg(test)]
mod tests {
    use vault_core::crypto::KdfParams;

    use super::*;

    #[test]
    fn an_older_version_is_noticed_until_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.vault");
        let file = dir.path().join("history.json");
        let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
        let mut vault = UnlockedVault::create(&path, "pw", kdf, 0).unwrap();
        let open = || UnlockedVault::open(&path, "pw", 0).unwrap();
        let restart = || History::load(Some(file.clone()));

        let mut history = restart();
        assert!(!history.opened(&vault).unwrap(), "a new vault");
        let old = fs::read(&path).unwrap();
        vault.save().unwrap();
        history.saved(&vault).unwrap();
        let new = fs::read(&path).unwrap();
        assert!(!restart().opened(&open()).unwrap(), "the latest version");

        fs::write(&path, &old).unwrap();
        for _ in 0..2 {
            assert!(restart().opened(&open()).unwrap(), "put back");
        }
        // The same file elsewhere, such as a backup opened on purpose.
        let elsewhere = dir.path().join("copy.vault");
        fs::copy(&path, &elsewhere).unwrap();
        let copy = UnlockedVault::open(&elsewhere, "pw", 0).unwrap();
        assert!(!restart().opened(&copy).unwrap());

        let mut history = restart();
        history.accept(&open()).unwrap();
        assert!(!restart().opened(&open()).unwrap(), "accepted");
        fs::write(&path, &new).unwrap();
        assert!(!restart().opened(&open()).unwrap(), "newer than accepted");

        // Another computer's version, never seen here.
        open().save().unwrap();
        assert!(!restart().opened(&open()).unwrap());
        fs::write(&path, &new).unwrap();
        assert!(restart().opened(&open()).unwrap());
    }

    #[test]
    fn the_history_is_limited_and_survives_damage() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("history.json");
        fs::write(&file, b"{ not json").unwrap();
        let kdf = KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap();
        let vault = UnlockedVault::create(dir.path().join("v.vault"), "pw", kdf, 0).unwrap();
        let mut history = History::load(Some(file));
        assert!(!history.opened(&vault).unwrap());
        let old = vec!["old".to_owned(); MAX_VERSIONS];
        history.by_vault.insert(key(&vault), old);
        history.saved(&vault).unwrap();
        let seen = &history.by_vault[&key(&vault)];
        assert_eq!(seen.len(), MAX_VERSIONS);
        assert_eq!(seen.last(), Some(&vault.fingerprint().to_hex()));
    }
}
