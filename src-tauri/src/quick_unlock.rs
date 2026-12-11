//! Quick-unlock records (SPEC.md §5): for each enrolled vault, the vault
//! key wrapped under a KEK derived from a secret the OS keystore holds.
//! Kept in local (non-roaming) app data, separate from settings. Not
//! secret on their own: without the keystore secret they unwrap nothing.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vault_core::crypto::{NONCE_LEN, WRAPPED_KEY_LEN, WrappedKey};
use vault_core::format::VaultHeader;

use crate::error::{ApiError, ApiResult};

const DAY_SECS: u64 = 24 * 60 * 60;

/// Hex vault ID, the key for records and keystore items.
pub fn vault_id(header: &VaultHeader) -> String {
    hex(&header.vault_id)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    nonce: String,
    ciphertext: String,
    pub enrolled_at: u64,
    /// Quick unlock expires this many days after the last master-password
    /// unlock.
    pub last_password_unlock_at: u64,
}

impl Record {
    pub fn new(wrap: &WrappedKey, now: u64) -> Self {
        Self {
            nonce: hex(&wrap.nonce),
            ciphertext: hex(&wrap.ciphertext),
            enrolled_at: now,
            last_password_unlock_at: now,
        }
    }

    /// `None` if the stored data is malformed.
    pub fn wrap(&self) -> Option<WrappedKey> {
        Some(WrappedKey {
            nonce: unhex::<NONCE_LEN>(&self.nonce)?,
            ciphertext: unhex::<WRAPPED_KEY_LEN>(&self.ciphertext)?,
        })
    }

    pub fn expired(&self, now: u64, max_days: u64) -> bool {
        now.saturating_sub(self.last_password_unlock_at) > max_days * DAY_SECS
    }
}

#[derive(Debug, Default)]
pub struct Records {
    path: Option<PathBuf>,
    by_vault: BTreeMap<String, Record>,
}

impl Records {
    /// Missing or unreadable files start empty: worst case the user
    /// enrols again.
    pub fn load(path: Option<PathBuf>) -> Self {
        let by_vault = path
            .as_deref()
            .and_then(|p| fs::read(p).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self { path, by_vault }
    }

    pub fn get(&self, vault_id: &str) -> Option<&Record> {
        self.by_vault.get(vault_id)
    }

    pub fn insert(&mut self, vault_id: String, record: Record) -> ApiResult<()> {
        self.by_vault.insert(vault_id, record);
        self.save()
    }

    pub fn remove(&mut self, vault_id: &str) -> ApiResult<()> {
        if self.by_vault.remove(vault_id).is_some() {
            self.save()?;
        }
        Ok(())
    }

    pub fn password_unlocked(&mut self, vault_id: &str, now: u64) -> ApiResult<()> {
        match self.by_vault.get_mut(vault_id) {
            Some(record) => {
                record.last_password_unlock_at = now;
                self.save()
            }
            None => Ok(()),
        }
    }

    fn save(&self) -> ApiResult<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        write_atomic(path, &self.by_vault)
            .map_err(|e| ApiError::Internal(format!("Couldn't save quick-unlock data: {e}")))
    }
}

fn write_atomic(path: &Path, value: &impl Serialize) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let json = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json)?;
    fs::rename(&tmp, path)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap() -> WrappedKey {
        WrappedKey {
            nonce: [7; NONCE_LEN],
            ciphertext: [9; WRAPPED_KEY_LEN],
        }
    }

    #[test]
    fn records_round_trip_through_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/quick-unlock.json");
        let mut records = Records::load(Some(path.clone()));
        records
            .insert("abc".into(), Record::new(&wrap(), 100))
            .unwrap();
        records.password_unlocked("abc", 500).unwrap();

        let loaded = Records::load(Some(path.clone()));
        let record = loaded.get("abc").unwrap();
        assert_eq!(record.wrap(), Some(wrap()));
        assert_eq!(
            (record.enrolled_at, record.last_password_unlock_at),
            (100, 500)
        );

        let mut loaded = loaded;
        loaded.remove("abc").unwrap();
        assert!(Records::load(Some(path)).get("abc").is_none());
    }

    #[test]
    fn malformed_wrap_is_rejected() {
        let mut record = Record::new(&wrap(), 0);
        record.nonce.pop();
        assert_eq!(record.wrap(), None);
        let mut record = Record::new(&wrap(), 0);
        record.ciphertext.replace_range(0..2, "zz");
        assert_eq!(record.wrap(), None);
    }

    #[test]
    fn expiry() {
        let record = Record::new(&wrap(), 1_000);
        assert!(!record.expired(1_000 + 14 * DAY_SECS, 14));
        assert!(record.expired(1_000 + 14 * DAY_SECS + 1, 14));
        assert!(
            !record.expired(0, 14),
            "clock going backwards doesn't expire"
        );
    }
}
