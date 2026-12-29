//! The browsers that may ask for logins (SPEC.md §12, "Consent"). Each got a
//! random token once, when the user agreed; only its hash is kept here, in
//! local app data. Also remembers which logins the user has let out since
//! DeadBolt started, in memory only.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use vault_core::model::EntryId;
use vault_core::secret::SecretString;
use zeroize::Zeroizing;

use crate::error::{ApiError, ApiResult};
use crate::private_file::write_json;
use crate::quick_unlock::hex;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    id: Uuid,
    /// As it called itself. Only to show.
    name: String,
    token_sha256: String,
    connected_at: u64,
}

/// A connected browser, for Settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserView {
    pub id: Uuid,
    pub name: String,
    pub connected_at: u64,
}

#[derive(Debug, Default)]
pub struct Browsers {
    path: Option<PathBuf>,
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    records: Vec<Record>,
    allowed: HashSet<EntryId>,
}

impl Browsers {
    /// Missing or unreadable files start empty: worst case the user connects
    /// the browser again.
    pub fn load(path: Option<PathBuf>) -> Self {
        let records = path
            .as_deref()
            .and_then(|p| fs::read(p).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let inner = Mutex::new(Inner {
            records,
            allowed: HashSet::new(),
        });
        Self { path, inner }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn list(&self) -> Vec<BrowserView> {
        let view = |r: &Record| BrowserView {
            id: r.id,
            name: r.name.clone(),
            connected_at: r.connected_at,
        };
        self.lock().records.iter().map(view).collect()
    }

    /// Connect a browser. Returns its ID and the token to give it.
    pub fn connect(&self, name: String, now: u64) -> ApiResult<(Uuid, SecretString)> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *bytes)
            .map_err(|_| ApiError::Internal("No random numbers available".into()))?;
        let token = SecretString::new(hex(&*bytes));
        let id = Uuid::new_v4();
        let record = Record {
            id,
            name,
            token_sha256: hash(&token),
            connected_at: now,
        };
        self.change(|records| records.push(record))?;
        Ok((id, token))
    }

    /// Whose token this is.
    pub fn find(&self, token: &SecretString) -> Option<Uuid> {
        // Comparing hashes: how long it takes says nothing about a token.
        let hash = hash(token);
        let inner = self.lock();
        let record = inner.records.iter().find(|r| r.token_sha256 == hash)?;
        Some(record.id)
    }

    pub fn is_connected(&self, id: Uuid) -> bool {
        self.lock().records.iter().any(|r| r.id == id)
    }

    /// Disconnect one browser. Every login has to be allowed again, since
    /// it isn't known which browser used it.
    pub fn disconnect(&self, id: Uuid) -> ApiResult<()> {
        self.lock().allowed.clear();
        self.change(|records| records.retain(|r| r.id != id))
    }

    pub fn disconnect_all(&self) -> ApiResult<()> {
        self.lock().allowed.clear();
        self.change(Vec::clear)
    }

    /// The user agreed to fill this login, until DeadBolt ends.
    pub fn allow(&self, login: EntryId) {
        self.lock().allowed.insert(login);
    }

    pub fn is_allowed(&self, login: EntryId) -> bool {
        self.lock().allowed.contains(&login)
    }

    /// Change the list and save it. What was removed stays removed in this
    /// run even if saving fails; what was added doesn't count then.
    fn change(&self, f: impl FnOnce(&mut Vec<Record>)) -> ApiResult<()> {
        let mut inner = self.lock();
        let before = inner.records.clone();
        f(&mut inner.records);
        let result = match &self.path {
            Some(path) => write_json(path, &inner.records),
            None => io::Result::Ok(()),
        };
        result.map_err(|e| {
            inner.records.retain(|r| before.contains(r));
            ApiError::Internal(format!("Couldn't save the connected browsers: {e}"))
        })
    }
}

fn hash(token: &SecretString) -> String {
    hex(&Sha256::digest(token.expose()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_works_until_its_browser_is_disconnected_and_is_never_stored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("browsers.json");
        let browsers = Browsers::load(Some(path.clone()));
        let (chrome, chrome_token) = browsers.connect("Chrome".into(), 5).unwrap();
        let (chromium, chromium_token) = browsers.connect("Chromium".into(), 6).unwrap();
        assert_eq!(chrome_token.expose().len(), 64);
        assert_ne!(chrome_token, chromium_token);
        let stored = fs::read_to_string(&path).unwrap();
        assert!(!stored.contains(chrome_token.expose()));

        let browsers = Browsers::load(Some(path.clone()));
        assert_eq!(browsers.find(&chrome_token), Some(chrome));
        assert_eq!(browsers.find(&"".into()), None);
        let stored_hash = hash(&chrome_token).as_str().into();
        assert_eq!(browsers.find(&stored_hash), None, "the hash is no token");

        let login = Uuid::new_v4();
        browsers.allow(login);
        browsers.disconnect(chrome).unwrap();
        assert!(!browsers.is_allowed(login));
        assert!(!browsers.is_connected(chrome) && browsers.is_connected(chromium));
        let browsers = Browsers::load(Some(path.clone()));
        assert_eq!(browsers.find(&chrome_token), None);
        assert_eq!(browsers.find(&chromium_token), Some(chromium));
        browsers.disconnect_all().unwrap();
        assert!(Browsers::load(Some(path)).list().is_empty());
    }

    #[test]
    fn if_saving_fails_nobody_is_connected_and_a_removal_still_counts() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("sub");
        let browsers = Browsers::load(Some(folder.join("browsers.json")));
        let (id, _) = browsers.connect("Chrome".into(), 5).unwrap();
        fs::remove_dir_all(&folder).unwrap();
        fs::write(&folder, "in the way").unwrap();
        assert!(browsers.connect("Chromium".into(), 6).is_err());
        assert_eq!(browsers.list().len(), 1);
        assert!(browsers.disconnect(id).is_err());
        assert!(!browsers.is_connected(id));
    }
}
