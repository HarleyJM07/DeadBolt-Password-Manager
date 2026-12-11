//! One running copy of the app per user (SPEC.md §7 "Vault file safety"):
//! two copies would each hold their own unlocked session and quick-unlock
//! state. The vault itself is also protected by the changed-on-disk check,
//! so this is about not confusing the user, not the last line of defence.
//!
//! A lock file in local app data, held with `File::try_lock` (flock on
//! Unix, LockFileEx on Windows). The OS releases it when the process ends,
//! even after a crash, so there is no stale lock to clean up.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;

/// Held for the app's lifetime; dropping it releases the lock.
#[derive(Debug)]
pub struct InstanceLock(#[allow(dead_code)] File);

/// `Ok(None)` if another copy holds the lock.
pub fn acquire(path: &Path) -> io::Result<Option<InstanceLock>> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(InstanceLock(file))),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_holder_is_refused_until_the_first_lets_go() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data/instance.lock");
        let first = acquire(&path).unwrap().expect("free");
        assert!(acquire(&path).unwrap().is_none(), "already held");
        drop(first);
        assert!(acquire(&path).unwrap().is_some(), "released");
    }
}
