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
        create_private_dir(dir)?;
    }
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path)?;
    // Other users could take the lock with read access alone, and so keep
    // DeadBolt from starting.
    make_private(path, 0o600);
    match file.try_lock() {
        Ok(()) => Ok(Some(InstanceLock(file))),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

/// The app's data folder, for this user only on Unix.
fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)?;
    make_private(dir, 0o700);
    Ok(())
}

/// For what is already there: up to version 0.5.0 it was open to other users,
/// and the web view can create the folder first. Best effort, since some file
/// systems have no permissions.
fn make_private(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn other_users_cant_reach_the_lock() {
        use std::os::unix::fs::PermissionsExt;
        let set = |p: &Path, mode| fs::set_permissions(p, fs::Permissions::from_mode(mode));
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let path = data.join("instance.lock");
        drop(acquire(&path).unwrap().expect("free"));
        assert_eq!((mode(&data), mode(&path)), (0o700, 0o600), "new");

        set(&data, 0o755).unwrap();
        set(&path, 0o644).unwrap();
        drop(acquire(&path).unwrap().expect("free"));
        assert_eq!((mode(&data), mode(&path)), (0o700, 0o600), "older");
    }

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
