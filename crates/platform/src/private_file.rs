//! [`create_private_file`]: a new file that other users can't read.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Create `path`, which must not exist, for writing by this user only.
///
/// Unix: mode 0600.
///
/// Windows: a file normally inherits the access list of its folder, which
/// outside the user's profile often lets every user read it. On a local
/// drive it gets its own list instead: this user, administrators and
/// SYSTEM. Network and removable drives keep the inherited list, since the
/// user may be known by another ID on the server or the next computer and
/// would be locked out. Best effort: some file systems have no access lists.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    #[cfg(windows)]
    if windows::on_fixed_drive(path)
        && let Ok(file) = windows::create_restricted(path)
    {
        return Ok(file);
    }
    options.open(path)
}

#[cfg(windows)]
mod windows {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Error};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    use windows_sys::Win32::Foundation::GENERIC_WRITE;
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SetKernelObjectSecurity,
    };
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumePathNameW, WRITE_DAC};

    use crate::security::{Descriptor, user_sid};

    /// `DRIVE_FIXED` from winbase.h.
    const DRIVE_FIXED: u32 = 3;

    /// Whether `path` is on a drive that stays with this computer.
    pub(super) fn on_fixed_drive(path: &Path) -> bool {
        let Ok(path) = std::path::absolute(path) else {
            return false;
        };
        let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // The root is never longer than the path, plus a final backslash.
        let mut root = vec![0u16; path.len() + 1];
        // SAFETY: `path` is NUL-terminated, and `root` is valid for the
        // length passed with it.
        let found =
            unsafe { GetVolumePathNameW(path.as_ptr(), root.as_mut_ptr(), root.len() as u32) };
        // SAFETY: on success, `root` holds a NUL-terminated string.
        found != 0 && unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_FIXED
    }

    pub(super) fn create_restricted(path: &Path) -> io::Result<File> {
        let sddl = access_list()?;
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .access_mode(GENERIC_WRITE | WRITE_DAC)
            // Nobody else can open it until it is closed, so not before the
            // access list is in place either.
            .share_mode(0)
            .open(path)?;
        // If refused (FAT has no access lists), the file is as good as the
        // one the caller would create instead.
        let _ = restrict(&file, &sddl);
        Ok(file)
    }

    /// Full access for this user, administrators and SYSTEM, and nothing
    /// inherited, in SDDL. Names the user rather than the file's owner,
    /// which is the administrators group if the app runs as administrator.
    fn access_list() -> io::Result<String> {
        Ok(format!(
            "D:P(A;;FA;;;{})(A;;FA;;;BA)(A;;FA;;;SY)",
            user_sid()?
        ))
    }

    fn restrict(file: &File, sddl: &str) -> io::Result<()> {
        let descriptor = Descriptor::parse(sddl)?;
        // SAFETY: `file` keeps its handle open during the call, and
        // `descriptor` is a valid security descriptor.
        let set = unsafe {
            SetKernelObjectSecurity(
                file.as_raw_handle(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor.as_ptr(),
            )
        };
        if set == 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    /// A folder of its own under the system's temporary folder.
    struct Dir(std::path::PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn never_reuses_a_file() {
        let dir = Dir::new("deadbolt-private-new");
        let path = dir.0.join("file");
        create_private_file(&path).unwrap().write_all(b"x").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"x");
        let again = create_private_file(&path).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"x");
    }

    #[cfg(unix)]
    #[test]
    fn only_the_user_can_read_it() {
        use std::os::unix::fs::PermissionsExt;

        let dir = Dir::new("deadbolt-private-mode");
        let file = create_private_file(&dir.0.join("file")).unwrap();
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[cfg(windows)]
    #[test]
    fn only_the_user_can_read_it() {
        let icacls = |path: &Path, args: &[&str]| {
            let out = std::process::Command::new("icacls")
                .arg(path)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let dir = Dir::new("deadbolt-private-acl");
        // Everyone may read what is in this folder.
        icacls(&dir.0, &["/grant", "*S-1-1-0:(OI)(CI)R"]);
        let path = dir.0.join("file");
        std::fs::write(&path, b"old").unwrap();
        assert!(icacls(&path, &[]).contains("(I)"), "inherits by default");

        // The way the vault is saved: the new file's list must survive.
        let new = dir.0.join("file.tmp");
        create_private_file(&new)
            .unwrap()
            .write_all(b"new")
            .unwrap();
        std::fs::rename(&new, &path).unwrap();
        let list = icacls(&path, &[]);
        assert!(!list.contains("(I)"), "{list}");
        assert_eq!(list.matches("(F)").count(), 3, "{list}");
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }
}
