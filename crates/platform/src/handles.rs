//! [`keep_files_from_children`]: stop programs this process starts from
//! inheriting its open files.

/// Mark every open file except stdin, stdout and stderr to close in programs
/// started from now on. Call before the app restarts itself.
///
/// An AppImage's helper process keeps the image mounted for as long as
/// anything holds a handle that it passes to the app. A restarted app would
/// inherit that handle, so after an update the old image's helper would stay
/// until the new version closed.
///
/// Linux only: elsewhere files aren't inherited unless asked for.
pub fn keep_files_from_children() -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{BorrowedFd, RawFd};

        use rustix::io::{Errno, FdFlags, fcntl_getfd, fcntl_setfd};

        // Collected first, so that the listing's own handle is closed again.
        let open: Vec<RawFd> = std::fs::read_dir("/proc/self/fd")?
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .filter(|&fd| fd > 2)
            .collect();
        for fd in open {
            // SAFETY: `fd` is not negative. If another thread closes it
            // meanwhile, the calls fail with EBADF; if its number is reused,
            // the new file gets the flag, which is what we want for any file.
            let fd = unsafe { BorrowedFd::borrow_raw(fd) };
            match fcntl_getfd(fd).and_then(|flags| fcntl_setfd(fd, flags | FdFlags::CLOEXEC)) {
                Ok(()) | Err(Errno::BADF) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::fs::File;
    use std::os::fd::AsRawFd;
    use std::process::Command;

    use rustix::io::{FdFlags, fcntl_setfd};

    /// Whether a program started now can see our file handle `fd`.
    fn child_has(fd: i32) -> bool {
        Command::new("test")
            .args(["-e", &format!("/proc/self/fd/{fd}")])
            .status()
            .unwrap()
            .success()
    }

    #[test]
    fn children_do_not_inherit_open_files() {
        let file = File::open("/").unwrap();
        // As the AppImage runtime does with its handle.
        fcntl_setfd(&file, FdFlags::empty()).unwrap();
        assert!(child_has(file.as_raw_fd()), "inherited before");
        super::keep_files_from_children().unwrap();
        assert!(!child_has(file.as_raw_fd()), "not after");
        assert!(child_has(0) && child_has(1) && child_has(2));
    }
}
