//! OS integrations that need platform APIs (SPEC.md §5, "Auto-lock").
//!
//! [`watch`] reports when the user's session locks or the machine is about
//! to sleep, so the app can lock the vault first.

pub mod keystore;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

/// Something that should lock the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsEvent {
    /// The screen or session was locked.
    SessionLocked,
    /// The machine is about to suspend or hibernate.
    Suspending,
}

#[derive(Debug, thiserror::Error)]
#[error("OS lock/sleep notifications unavailable: {0}")]
pub struct PlatformError(String);

/// Watch for [`OsEvent`]s and call `on_event` for each.
///
/// - Linux: listens to systemd-logind over D-Bus. The returned future does
///   the watching and only finishes if that fails; run it on a tokio
///   runtime (zbus uses the ambient one).
/// - Windows: runs a hidden notification window on its own thread; the
///   future finishes once that thread has started.
/// - Elsewhere: not supported; returns an error.
pub async fn watch<F>(on_event: F) -> Result<(), PlatformError>
where
    F: Fn(OsEvent) + Send + Sync + 'static,
{
    #[cfg(target_os = "linux")]
    return linux::watch(on_event).await;
    #[cfg(windows)]
    return windows::watch(on_event);
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = on_event;
        Err(PlatformError("not supported on this OS".into()))
    }
}

/// Make this process harder to read from outside (SPEC.md §9). Call once at
/// startup in release builds.
///
/// Linux: marks the process non-dumpable, so a crash writes no core file
/// holding decrypted secrets and other processes of the same user can't
/// `ptrace` it or read `/proc/<pid>/mem` (root still can). Child processes
/// (the WebKit renderers) get their own setting when they `exec`.
///
/// Windows: nothing yet; see `docs/THREAT_MODEL.md`.
pub fn harden_process() -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod harden_tests {
    #[test]
    fn harden_process_clears_the_dumpable_flag() {
        // In a child process: the test runner itself should stay dumpable.
        if std::env::var_os("PLATFORM_HARDEN_CHILD").is_some() {
            super::harden_process().unwrap();
            assert_eq!(
                rustix::process::dumpable_behavior().unwrap(),
                rustix::process::DumpableBehavior::NotDumpable
            );
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "harden_tests::harden_process_clears_the_dumpable_flag",
                "--nocapture",
            ])
            .env("PLATFORM_HARDEN_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

/// The app awaits these futures inside Tauri commands and spawned tasks,
/// which require `Send`. This fails to compile if one stops being `Send`
/// (e.g. by holding a WinRT object across an `.await`), so the Windows
/// cross-check from Linux catches it, not just a native Windows build.
#[allow(dead_code)]
fn futures_are_send() {
    fn send<T: Send>(_: T) {}
    send(watch(|_| {}));
    send(keystore::available());
    send(keystore::create(""));
    send(keystore::get(""));
    send(keystore::delete(""));
}
