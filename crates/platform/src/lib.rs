//! OS integrations that need platform APIs (SPEC.md §5, "Auto-lock").
//!
//! [`watch`] reports when the user's session locks or the machine is about
//! to sleep, so the app can lock the vault first.

pub mod channel;
mod handles;
mod harden;
pub mod keystore;
#[cfg(target_os = "linux")]
mod linux;
mod locked;
mod private_file;
#[cfg(windows)]
pub mod registry;
#[cfg(windows)]
mod security;
#[cfg(windows)]
mod windows;

pub use handles::keep_files_from_children;
pub use harden::harden_process;
pub use locked::LockedBytes;
pub use private_file::create_private_file;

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
/// - Linux: listens to systemd-logind over D-Bus, and has it hold off sleep
///   until `on_event` returns. The returned future does the watching and
///   only finishes, with an error, if that fails; run it on a tokio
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
