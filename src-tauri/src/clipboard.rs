//! Copying secrets (SPEC.md §7 "Clipboard").
//!
//! The value goes to the clipboard from Rust, never through the webview.
//! After a delay, and when the vault locks, the clipboard is cleared, but
//! only if it still holds what we put there, so something the user copied
//! since is left alone.
//!
//! One long-lived `arboard::Clipboard` is kept: on X11 and Wayland the
//! copying process must stay around to serve the contents.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use vault_core::secret::SecretString;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
#[error("Couldn't use the clipboard: {0}")]
pub struct ClipboardError(String);

impl From<arboard::Error> for ClipboardError {
    fn from(e: arboard::Error) -> Self {
        Self(e.to_string())
    }
}

#[derive(Default)]
struct Inner {
    /// Created on first use; there may be no clipboard (e.g. headless).
    clipboard: Option<arboard::Clipboard>,
    /// What we last copied, while it may still be on the clipboard.
    copied: Option<SecretString>,
    /// Bumped on every copy, so a stale clear timer does nothing.
    generation: u64,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default)]
pub struct SecretClipboard {
    inner: Arc<Mutex<Inner>>,
}

impl SecretClipboard {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Copy `value`, and clear it after `clear_after` unless it was replaced.
    /// `None` never clears automatically (it is still cleared on lock).
    pub fn copy(
        &self,
        value: &SecretString,
        clear_after: Option<Duration>,
    ) -> Result<(), ClipboardError> {
        let generation = {
            let mut inner = self.lock();
            if inner.clipboard.is_none() {
                inner.clipboard = Some(arboard::Clipboard::new()?);
            }
            let clipboard = inner.clipboard.as_mut().expect("just set");
            let set = clipboard.set();
            #[cfg(windows)]
            let set = arboard::SetExtWindows::exclude_from_monitoring(set);
            set.text(value.expose())?;
            inner.copied = Some(value.clone());
            inner.generation += 1;
            inner.generation
        };
        if let Some(delay) = clear_after {
            let this = self.clone();
            thread::spawn(move || {
                thread::sleep(delay);
                this.clear_if_ours(Some(generation));
            });
        }
        Ok(())
    }

    /// Copy a non-secret value (username, URL). Never auto-cleared.
    pub fn copy_plain(&self, value: &str) -> Result<(), ClipboardError> {
        let mut inner = self.lock();
        if inner.clipboard.is_none() {
            inner.clipboard = Some(arboard::Clipboard::new()?);
        }
        inner
            .clipboard
            .as_mut()
            .expect("just set")
            .set_text(value)?;
        inner.copied = None;
        inner.generation += 1;
        Ok(())
    }

    /// Clear the clipboard if it still holds our last secret. With
    /// `Some(generation)`, only if no newer copy happened since. Returns
    /// whether there was a secret to clear.
    pub fn clear_if_ours(&self, generation: Option<u64>) -> bool {
        let mut inner = self.lock();
        if generation.is_some_and(|g| g != inner.generation) {
            return false;
        }
        let Some(copied) = inner.copied.take() else {
            return false;
        };
        let Some(clipboard) = inner.clipboard.as_mut() else {
            return false;
        };
        let current = clipboard.get_text().map(Zeroizing::new);
        let ours = current.is_ok_and(|text| text.as_str() == copied.expose());
        if ours {
            wipe(clipboard);
        }
        ours
    }

    /// As [`Self::clear_if_ours`], when the process is about to end.
    pub fn clear_before_exit(&self) {
        // On Linux the empty value is served by this process (see `wipe`),
        // so stay long enough for a clipboard manager to fetch it.
        if self.clear_if_ours(None) && cfg!(target_os = "linux") {
            thread::sleep(Duration::from_millis(500));
        }
    }
}

/// Remove our secret from the clipboard.
///
/// On X11/Wayland, `clear()` only gives up ownership: a clipboard manager,
/// or the WSLg bridge to the Windows clipboard, keeps its copy and serves it
/// again. So instead we stay the owner and serve an empty string, which
/// those copies then pick up. (Writing "" and releasing right away doesn't
/// work: they never get to fetch the empty value.) On Windows, `clear()`
/// empties the system clipboard itself.
fn wipe(clipboard: &mut arboard::Clipboard) {
    #[cfg(target_os = "linux")]
    let _ = clipboard.set_text("");
    #[cfg(not(target_os = "linux"))]
    let _ = clipboard.clear();
}
