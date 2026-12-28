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
            // A hint that KDE's and some other clipboard managers follow.
            #[cfg(target_os = "linux")]
            let set = arboard::SetExtLinux::exclude_from_history(set);
            set.text(value.expose())?;
            inner.copied = Some(value.clone());
            inner.generation += 1;
            inner.generation
        };
        if let Some(delay) = clear_after {
            let this = self.clone();
            thread::spawn(move || {
                thread::sleep(delay);
                this.clear(Some(generation));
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

    /// Clear the clipboard if it still holds our last secret, now or, if
    /// another program is using it, as soon as possible. With
    /// `Some(generation)`, only if no newer copy happened since.
    pub fn clear(&self, generation: Option<u64>) {
        let generation = generation.unwrap_or_else(|| self.lock().generation);
        if self.try_clear(generation) == Cleared::Busy {
            let this = self.clone();
            thread::spawn(move || this.retry_clear(generation, RETRIES));
        }
    }

    /// As [`Self::clear`], when the process is about to end.
    pub fn clear_before_exit(&self) {
        let generation = self.lock().generation;
        // On Linux the empty value is served by this process (see `wipe`),
        // so stay long enough for a clipboard manager to fetch it.
        if self.retry_clear(generation, EXIT_RETRIES) == Cleared::Yes && cfg!(target_os = "linux") {
            thread::sleep(Duration::from_millis(500));
        }
    }

    fn retry_clear(&self, generation: u64, tries: u32) -> Cleared {
        for _ in 0..tries {
            match self.try_clear(generation) {
                Cleared::Busy => thread::sleep(RETRY_INTERVAL),
                done => return done,
            }
        }
        Cleared::Busy
    }

    fn try_clear(&self, generation: u64) -> Cleared {
        let mut inner = self.lock();
        if generation != inner.generation {
            return Cleared::NotOurs;
        }
        let Inner {
            clipboard: Some(clipboard),
            copied: Some(copied),
            ..
        } = &mut *inner
        else {
            return Cleared::NotOurs;
        };
        let result = match holds(clipboard.get_text(), copied) {
            Some(true) if wipe(clipboard).is_ok() => Cleared::Yes,
            Some(false) => Cleared::NotOurs,
            Some(true) | None => Cleared::Busy,
        };
        // Kept while it may still be on the clipboard, for the next try.
        if result != Cleared::Busy {
            inner.copied = None;
        }
        result
    }
}

const RETRY_INTERVAL: Duration = Duration::from_millis(200);
/// For about 10 seconds; after that, the next lock tries again.
const RETRIES: u32 = 50;
const EXIT_RETRIES: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cleared {
    Yes,
    /// The clipboard doesn't hold our secret (any more).
    NotOurs,
    /// Couldn't look or couldn't clear: the secret may still be there.
    Busy,
}

/// Whether the clipboard, as just read, holds `copied`. `None` = unknown.
fn holds(current: Result<String, arboard::Error>, copied: &SecretString) -> Option<bool> {
    match current.map(Zeroizing::new) {
        Ok(text) => Some(text.as_str() == copied.expose()),
        // Empty, or an image: it was replaced.
        Err(arboard::Error::ContentNotAvailable) => Some(false),
        Err(_) => None,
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
fn wipe(clipboard: &mut arboard::Clipboard) -> Result<(), arboard::Error> {
    #[cfg(target_os = "linux")]
    return clipboard.set_text("");
    #[cfg(not(target_os = "linux"))]
    return clipboard.clear();
}

// The clipboard itself isn't tested: on a developer's machine it is the real one.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_busy_clipboard_is_not_taken_for_a_changed_one() {
        let secret = SecretString::new("s3cret".into());
        assert_eq!(holds(Ok("s3cret".into()), &secret), Some(true));
        assert_eq!(holds(Ok("other".into()), &secret), Some(false));
        let gone = Err(arboard::Error::ContentNotAvailable);
        assert_eq!(holds(gone, &secret), Some(false));
        let busy = Err(arboard::Error::ClipboardOccupied);
        assert_eq!(holds(busy, &secret), None);
    }

    #[test]
    fn nothing_copied_means_nothing_to_clear() {
        let clipboard = SecretClipboard::default();
        clipboard.clear(None);
        assert_eq!(clipboard.try_clear(0), Cleared::NotOurs);
        assert_eq!(clipboard.try_clear(1), Cleared::NotOurs, "stale timer");
    }
}
