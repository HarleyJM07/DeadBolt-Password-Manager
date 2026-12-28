//! A growing wait after wrong master passwords (SPEC.md §5 "Wrong-password
//! handling"). It only slows guessing through the app: someone with a copy
//! of the file can attack it offline, which Argon2 is there for.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{ApiError, ApiResult};

/// Free tries before any wait.
const FREE_FAILURES: u32 = 3;
const MAX_DELAY: Duration = Duration::from_secs(30);

/// Wait before the next try after `failures` wrong passwords in a row:
/// none for the first three tries, then 1 s before the fourth, 2 s, 4 s, …
/// up to 30 s.
pub fn delay_after(failures: u32) -> Duration {
    match failures.checked_sub(FREE_FAILURES) {
        None => Duration::ZERO,
        Some(n) => Duration::from_secs(1u64 << n.min(5)).min(MAX_DELAY),
    }
}

#[derive(Debug, Default)]
struct Failures {
    count: u32,
    next_try: Option<Instant>,
}

/// Failures are counted per vault file, so that opening another vault, whose
/// password is known, doesn't reset them.
#[derive(Debug, Default)]
pub struct PasswordThrottle {
    failures: Mutex<HashMap<PathBuf, Failures>>,
}

impl PasswordThrottle {
    /// Run one master-password attempt on the vault at `vault`: wait out the delay from earlier
    /// failures, run `attempt`, and record whether the password was wrong.
    /// Attempts run one at a time, so parallel calls can't skip the wait.
    /// Call from a blocking thread, without holding the state lock, or the
    /// vault couldn't be locked during the wait.
    pub fn attempt<T>(&self, vault: &Path, attempt: impl FnOnce() -> ApiResult<T>) -> ApiResult<T> {
        let vault = vault.canonicalize().unwrap_or_else(|_| vault.to_path_buf());
        let mut all = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(wait) = all
            .get(&vault)
            .and_then(|f| f.next_try)
            .and_then(|t| t.checked_duration_since(Instant::now()))
        {
            thread::sleep(wait);
        }
        let result = attempt();
        match &result {
            Err(ApiError::Vault(vault_core::Error::WrongPassword)) => {
                let failures = all.entry(vault).or_default();
                failures.count = failures.count.saturating_add(1);
                failures.next_try = Some(Instant::now() + delay_after(failures.count));
            }
            Ok(_) => {
                all.remove(&vault);
            }
            // Missing file, I/O and the like say nothing about the password.
            Err(_) => {}
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_grow_after_three_failures_and_cap() {
        let secs: Vec<u64> = (0..12).map(|n| delay_after(n).as_secs()).collect();
        assert_eq!(secs, [0, 0, 0, 1, 2, 4, 8, 16, 30, 30, 30, 30]);
        assert_eq!(delay_after(u32::MAX), MAX_DELAY);
    }

    #[test]
    fn waits_after_failures_and_resets_on_success() {
        let throttle = PasswordThrottle::default();
        let (vault, other) = (Path::new("a.vault"), Path::new("b.vault"));
        let wrong = || -> ApiResult<()> { Err(vault_core::Error::WrongPassword.into()) };
        for _ in 0..4 {
            assert!(throttle.attempt(vault, wrong).is_err());
        }
        // Another vault isn't affected, and doesn't reset the count.
        let started = Instant::now();
        throttle.attempt(other, || Ok(())).unwrap();
        assert!(started.elapsed() < Duration::from_millis(100));
        // Four failures: the next try waits 2 s.
        throttle.attempt(vault, || Ok(())).unwrap();
        assert!(started.elapsed() >= Duration::from_millis(1900));

        // Success reset it, and other errors don't count.
        for _ in 0..10 {
            let _ = throttle.attempt(vault, || -> ApiResult<()> { Err(ApiError::NoVault) });
        }
        let started = Instant::now();
        let _ = throttle.attempt(vault, wrong);
        assert!(started.elapsed() < Duration::from_millis(100));
    }
}
