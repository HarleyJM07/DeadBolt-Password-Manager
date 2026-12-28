//! Rules for passwords that protect a vault file (SPEC.md §9). Anyone with
//! the file can guess offline without limit, so a weak password is only
//! accepted if the user says so. Checked here, not just in the UI.

use vault_core::secret::SecretString;

use crate::error::{ApiError, ApiResult};

/// Shortest password the app accepts, even if the user insists.
const MIN_CHARS: usize = 8;

/// Lowest zxcvbn score (0–4) accepted without asking: "safely unguessable".
const MIN_SCORE: u8 = 3;

/// zxcvbn's estimate of how hard `password` is to guess, 0–4.
pub fn score(password: &SecretString) -> u8 {
    // It would be an early guess for this app's vaults.
    zxcvbn::zxcvbn(password.expose(), &["deadbolt"])
        .score()
        .into()
}

/// Check a new password for a vault or backup. `accept_weak`: the user was
/// told it is easy to guess and wants it anyway.
pub fn check_new(password: &SecretString, accept_weak: bool) -> ApiResult<()> {
    if password.expose().chars().count() < MIN_CHARS {
        return Err(ApiError::Invalid(format!(
            "The password must be at least {MIN_CHARS} characters."
        )));
    }
    if !accept_weak && score(password) < MIN_SCORE {
        return Err(ApiError::WeakPassword);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(password: &str, accept_weak: bool) -> ApiResult<()> {
        check_new(&SecretString::new(password.into()), accept_weak)
    }

    #[test]
    fn weak_passwords_need_consent_and_short_ones_are_refused() {
        for weak in ["password", "Password123", "deadbolt1", "qwertyuiop"] {
            assert!(
                matches!(check(weak, false), Err(ApiError::WeakPassword)),
                "{weak}"
            );
            assert!(check(weak, true).is_ok(), "{weak}");
        }
        for short in ["", "a", "x9$Kq2!"] {
            assert!(matches!(check(short, true), Err(ApiError::Invalid(_))));
        }
        assert!(check("correct horse battery staple", false).is_ok());
        assert!(check("a different long password", false).is_ok());
    }
}
