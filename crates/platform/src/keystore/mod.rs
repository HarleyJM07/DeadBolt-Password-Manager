//! A per-vault secret held by the OS, for quick unlock (SPEC.md §5).
//!
//! - Linux: 32 random bytes stored in the Secret Service (GNOME Keyring,
//!   KWallet). Protected by the login session, not by biometrics.
//! - Windows: a Windows Hello key signs a fixed per-vault challenge; the
//!   signature (deterministic RSA PKCS#1 v1.5) is the secret. Each use
//!   asks for Hello verification.
//!
//! The secret alone doesn't open anything: the app derives a KEK from it
//! that unwraps a copy of the vault key kept in local app data.

#[cfg(windows)]
mod hello;
#[cfg(target_os = "linux")]
mod secret_service;

use zeroize::Zeroizing;

/// The secret. Callers must not keep it longer than needed.
pub type KeystoreSecret = Zeroizing<Vec<u8>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreKind {
    WindowsHello,
    SecretService,
}

#[derive(Debug, thiserror::Error)]
pub enum KeystoreError {
    /// This OS has no usable keystore (no Secret Service running, Windows
    /// Hello not set up, ...).
    #[error("{0}")]
    Unavailable(String),
    /// The keystore has no secret for this vault.
    #[error("no quick-unlock secret is stored for this vault")]
    NotFound,
    /// The user dismissed the OS prompt.
    #[error("cancelled")]
    Cancelled,
    #[error("{0}")]
    Failed(String),
}

/// What quick unlock would use on this machine, if anything.
pub async fn available() -> Option<KeystoreKind> {
    #[cfg(target_os = "linux")]
    return secret_service::available()
        .await
        .then_some(KeystoreKind::SecretService);
    #[cfg(windows)]
    return hello::available()
        .await
        .then_some(KeystoreKind::WindowsHello);
    #[allow(unreachable_code)]
    None
}

/// Create (or replace) the secret for `vault_id` and return it. May show an
/// OS prompt.
pub async fn create(vault_id: &str) -> Result<KeystoreSecret, KeystoreError> {
    #[cfg(target_os = "linux")]
    return secret_service::create(vault_id).await;
    #[cfg(windows)]
    return hello::create(vault_id).await;
    #[allow(unreachable_code)]
    {
        let _ = vault_id;
        Err(KeystoreError::Unavailable(
            "not supported on this OS".into(),
        ))
    }
}

/// Fetch the secret for `vault_id`. May show an OS prompt.
pub async fn get(vault_id: &str) -> Result<KeystoreSecret, KeystoreError> {
    #[cfg(target_os = "linux")]
    return secret_service::get(vault_id).await;
    #[cfg(windows)]
    return hello::get(vault_id).await;
    #[allow(unreachable_code)]
    {
        let _ = vault_id;
        Err(KeystoreError::Unavailable(
            "not supported on this OS".into(),
        ))
    }
}

/// Delete the secret for `vault_id`. Deleting one that doesn't exist is
/// not an error.
pub async fn delete(vault_id: &str) -> Result<(), KeystoreError> {
    #[cfg(target_os = "linux")]
    return secret_service::delete(vault_id).await;
    #[cfg(windows)]
    return hello::delete(vault_id).await;
    #[allow(unreachable_code)]
    {
        let _ = vault_id;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Uses the real OS keystore, so it's opt-in:
    /// `cargo test -p platform -- --ignored keystore`. Needs a running
    /// Secret Service (Linux) or Windows Hello (prompts).
    #[tokio::test]
    #[ignore = "uses the real OS keystore"]
    async fn keystore_round_trip() {
        let id = "0000test0000test0000test0000test";
        assert!(available().await.is_some(), "no keystore available");
        let _ = delete(id).await;
        assert!(matches!(get(id).await, Err(KeystoreError::NotFound)));

        let created = create(id).await.unwrap();
        assert!(created.len() >= 16);
        assert_eq!(get(id).await.unwrap(), created);

        // Re-creating replaces the secret.
        let replaced = create(id).await.unwrap();
        assert_eq!(get(id).await.unwrap(), replaced);
        if cfg!(target_os = "linux") {
            assert_ne!(replaced, created);
        }

        delete(id).await.unwrap();
        assert!(matches!(get(id).await, Err(KeystoreError::NotFound)));
        delete(id).await.unwrap(); // idempotent
    }
}
