//! Core vault logic: key derivation, encryption, the on-disk file format,
//! the entry data model, and durable storage.
//!
//! This crate must stay free of Tauri, UI, and OS-integration dependencies so
//! it can be unit-tested and fuzzed in isolation. See `SPEC.md` §3–§7.
//!
//! The app layer normally only needs [`UnlockedVault`].

pub mod crypto;
pub mod format;
pub mod import;
pub mod model;
pub mod secret;
pub mod session;
pub mod site;
pub mod store;

pub use session::UnlockedVault;

/// Top-level error for [`UnlockedVault`] operations.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("wrong password")]
    WrongPassword,
    /// The quick-unlock secret or wrap doesn't fit this vault any more
    /// (password changed, keystore item replaced). Re-enrol.
    #[error("quick unlock is no longer valid for this vault")]
    QuickUnlockRejected,
    #[error("wrong recovery key")]
    WrongRecoveryKey,
    #[error("this vault has no recovery key")]
    NoRecoveryKey,
    #[error("this vault already has a recovery key")]
    RecoveryKeyExists,
    #[error(transparent)]
    Format(#[from] format::FormatError),
    #[error(transparent)]
    Model(#[from] model::ModelError),
    #[error(transparent)]
    Store(#[from] store::StoreError),
}

/// Current time as Unix seconds (0 if the clock is before 1970).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
pub mod generator;
