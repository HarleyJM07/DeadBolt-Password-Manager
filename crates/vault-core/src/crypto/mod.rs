//! Cryptographic primitives for the vault (SPEC.md §4).
//!
//! - [`derive_password_kek`]: Argon2id over the NFC-normalized master password.
//! - [`derive_kek_from_secret`]: HKDF-SHA256 for high-entropy secrets (recovery
//!   key, quick-unlock secret).
//! - [`wrap_key`] / [`unwrap_key`]: protect the vault key under a KEK.
//! - [`encrypt`] / [`decrypt`]: XChaCha20-Poly1305 with random 192-bit nonces.
//!
//! Decryption failures are deliberately opaque: a wrong password, a wrong key,
//! and tampered data all produce [`CryptoError::Decrypt`].

mod aead;
mod kdf;
mod keys;
mod recovery;

pub use aead::{
    NONCE_LEN, TAG_LEN, WRAPPED_KEY_LEN, WrapKind, WrappedKey, decrypt, encrypt, unwrap_key,
    wrap_key,
};
pub use kdf::{KdfParams, SALT_LEN, Salt, derive_kek_from_secret, derive_password_kek};
pub use keys::{KEY_LEN, KeyMemory, KeyMemoryProvider, SecretKey, set_key_memory};
pub use recovery::{RECOVERY_KEY_CHARS, RecoveryKey, RecoveryKeyError};

/// Errors from cryptographic operations. Messages never contain secret data.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid KDF parameters: {0}")]
    InvalidKdfParams(&'static str),
    #[error("key derivation failed")]
    Kdf,
    #[error("the operating system's random number generator failed")]
    Rng,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed: wrong key or corrupted data")]
    Decrypt,
}

/// Fill a fixed-size array from the OS CSPRNG.
pub(crate) fn random_array<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| CryptoError::Rng)?;
    Ok(out)
}
