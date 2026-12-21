use std::fmt;
use std::sync::OnceLock;

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::CryptoError;

/// Length in bytes of every symmetric key (vault key and KEKs).
pub const KEY_LEN: usize = 32;

/// Where a key's bytes live. The app can supply memory the OS won't write
/// to swap (see [`set_key_memory`]); this crate has no OS calls of its own.
pub trait KeyMemory: Send + Sync {
    fn bytes(&self) -> &[u8; KEY_LEN];
    fn bytes_mut(&mut self) -> &mut [u8; KEY_LEN];
}

/// Ordinary heap memory.
impl KeyMemory for [u8; KEY_LEN] {
    fn bytes(&self) -> &[u8; KEY_LEN] {
        self
    }

    fn bytes_mut(&mut self) -> &mut [u8; KEY_LEN] {
        self
    }
}

/// Returns zeroed memory for one key, or `None` if there is none to give.
pub type KeyMemoryProvider = fn() -> Option<Box<dyn KeyMemory>>;

static PROVIDER: OnceLock<KeyMemoryProvider> = OnceLock::new();

/// Choose where keys created from now on are stored. When the provider
/// returns `None`, or none is set, they go on the heap. Only the first call
/// counts; make it at startup.
pub fn set_key_memory(provider: KeyMemoryProvider) {
    let _ = PROVIDER.set(provider);
}

/// A 256-bit symmetric key. Zeroized on drop; never printed.
///
/// The bytes stay at one address for the key's whole life, so moving it
/// leaves no copies behind.
///
/// Deliberately not `Clone`: each copy of key material is one more thing to
/// track and wipe.
pub struct SecretKey(Box<dyn KeyMemory>);

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.bytes_mut().zeroize();
    }
}

impl ZeroizeOnDrop for SecretKey {}

impl SecretKey {
    /// Generate a fresh random key (e.g. the vault key at vault creation).
    pub fn generate() -> Result<Self, CryptoError> {
        let mut key = Self::zeroed();
        getrandom::fill(key.as_mut_bytes()).map_err(|_| CryptoError::Rng)?;
        Ok(key)
    }

    /// An all-zero key, to be filled in place so the bytes are never copied.
    pub(crate) fn zeroed() -> Self {
        let provided = PROVIDER.get().and_then(|provide| provide());
        Self(provided.unwrap_or_else(|| Box::new([0u8; KEY_LEN])))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        self.0.bytes()
    }

    pub(crate) fn as_mut_bytes(&mut self) -> &mut [u8; KEY_LEN] {
        self.0.bytes_mut()
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_differ() {
        let a = SecretKey::generate().unwrap();
        let b = SecretKey::generate().unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
        assert_ne!(a.as_bytes(), &[0u8; KEY_LEN]);
    }

    #[test]
    fn moving_a_key_does_not_copy_its_bytes() {
        let key = SecretKey::generate().unwrap();
        let address = key.as_bytes().as_ptr();
        let moved = Box::new(key);
        assert_eq!(moved.as_bytes().as_ptr(), address);
    }

    #[test]
    fn debug_is_redacted() {
        let key = SecretKey::generate().unwrap();
        assert_eq!(format!("{key:?}"), "SecretKey(<redacted>)");
    }
}
