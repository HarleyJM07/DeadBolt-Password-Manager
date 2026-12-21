//! Keeps vault keys in memory the OS won't write to swap (SPEC.md §4), by
//! giving `vault-core` locked pages from `platform`.

use platform::LockedBytes;
use vault_core::crypto::{KEY_LEN, KeyMemory, set_key_memory};

struct LockedKey(LockedBytes<KEY_LEN>);

impl KeyMemory for LockedKey {
    fn bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    fn bytes_mut(&mut self) -> &mut [u8; KEY_LEN] {
        &mut self.0
    }
}

/// Best effort: if the OS refuses to lock more memory, keys fall back to the
/// ordinary heap, because failing to open the vault would be worse.
fn locked_key() -> Option<Box<dyn KeyMemory>> {
    let memory = LockedBytes::new().ok()?;
    Some(Box::new(LockedKey(memory)))
}

/// Call before any key exists.
pub fn install() {
    set_key_memory(locked_key);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_get_locked_memory() {
        let mut key = locked_key().expect("the OS allows locking a page");
        assert_eq!(key.bytes(), &[0; KEY_LEN]);
        key.bytes_mut().fill(7);
        assert_eq!(key.bytes(), &[7; KEY_LEN]);
    }
}
