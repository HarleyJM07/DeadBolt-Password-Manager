//! The recovery key (SPEC.md §4): 256 random bits, shown to the user once
//! as 56 Base32 characters in groups of four, e.g. `ABCD-EFGH-…`.
//!
//! The 56 characters encode 35 bytes: the 32-byte key followed by a 3-byte
//! checksum (the first bytes of SHA-256 over a label and the key), which
//! catches typos before any decryption is attempted.

use std::fmt;

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::{CryptoError, KEY_LEN, SecretKey, derive_kek_from_secret};

/// RFC 4648 Base32 alphabet: no 0, 1, 8 or 9, so no O/0 or I/1 confusion.
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const CHECKSUM_LEN: usize = 3;
const ENCODED_BYTES: usize = KEY_LEN + CHECKSUM_LEN; // 35 = 7 blocks of 5
/// Characters in a recovery key, without separators.
pub const RECOVERY_KEY_CHARS: usize = ENCODED_BYTES * 8 / 5; // 56
const GROUP: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryKeyError {
    #[error("A recovery key has 56 letters and digits (14 groups of 4).")]
    Length,
    #[error("Recovery keys only use the letters A–Z and the digits 2–7.")]
    Character,
    #[error("That recovery key has a typo: its checksum doesn't match.")]
    Checksum,
}

/// Zeroized on drop; `Debug` is redacted.
pub struct RecoveryKey(SecretKey);

impl RecoveryKey {
    pub fn generate() -> Result<Self, CryptoError> {
        SecretKey::generate().map(Self)
    }

    /// Fixed key bytes, for test vectors only.
    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        let mut key = SecretKey::zeroed();
        key.as_mut_bytes().copy_from_slice(&bytes);
        Self(key)
    }

    /// The text to show the user: 14 groups of 4 joined by `-`.
    pub fn display(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new([0u8; ENCODED_BYTES]);
        bytes[..KEY_LEN].copy_from_slice(self.0.as_bytes());
        bytes[KEY_LEN..].copy_from_slice(&checksum(self.0.as_bytes()));

        let mut out = Zeroizing::new(String::with_capacity(RECOVERY_KEY_CHARS + 13));
        let (blocks, rest) = bytes.as_chunks::<5>();
        debug_assert!(rest.is_empty());
        for (i, block) in blocks.iter().enumerate() {
            let mut bits = Zeroizing::new(0u64);
            for &b in block {
                *bits = (*bits << 8) | u64::from(b);
            }
            for j in 0..8 {
                let n = i * 8 + j;
                if n > 0 && n % GROUP == 0 {
                    out.push('-');
                }
                let index = ((*bits >> (35 - 5 * j)) & 31) as usize;
                out.push(char::from(ALPHABET[index]));
            }
        }
        out
    }

    /// Parse what the user typed. Case, spaces and dashes don't matter,
    /// and 0, 1 and 8 are read as O, I and B.
    pub fn parse(input: &str) -> Result<Self, RecoveryKeyError> {
        let mut values = Zeroizing::new(Vec::with_capacity(RECOVERY_KEY_CHARS));
        for c in input.chars() {
            let c = match c.to_ascii_uppercase() {
                c if c.is_whitespace() || c == '-' => continue,
                '0' => 'O',
                '1' => 'I',
                '8' => 'B',
                c => c,
            };
            let value = match c {
                'A'..='Z' => c as u8 - b'A',
                '2'..='7' => c as u8 - b'2' + 26,
                _ => return Err(RecoveryKeyError::Character),
            };
            values.push(value);
        }
        if values.len() != RECOVERY_KEY_CHARS {
            return Err(RecoveryKeyError::Length);
        }

        let mut bytes = Zeroizing::new([0u8; ENCODED_BYTES]);
        let (chunks, rest) = values.as_chunks::<8>();
        debug_assert!(rest.is_empty());
        for (i, chunk) in chunks.iter().enumerate() {
            let mut bits = Zeroizing::new(0u64);
            for &v in chunk {
                *bits = (*bits << 5) | u64::from(v);
            }
            for j in 0..5 {
                bytes[i * 5 + j] = (*bits >> (32 - 8 * j)) as u8;
            }
        }
        let mut key = SecretKey::zeroed();
        key.as_mut_bytes().copy_from_slice(&bytes[..KEY_LEN]);
        if checksum(key.as_bytes()) != bytes[KEY_LEN..] {
            return Err(RecoveryKeyError::Checksum);
        }
        Ok(Self(key))
    }

    /// `KEK_rk = HKDF-SHA256(key, info = "pwm/v1/recovery" ‖ vault_id)`.
    pub(crate) fn derive_kek(&self, vault_id: &[u8]) -> Result<SecretKey, CryptoError> {
        let mut info = Vec::with_capacity(32);
        info.extend_from_slice(b"pwm/v1/recovery");
        info.extend_from_slice(vault_id);
        derive_kek_from_secret(self.0.as_bytes(), &info)
    }
}

fn checksum(key: &[u8; KEY_LEN]) -> [u8; CHECKSUM_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(b"pwm/v1/recovery-checksum");
    hasher.update(key);
    let mut digest = hasher.finalize();
    let out = [digest[0], digest[1], digest[2]];
    digest.as_mut_slice().zeroize();
    out
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_parses_back() {
        for _ in 0..50 {
            let key = RecoveryKey::generate().unwrap();
            let shown = key.display();
            assert_eq!(shown.len(), RECOVERY_KEY_CHARS + 13);
            assert_eq!(shown.split('-').count(), 14);
            assert!(shown.split('-').all(|g| g.len() == 4));
            let parsed = RecoveryKey::parse(&shown).unwrap();
            assert_eq!(parsed.0.as_bytes(), key.0.as_bytes());
        }
    }

    #[test]
    fn known_encoding() {
        // Pins the encoding: all-zero key bytes.
        let key = RecoveryKey::from_bytes([0; KEY_LEN]);
        let shown = key.display();
        assert!(shown.starts_with("AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-A"));
        assert_eq!(&*shown, &*RecoveryKey::parse(&shown).unwrap().display());
    }

    #[test]
    fn lenient_about_case_spacing_and_lookalikes() {
        let key = RecoveryKey::generate().unwrap();
        let shown = key.display();
        let messy = format!("  {}  ", shown.to_lowercase().replace('-', " "));
        assert!(RecoveryKey::parse(&messy).is_ok());
        let no_separators: String = shown.chars().filter(|&c| c != '-').collect();
        assert!(RecoveryKey::parse(&no_separators).is_ok());
        let lookalikes = shown.replace('O', "0").replace('I', "1").replace('B', "8");
        assert!(RecoveryKey::parse(&lookalikes).is_ok());
    }

    #[test]
    fn rejects_typos() {
        let shown = RecoveryKey::generate().unwrap().display();
        assert_eq!(
            RecoveryKey::parse(&shown[..shown.len() - 1]).unwrap_err(),
            RecoveryKeyError::Length
        );
        assert_eq!(
            RecoveryKey::parse(&format!("{}A", shown.as_str())).unwrap_err(),
            RecoveryKeyError::Length
        );
        assert_eq!(
            RecoveryKey::parse(&shown.replacen('-', "9", 1)).unwrap_err(),
            RecoveryKeyError::Character
        );

        // Change one character anywhere: the checksum catches it.
        let mut caught = 0;
        let positions: Vec<usize> = shown
            .char_indices()
            .filter(|(_, c)| *c != '-')
            .map(|(i, _)| i)
            .collect();
        for &i in &positions {
            let original = shown.as_bytes()[i];
            let replacement = if original == b'A' { "B" } else { "A" };
            let mut typo = shown.to_string();
            typo.replace_range(i..=i, replacement);
            if RecoveryKey::parse(&typo).unwrap_err() == RecoveryKeyError::Checksum {
                caught += 1;
            }
        }
        assert_eq!(caught, positions.len());
    }

    #[test]
    fn kek_depends_on_vault_id() {
        let key = RecoveryKey::from_bytes([5; KEY_LEN]);
        let a = key.derive_kek(&[1; 16]).unwrap();
        let b = key.derive_kek(&[2; 16]).unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn debug_is_redacted() {
        let key = RecoveryKey::generate().unwrap();
        assert_eq!(format!("{key:?}"), "RecoveryKey(<redacted>)");
    }
}
