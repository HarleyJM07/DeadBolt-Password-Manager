use argon2::{Algorithm, Argon2, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use super::{CryptoError, KEY_LEN, SecretKey, random_array};

/// Length in bytes of the Argon2id salt.
pub const SALT_LEN: usize = 16;

/// Argon2id salt. Not secret; stored in the vault header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Salt([u8; SALT_LEN]);

impl Salt {
    pub fn generate() -> Result<Self, CryptoError> {
        random_array().map(Self)
    }

    pub fn from_bytes(bytes: [u8; SALT_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; SALT_LEN] {
        &self.0
    }
}

/// Validated Argon2id cost parameters.
///
/// The bounds apply to parameters read from a vault header too, so a crafted
/// file cannot make the app allocate unbounded memory or spin forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl KdfParams {
    /// 64 MiB: the floor from SPEC.md §4.
    pub const MIN_M_COST_KIB: u32 = 64 * 1024;
    /// 2 GiB: refuse headers that would exhaust memory.
    pub const MAX_M_COST_KIB: u32 = 2 * 1024 * 1024;
    pub const MIN_T_COST: u32 = 2;
    pub const MAX_T_COST: u32 = 64;
    pub const MIN_P_COST: u32 = 1;
    pub const MAX_P_COST: u32 = 16;

    pub fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, CryptoError> {
        if !(Self::MIN_M_COST_KIB..=Self::MAX_M_COST_KIB).contains(&m_cost_kib) {
            return Err(CryptoError::InvalidKdfParams("memory cost out of range"));
        }
        if !(Self::MIN_T_COST..=Self::MAX_T_COST).contains(&t_cost) {
            return Err(CryptoError::InvalidKdfParams("time cost out of range"));
        }
        if !(Self::MIN_P_COST..=Self::MAX_P_COST).contains(&p_cost) {
            return Err(CryptoError::InvalidKdfParams("parallelism out of range"));
        }
        Ok(Self {
            m_cost_kib,
            t_cost,
            p_cost,
        })
    }

    pub fn m_cost_kib(&self) -> u32 {
        self.m_cost_kib
    }

    pub fn t_cost(&self) -> u32 {
        self.t_cost
    }

    pub fn p_cost(&self) -> u32 {
        self.p_cost
    }

    /// Tiny parameters that bypass validation, so tests run in milliseconds.
    #[cfg(test)]
    pub(crate) const fn insecure_for_tests() -> Self {
        Self {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

impl Default for KdfParams {
    /// m = 256 MiB, t = 3, p = 4 (SPEC.md §4).
    fn default() -> Self {
        Self {
            m_cost_kib: 256 * 1024,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

/// Derive the password KEK: Argon2id(NFC(password), salt, params) → 32 bytes.
///
/// The password is NFC-normalized first so the same password typed on
/// different platforms or keyboard layouts derives the same key.
pub fn derive_password_kek(
    password: &str,
    salt: &Salt,
    params: &KdfParams,
) -> Result<SecretKey, CryptoError> {
    // NFC output is at most 3x the input length in bytes; pre-sizing avoids
    // reallocations that would leave unwiped copies of the password behind.
    let mut normalized = Zeroizing::new(String::with_capacity(password.len() * 3));
    normalized.extend(password.nfc());

    let argon_params = argon2::Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|_| CryptoError::InvalidKdfParams("rejected by argon2"))?;

    let mut kek = SecretKey::zeroed();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into(normalized.as_bytes(), salt.as_bytes(), kek.as_mut_bytes())
        .map_err(|_| CryptoError::Kdf)?;
    Ok(kek)
}

/// Derive a KEK from a high-entropy secret with HKDF-SHA256 (no salt).
///
/// Only for secrets with at least 128 bits of entropy (recovery key,
/// quick-unlock secret): it does no password stretching. `info` gives
/// domain separation and must be unique per use.
pub fn derive_kek_from_secret(secret: &[u8], info: &[u8]) -> Result<SecretKey, CryptoError> {
    let mut kek = SecretKey::zeroed();
    Hkdf::<Sha256>::new(None, secret)
        .expand(info, kek.as_mut_bytes())
        .map_err(|_| CryptoError::Kdf)?;
    Ok(kek)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SALT: Salt = Salt([7u8; SALT_LEN]);

    fn kek(password: &str, salt: &Salt) -> [u8; KEY_LEN] {
        *derive_password_kek(password, salt, &KdfParams::insecure_for_tests())
            .unwrap()
            .as_bytes()
    }

    #[test]
    fn password_kek_is_deterministic() {
        assert_eq!(kek("hunter2", &TEST_SALT), kek("hunter2", &TEST_SALT));
    }

    #[test]
    fn password_kek_depends_on_password_and_salt() {
        let base = kek("hunter2", &TEST_SALT);
        assert_ne!(base, kek("hunter3", &TEST_SALT));
        assert_ne!(base, kek("hunter2", &Salt([8u8; SALT_LEN])));
    }

    #[test]
    fn password_kek_depends_on_params() {
        let a = derive_password_kek("pw", &TEST_SALT, &KdfParams::insecure_for_tests()).unwrap();
        let other = KdfParams {
            t_cost: 2,
            ..KdfParams::insecure_for_tests()
        };
        let b = derive_password_kek("pw", &TEST_SALT, &other).unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn password_is_nfc_normalized() {
        let composed = "caf\u{e9}"; // é as one code point
        let decomposed = "cafe\u{301}"; // e + combining acute accent
        assert_ne!(composed, decomposed);
        assert_eq!(kek(composed, &TEST_SALT), kek(decomposed, &TEST_SALT));
    }

    #[test]
    fn default_params_are_valid() {
        let d = KdfParams::default();
        assert_eq!(
            KdfParams::new(d.m_cost_kib(), d.t_cost(), d.p_cost()),
            Ok(d)
        );
    }

    #[test]
    fn params_out_of_range_are_rejected() {
        let min_m = KdfParams::MIN_M_COST_KIB;
        assert!(KdfParams::new(min_m - 1, 3, 4).is_err());
        assert!(KdfParams::new(KdfParams::MAX_M_COST_KIB + 1, 3, 4).is_err());
        assert!(KdfParams::new(min_m, 1, 4).is_err());
        assert!(KdfParams::new(min_m, KdfParams::MAX_T_COST + 1, 4).is_err());
        assert!(KdfParams::new(min_m, 3, 0).is_err());
        assert!(KdfParams::new(min_m, 3, KdfParams::MAX_P_COST + 1).is_err());
        assert!(KdfParams::new(min_m, 2, 1).is_ok());
    }

    /// RFC 5869 test case 3 (no salt, no info), first 32 bytes of the OKM.
    #[test]
    fn hkdf_matches_rfc5869_vector() {
        let okm = derive_kek_from_secret(&[0x0b; 22], b"").unwrap();
        let expected: [u8; 32] = [
            0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f, 0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c,
            0x5a, 0x31, 0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e, 0xc3, 0x45, 0x4e, 0x5f,
            0x3c, 0x73, 0x8d, 0x2d,
        ];
        assert_eq!(okm.as_bytes(), &expected);
    }

    #[test]
    fn hkdf_info_separates_domains() {
        let a = derive_kek_from_secret(&[1u8; 32], b"recovery").unwrap();
        let b = derive_kek_from_secret(&[1u8; 32], b"quick-unlock").unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
    }
}
