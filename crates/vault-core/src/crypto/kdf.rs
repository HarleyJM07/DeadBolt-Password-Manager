use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Block, Version};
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
    /// 1 GiB: refuse headers that would exhaust memory. Twice the most
    /// that DeadBolt itself has ever chosen.
    pub const MAX_M_COST_KIB: u32 = 1024 * 1024;
    pub const MIN_T_COST: u32 = 2;
    pub const MAX_T_COST: u32 = 64;
    /// Bound on memory × passes, which is what the time depends on: the most
    /// that calibration can choose (512 MiB, 64 passes).
    const MAX_WORK_KIB: u64 = 512 * 1024 * 64;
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
        if u64::from(m_cost_kib) * u64::from(t_cost) > Self::MAX_WORK_KIB {
            return Err(CryptoError::InvalidKdfParams("total cost out of range"));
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

    /// Unlock time aimed for when a vault is created.
    pub const DEFAULT_TARGET: Duration = Duration::from_secs(1);
    /// Memory sizes calibration tries, smallest first. Capped well below
    /// [`Self::MAX_M_COST_KIB`] so the vault still opens on a machine with
    /// less memory; beyond this, calibration adds passes instead.
    const CALIBRATION_M_COSTS_KIB: [u32; 2] = [256 * 1024, 512 * 1024];

    /// Measure this machine and pick parameters that take about `target`
    /// per derivation. Runs Argon2 up to three times.
    ///
    /// Never returns less than [`Self::default`], even if that takes longer
    /// than `target`: attackers don't use the user's machine, so a slow or
    /// busy one must not produce a weaker vault.
    pub fn calibrate(target: Duration) -> Result<Self, CryptoError> {
        let salt = Salt::generate()?;
        Self::calibrate_with(target, |params| {
            let start = Instant::now();
            derive_password_kek("calibration", &salt, params)?;
            Ok(start.elapsed())
        })
    }

    /// Prefers memory over passes, since memory is what makes guessing on
    /// GPUs expensive. Each memory size is measured rather than scaled from
    /// a smaller one: time grows faster than memory once it outgrows the
    /// CPU caches.
    fn calibrate_with(
        target: Duration,
        mut measure: impl FnMut(&Self) -> Result<Duration, CryptoError>,
    ) -> Result<Self, CryptoError> {
        let mut best = Self::default();
        let mut best_took = None;
        for m_cost_kib in Self::CALIBRATION_M_COSTS_KIB {
            let base = Self {
                m_cost_kib,
                ..Self::default()
            };
            let took = measure(&base)?;
            if took > target {
                break;
            }
            best = base;
            best_took = Some(took);
            // Twice the memory takes at least twice as long.
            if took * 2 > target {
                break;
            }
        }
        let Some(base_took) = best_took else {
            return Ok(best); // already slower than the target
        };

        // Scaling passes with time falls short, because allocating the
        // memory is a fixed cost. So measure that estimate too, and draw a
        // line through both points. Float-to-int `as` saturates.
        let base_passes = best.t_cost;
        let in_bounds = |passes: f64| (passes as u32).clamp(base_passes, Self::MAX_T_COST);
        let (target, base_took) = (target.as_secs_f64(), base_took.as_secs_f64());
        best.t_cost = in_bounds(target / base_took * f64::from(base_passes));
        if best.t_cost > base_passes {
            let took = measure(&best)?.as_secs_f64();
            let per_pass = (took - base_took) / f64::from(best.t_cost - base_passes);
            // Not positive only if the timings are noise; keep the estimate.
            if per_pass > 0.0 {
                let passes = f64::from(base_passes) + (target - base_took) / per_pass;
                // Noise can also make passes look nearly free. The estimate
                // was measured, so at most doubling it keeps a bad reading
                // from producing a vault that takes far too long to open.
                best.t_cost = in_bounds(passes.min(f64::from(best.t_cost) * 2.0));
            }
        }
        Ok(best)
    }

    /// These parameters, raised to the default memory and passes if lower.
    /// For re-keying a vault without weakening it.
    #[must_use]
    pub fn at_least_default(self) -> Self {
        let default = Self::default();
        Self {
            m_cost_kib: self.m_cost_kib.max(default.m_cost_kib),
            t_cost: self.t_cost.max(default.t_cost),
            p_cost: self.p_cost,
        }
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

    // Argon2's working memory, which the password's key can be computed
    // from. Argon2 would allocate it by itself, but not wipe it.
    let mut blocks = Vec::new();
    blocks
        .try_reserve_exact(argon_params.block_count())
        .map_err(|_| CryptoError::Kdf)?;
    blocks.resize(argon_params.block_count(), Block::new());
    let mut memory = Zeroizing::new(blocks.into_boxed_slice());

    let mut kek = SecretKey::zeroed();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into_with_memory(
            normalized.as_bytes(),
            salt.as_bytes(),
            kek.as_mut_bytes(),
            &mut memory[..],
        )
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

    /// Calibrate against a made-up machine, given its time in ms for (MiB,
    /// passes); returns (MiB, passes, runs).
    fn calibrate(target_ms: u64, time_ms: impl Fn(u32, u32) -> u64) -> (u32, u32, u32) {
        let mut runs = 0;
        let params = KdfParams::calibrate_with(Duration::from_millis(target_ms), |p| {
            runs += 1;
            assert_eq!(p.p_cost, 4);
            Ok(Duration::from_millis(time_ms(
                p.m_cost_kib / 1024,
                p.t_cost,
            )))
        })
        .unwrap();
        assert_eq!(
            KdfParams::new(params.m_cost_kib, params.t_cost, params.p_cost),
            Ok(params),
            "the file format must accept the result"
        );
        assert_eq!(params.at_least_default(), params, "never below the default");
        (params.m_cost_kib / 1024, params.t_cost, runs)
    }

    #[test]
    fn calibration_prefers_memory_then_adds_passes() {
        // 100 ms per pass at 256 MiB, 200 ms at 512 MiB.
        let linear = |mib, t| u64::from(mib / 256 * t) * 100;
        assert_eq!(calibrate(1100, linear), (512, 5, 3));
        assert_eq!(calibrate(3100, linear), (512, 15, 3));
        assert_eq!(calibrate(700, linear), (512, 3, 2));
        // No room for 512 MiB, but for more passes.
        assert_eq!(calibrate(550, linear), (256, 5, 2));
        // 512 MiB turns out slower than the target: keep 256.
        let steep = |mib, t| u64::from(t) * if mib == 256 { 130 } else { 400 };
        assert_eq!(calibrate(1000, steep), (256, 7, 3));
    }

    #[test]
    fn calibration_allows_for_fixed_costs() {
        // 300 ms to allocate, then 100 ms per pass: scaling 600 ms at 3
        // passes would stop at 25 passes and 2.8 s.
        let fixed = |mib, t| {
            if mib == 256 {
                300
            } else {
                300 + u64::from(t) * 100
            }
        };
        assert_eq!(calibrate(5050, fixed), (512, 47, 3));
    }

    #[test]
    fn calibration_limits_the_damage_of_a_noisy_timing() {
        // The first 512 MiB run was held up, so more passes look free.
        let noisy = |mib, t| match (mib, t) {
            (256, _) => 300,
            (_, 3) => 900,
            _ => 910,
        };
        assert_eq!(calibrate(2000, noisy), (512, 12, 3));
    }

    #[test]
    fn calibration_never_goes_below_the_default() {
        assert_eq!(calibrate(1000, |_, _| 5000), (256, 3, 1));
        assert_eq!(calibrate(0, |_, _| 300), (256, 3, 1));
        // Passes that turn out far slower than the first run suggested.
        let slows_down = |_, t| if t == 3 { 600 } else { 60_000 };
        assert_eq!(calibrate(1000, slows_down), (256, 3, 2));
    }

    #[test]
    fn calibration_stays_in_bounds_on_a_fast_machine() {
        let max = KdfParams::MAX_T_COST;
        assert_eq!(calibrate(5000, |_, t| u64::from(t)), (512, max, 3));
        assert_eq!(calibrate(5000, |_, _| 0), (512, max, 3));
    }

    #[test]
    fn calibration_reports_kdf_errors() {
        let failed = KdfParams::calibrate_with(Duration::from_secs(1), |_| Err(CryptoError::Kdf));
        assert_eq!(failed, Err(CryptoError::Kdf));
    }

    #[test]
    fn at_least_default_only_raises() {
        let raised = |m_mib: u32, t, p| {
            let k = KdfParams::new(m_mib * 1024, t, p)
                .unwrap()
                .at_least_default();
            (k.m_cost_kib / 1024, k.t_cost, k.p_cost)
        };
        assert_eq!(raised(64, 2, 1), (256, 3, 1));
        assert_eq!(raised(512, 9, 4), (512, 9, 4));
        assert_eq!(raised(64, 10, 4), (256, 10, 4));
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
