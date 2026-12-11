//! On-disk vault file format, version 1. The byte layout is specified in
//! `docs/FORMAT.md`; keep the two in sync.
//!
//! - [`parse`] splits a file into a [`SealedVault`] without any crypto. Its
//!   header is **unauthenticated** until [`SealedVault::open`] succeeds.
//! - [`seal`] encrypts a plaintext payload under the vault key and produces
//!   the complete file bytes.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{
    self, CryptoError, KdfParams, NONCE_LEN, SALT_LEN, Salt, SecretKey, TAG_LEN, WRAPPED_KEY_LEN,
    WrapKind, WrappedKey,
};

/// File signature. Placeholder until the product is named (SPEC.md §11).
pub const MAGIC: [u8; 8] = *b"PWMVAULT";
pub const FORMAT_VERSION: u16 = 1;
/// Upper bound on the CBOR header, checked before it is decoded.
pub const MAX_HEADER_LEN: usize = 64 * 1024;
/// The padded plaintext is always a multiple of this many bytes.
pub const PADDING_BLOCK: usize = 4096;
pub const VAULT_ID_LEN: usize = 16;
const MAX_WRITER_LEN: usize = 128;

/// magic (8) + version (u16 LE) + header_len (u32 LE)
const PREFIX_LEN: usize = 8 + 2 + 4;
/// Length field at the start of the padded plaintext (u64 LE).
const LEN_FIELD: usize = 8;

const KDF_ALG: &str = "argon2id";
const WRITER: &str = concat!("vault-core/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FormatError {
    #[error("not a vault file")]
    BadMagic,
    #[error("unsupported vault format version {0}")]
    UnsupportedVersion(u16),
    #[error("vault file is truncated")]
    Truncated,
    #[error("vault header is too large")]
    HeaderTooLarge,
    #[error("invalid vault header: {0}")]
    InvalidHeader(&'static str),
    #[error("vault payload is corrupted")]
    CorruptPayload,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// The decoded, validated vault header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHeader {
    /// Random per-vault identifier, e.g. to bind quick-unlock data to a vault.
    pub vault_id: [u8; VAULT_ID_LEN],
    pub kdf: KdfParams,
    pub salt: Salt,
    /// The vault key wrapped under the password KEK. Always present.
    pub password_wrap: WrappedKey,
    /// The vault key wrapped under the recovery-key KEK, if one was created.
    pub recovery_wrap: Option<WrappedKey>,
    /// Unix seconds.
    pub created_at: u64,
    /// Software that last wrote the file, e.g. `vault-core/0.1.0`.
    pub writer: String,
}

impl VaultHeader {
    /// Start a new vault: generate its ID, salt and vault key, and wrap the
    /// key under `password`. Returns the header and the vault key.
    pub fn create(password: &str, kdf: KdfParams) -> Result<(Self, SecretKey), FormatError> {
        let vault_key = SecretKey::generate()?;
        let salt = Salt::generate()?;
        let kek = crypto::derive_password_kek(password, &salt, &kdf)?;
        let header = Self {
            vault_id: crypto::random_array()?,
            kdf,
            salt,
            password_wrap: crypto::wrap_key(&kek, &vault_key, WrapKind::Password)?,
            recovery_wrap: None,
            created_at: unix_now(),
            writer: WRITER.to_owned(),
        };
        Ok((header, vault_key))
    }

    /// Derive the password KEK and unwrap the vault key. A wrong password
    /// fails with `FormatError::Crypto(CryptoError::Decrypt)`.
    pub fn unlock_with_password(&self, password: &str) -> Result<SecretKey, FormatError> {
        let kek = crypto::derive_password_kek(password, &self.salt, &self.kdf)?;
        Ok(crypto::unwrap_key(
            &kek,
            &self.password_wrap,
            WrapKind::Password,
        )?)
    }

    /// Re-wrap the vault key under a new password, with a fresh salt. The
    /// payload does not need re-encrypting, but the file must be re-sealed.
    pub fn set_password(
        &mut self,
        vault_key: &SecretKey,
        new_password: &str,
        kdf: KdfParams,
    ) -> Result<(), FormatError> {
        let salt = Salt::generate()?;
        let kek = crypto::derive_password_kek(new_password, &salt, &kdf)?;
        self.password_wrap = crypto::wrap_key(&kek, vault_key, WrapKind::Password)?;
        self.salt = salt;
        self.kdf = kdf;
        Ok(())
    }
}

/// A parsed but still-encrypted vault file.
#[derive(Debug)]
pub struct SealedVault {
    header: VaultHeader,
    /// Every byte before the payload nonce: authenticated as AAD.
    aad: Vec<u8>,
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl SealedVault {
    /// The header. **Unauthenticated** until [`Self::open`] succeeds: use
    /// it only to unlock, never to make trust decisions.
    pub fn header(&self) -> &VaultHeader {
        &self.header
    }

    /// Decrypt and authenticate the payload (and, through the AAD, the
    /// header), returning the original plaintext.
    pub fn open(&self, vault_key: &SecretKey) -> Result<Zeroizing<Vec<u8>>, FormatError> {
        let mut padded = crypto::decrypt(vault_key, &self.nonce, &self.aad, &self.ciphertext)?;
        unpad(&mut padded)?;
        Ok(padded)
    }
}

/// Parse a vault file's structure. Does no cryptography; rejects anything
/// malformed before allocating based on untrusted lengths.
pub fn parse(bytes: &[u8]) -> Result<SealedVault, FormatError> {
    if bytes.get(..MAGIC.len()) != Some(&MAGIC[..]) {
        return Err(FormatError::BadMagic);
    }
    let prefix = bytes.get(..PREFIX_LEN).ok_or(FormatError::Truncated)?;
    let version = u16::from_le_bytes([prefix[8], prefix[9]]);
    if version != FORMAT_VERSION {
        return Err(FormatError::UnsupportedVersion(version));
    }
    let header_len = u32::from_le_bytes([prefix[10], prefix[11], prefix[12], prefix[13]]) as usize;
    if header_len > MAX_HEADER_LEN {
        return Err(FormatError::HeaderTooLarge);
    }

    let aad_len = PREFIX_LEN + header_len;
    let aad = bytes.get(..aad_len).ok_or(FormatError::Truncated)?;
    let rest = &bytes[aad_len..];
    if rest.len() < NONCE_LEN + TAG_LEN + PADDING_BLOCK {
        return Err(FormatError::Truncated);
    }
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    if (ciphertext.len() - TAG_LEN) % PADDING_BLOCK != 0 {
        return Err(FormatError::CorruptPayload);
    }

    Ok(SealedVault {
        header: decode_header(&aad[PREFIX_LEN..])?,
        aad: aad.to_vec(),
        nonce: nonce.try_into().map_err(|_| FormatError::Truncated)?,
        ciphertext: ciphertext.to_vec(),
    })
}

/// Encrypt `plaintext` under `vault_key` and produce the complete file.
/// Each call uses a fresh nonce.
pub fn seal(
    header: &VaultHeader,
    vault_key: &SecretKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, FormatError> {
    let header_bytes = encode_header(header)?;
    let header_len = u32::try_from(header_bytes.len())
        .ok()
        .filter(|&len| len as usize <= MAX_HEADER_LEN)
        .ok_or(FormatError::HeaderTooLarge)?;

    let mut aad = Vec::with_capacity(PREFIX_LEN + header_bytes.len());
    aad.extend_from_slice(&MAGIC);
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(&header_len.to_le_bytes());
    aad.extend_from_slice(&header_bytes);

    let padded = pad(plaintext);
    let (nonce, ciphertext) = crypto::encrypt(vault_key, &aad, &padded)?;

    let mut out = aad;
    out.reserve(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// `len (u64 LE) ‖ plaintext ‖ zeros`, rounded up to a multiple of
/// [`PADDING_BLOCK`] (always at least one block).
fn pad(plaintext: &[u8]) -> Zeroizing<Vec<u8>> {
    let total = (LEN_FIELD + plaintext.len()).div_ceil(PADDING_BLOCK) * PADDING_BLOCK;
    let mut padded = Zeroizing::new(Vec::with_capacity(total));
    padded.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
    padded.extend_from_slice(plaintext);
    padded.resize(total, 0);
    padded
}

/// Strip padding in place. The buffer was authenticated, so a failure here
/// means a writer bug rather than tampering; it is still checked strictly.
fn unpad(padded: &mut Zeroizing<Vec<u8>>) -> Result<(), FormatError> {
    let len_bytes: [u8; LEN_FIELD] = padded
        .get(..LEN_FIELD)
        .and_then(|b| b.try_into().ok())
        .ok_or(FormatError::CorruptPayload)?;
    let len = usize::try_from(u64::from_le_bytes(len_bytes))
        .ok()
        .filter(|&len| len <= padded.len() - LEN_FIELD)
        .ok_or(FormatError::CorruptPayload)?;
    if padded[LEN_FIELD + len..].iter().any(|&b| b != 0) {
        return Err(FormatError::CorruptPayload);
    }
    // In place, so no unwiped copy is made; Zeroizing wipes the spare capacity.
    padded.drain(..LEN_FIELD);
    padded.truncate(len);
    Ok(())
}

// ---- CBOR header ----------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireHeader {
    #[serde(with = "serde_bytes")]
    vault_id: [u8; VAULT_ID_LEN],
    kdf: WireKdf,
    wraps: Vec<WireWrap>,
    created_at: u64,
    writer: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireKdf {
    alg: String,
    m: u32,
    t: u32,
    p: u32,
    #[serde(with = "serde_bytes")]
    salt: [u8; SALT_LEN],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireWrap {
    kind: String,
    #[serde(with = "serde_bytes")]
    nonce: [u8; NONCE_LEN],
    #[serde(with = "serde_bytes")]
    ct: [u8; WRAPPED_KEY_LEN],
}

const WRAP_PASSWORD: &str = "password";
const WRAP_RECOVERY: &str = "recovery";

impl WireWrap {
    fn new(kind: &str, wrapped: &WrappedKey) -> Self {
        Self {
            kind: kind.to_owned(),
            nonce: wrapped.nonce,
            ct: wrapped.ciphertext,
        }
    }
}

fn encode_header(header: &VaultHeader) -> Result<Vec<u8>, FormatError> {
    let mut wraps = vec![WireWrap::new(WRAP_PASSWORD, &header.password_wrap)];
    if let Some(recovery) = &header.recovery_wrap {
        wraps.push(WireWrap::new(WRAP_RECOVERY, recovery));
    }
    let wire = WireHeader {
        vault_id: header.vault_id,
        kdf: WireKdf {
            alg: KDF_ALG.to_owned(),
            m: header.kdf.m_cost_kib(),
            t: header.kdf.t_cost(),
            p: header.kdf.p_cost(),
            salt: *header.salt.as_bytes(),
        },
        wraps,
        created_at: header.created_at,
        writer: header.writer.clone(),
    };
    let mut out = Vec::new();
    ciborium::into_writer(&wire, &mut out)
        .map_err(|_| FormatError::InvalidHeader("failed to encode"))?;
    Ok(out)
}

fn decode_header(bytes: &[u8]) -> Result<VaultHeader, FormatError> {
    let mut reader = bytes;
    let wire: WireHeader = ciborium::from_reader(&mut reader)
        .map_err(|_| FormatError::InvalidHeader("malformed CBOR"))?;
    if !reader.is_empty() {
        return Err(FormatError::InvalidHeader("trailing bytes after header"));
    }
    if wire.kdf.alg != KDF_ALG {
        return Err(FormatError::InvalidHeader("unsupported KDF"));
    }
    if wire.writer.len() > MAX_WRITER_LEN {
        return Err(FormatError::InvalidHeader("writer field too long"));
    }

    let mut password_wrap = None;
    let mut recovery_wrap = None;
    for wrap in wire.wraps {
        let slot = match wrap.kind.as_str() {
            WRAP_PASSWORD => &mut password_wrap,
            WRAP_RECOVERY => &mut recovery_wrap,
            _ => return Err(FormatError::InvalidHeader("unknown key wrap kind")),
        };
        if slot.is_some() {
            return Err(FormatError::InvalidHeader("duplicate key wrap"));
        }
        *slot = Some(WrappedKey {
            nonce: wrap.nonce,
            ciphertext: wrap.ct,
        });
    }

    Ok(VaultHeader {
        vault_id: wire.vault_id,
        kdf: KdfParams::new(wire.kdf.m, wire.kdf.t, wire.kdf.p)?,
        salt: Salt::from_bytes(wire.kdf.salt),
        password_wrap: password_wrap.ok_or(FormatError::InvalidHeader("missing password wrap"))?,
        recovery_wrap,
        created_at: wire.created_at,
        writer: wire.writer,
    })
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::*;

    const PASSWORD: &str = "correct horse battery staple";

    /// The lowest parameters `parse` accepts. Argon2 at 64 MiB is slow-ish,
    /// so the KDF runs once and the result is shared.
    fn min_params() -> KdfParams {
        KdfParams::new(KdfParams::MIN_M_COST_KIB, KdfParams::MIN_T_COST, 1).unwrap()
    }

    fn fixture() -> &'static (VaultHeader, [u8; crypto::KEY_LEN]) {
        static FIXTURE: OnceLock<(VaultHeader, [u8; crypto::KEY_LEN])> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let (header, vk) = VaultHeader::create(PASSWORD, min_params()).unwrap();
            (header, *vk.as_bytes())
        })
    }

    fn vault_key() -> SecretKey {
        let mut vk = SecretKey::zeroed();
        vk.as_mut_bytes().copy_from_slice(&fixture().1);
        vk
    }

    fn sealed(plaintext: &[u8]) -> Vec<u8> {
        seal(&fixture().0, &vault_key(), plaintext).unwrap()
    }

    #[test]
    fn seal_parse_open_round_trip() {
        let bytes = sealed(b"hello vault");
        let vault = parse(&bytes).unwrap();
        assert_eq!(vault.header(), &fixture().0);
        assert_eq!(vault.open(&vault_key()).unwrap().as_slice(), b"hello vault");
    }

    #[test]
    fn unlock_with_password_recovers_vault_key() {
        let vault = parse(&sealed(b"x")).unwrap();
        let vk = vault.header().unlock_with_password(PASSWORD).unwrap();
        assert_eq!(vault.open(&vk).unwrap().as_slice(), b"x");
    }

    #[test]
    fn wrong_password_fails() {
        let err = fixture().0.unlock_with_password("wrong").unwrap_err();
        assert_eq!(err, FormatError::Crypto(CryptoError::Decrypt));
    }

    #[test]
    fn set_password_rewraps_same_vault_key() {
        let mut header = fixture().0.clone();
        header
            .set_password(&vault_key(), "new password", min_params())
            .unwrap();
        assert_ne!(header.salt, fixture().0.salt);
        let vault = parse(&seal(&header, &vault_key(), b"data").unwrap()).unwrap();
        assert!(vault.header().unlock_with_password(PASSWORD).is_err());
        let vk = vault.header().unlock_with_password("new password").unwrap();
        assert_eq!(vault.open(&vk).unwrap().as_slice(), b"data");
    }

    #[test]
    fn recovery_wrap_round_trips_through_header() {
        let mut header = fixture().0.clone();
        let kek = SecretKey::generate().unwrap();
        header.recovery_wrap =
            Some(crypto::wrap_key(&kek, &vault_key(), WrapKind::Recovery).unwrap());
        let vault = parse(&seal(&header, &vault_key(), b"").unwrap()).unwrap();
        assert_eq!(vault.header(), &header);
    }

    #[test]
    fn payload_is_padded_to_block_multiples() {
        let overhead = |len: usize| sealed(&vec![0xAA; len]).len() - sealed(b"").len();
        assert_eq!(overhead(0), 0);
        assert_eq!(overhead(PADDING_BLOCK - LEN_FIELD), 0);
        assert_eq!(overhead(PADDING_BLOCK - LEN_FIELD + 1), PADDING_BLOCK);
        for len in [0, 1, 4088, 4089, 10_000] {
            let data = vec![0x5A; len];
            let vault = parse(&sealed(&data)).unwrap();
            assert_eq!(
                vault.open(&vault_key()).unwrap().as_slice(),
                data.as_slice()
            );
        }
    }

    #[test]
    fn each_seal_uses_a_fresh_nonce() {
        assert_ne!(sealed(b"same"), sealed(b"same"));
    }

    #[test]
    fn rejects_bad_magic_and_version() {
        let bytes = sealed(b"");
        assert_eq!(parse(b"").unwrap_err(), FormatError::BadMagic);
        assert_eq!(
            parse(b"NOTAVAULT-at-all").unwrap_err(),
            FormatError::BadMagic
        );
        let mut v2 = bytes.clone();
        v2[8] = 2;
        assert_eq!(parse(&v2).unwrap_err(), FormatError::UnsupportedVersion(2));
    }

    #[test]
    fn rejects_oversized_header_len() {
        let mut bytes = sealed(b"");
        bytes[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse(&bytes).unwrap_err(), FormatError::HeaderTooLarge);
    }

    #[test]
    fn every_truncation_is_rejected() {
        let bytes = sealed(b"payload");
        for len in 0..bytes.len() {
            assert!(parse(&bytes[..len]).is_err(), "truncated to {len}");
        }
    }

    #[test]
    fn every_byte_flip_is_rejected() {
        let bytes = sealed(b"payload");
        let vk = vault_key();
        for i in 0..bytes.len() {
            let mut tampered = bytes.clone();
            tampered[i] ^= 0x01;
            // Parsing may succeed (e.g. a flipped salt byte); opening must not.
            if let Ok(vault) = parse(&tampered) {
                assert!(vault.open(&vk).is_err(), "byte {i} flip went undetected");
            }
        }
    }

    #[test]
    fn rejects_header_with_trailing_bytes() {
        let mut header = encode_header(&fixture().0).unwrap();
        header.push(0);
        assert!(matches!(
            decode_header(&header),
            Err(FormatError::InvalidHeader(_))
        ));
    }

    #[test]
    fn rejects_kdf_params_out_of_bounds() {
        let mut header = fixture().0.clone();
        // Bypass KdfParams validation the way a crafted file would.
        let mut wire: WireHeader =
            ciborium::from_reader(&encode_header(&header).unwrap()[..]).unwrap();
        wire.kdf.m = u32::MAX;
        let mut bytes = Vec::new();
        ciborium::into_writer(&wire, &mut bytes).unwrap();
        assert!(matches!(
            decode_header(&bytes),
            Err(FormatError::Crypto(CryptoError::InvalidKdfParams(_)))
        ));
        header.writer = "x".repeat(MAX_WRITER_LEN + 1);
        assert!(decode_header(&encode_header(&header).unwrap()).is_err());
    }

    /// Checked-in v1 file: guards against accidental format changes. If this
    /// fails after an intentional change, bump FORMAT_VERSION and add a
    /// migration rather than regenerating the vector.
    #[test]
    fn reads_v1_test_vector() {
        let bytes = include_bytes!("../tests/vectors/v1_basic.vault");
        let vault = parse(bytes).unwrap();
        assert_eq!(vault.header().writer, "vault-core/0.1.0");
        let vk = vault.header().unlock_with_password(PASSWORD).unwrap();
        assert_eq!(vault.open(&vk).unwrap().as_slice(), VECTOR_PLAINTEXT);
    }

    const VECTOR_PLAINTEXT: &[u8] = b"vault-core format v1 test vector";

    /// Writes the test vector. Run once, deliberately:
    /// `cargo test -p vault-core generate_v1_test_vector -- --ignored`
    #[test]
    #[ignore = "regenerates a checked-in file"]
    fn generate_v1_test_vector() {
        let (header, vk) = VaultHeader::create(PASSWORD, min_params()).unwrap();
        let bytes = seal(&header, &vk, VECTOR_PLAINTEXT).unwrap();
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/v1_basic.vault");
        std::fs::write(path, bytes).unwrap();
    }
}
