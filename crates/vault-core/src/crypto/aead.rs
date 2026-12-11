use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

use super::{CryptoError, KEY_LEN, SecretKey, random_array};

/// XChaCha20-Poly1305 nonce length: 192 bits, safe to generate at random.
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;
/// Length of a wrapped (encrypted) 256-bit key: key + tag.
pub const WRAPPED_KEY_LEN: usize = KEY_LEN + TAG_LEN;

/// Builds the cipher from a borrowed slice, so no unwiped copy of the key is
/// made here; the cipher wipes its own copy on drop (`zeroize` feature).
fn cipher(key: &SecretKey) -> Result<XChaCha20Poly1305, CryptoError> {
    XChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| CryptoError::Encrypt)
}

/// Encrypt `plaintext` under `key`, authenticating `aad` alongside it.
///
/// Returns the fresh random nonce and the ciphertext (with the tag appended).
pub fn encrypt(
    key: &SecretKey,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>), CryptoError> {
    let nonce: [u8; NONCE_LEN] = random_array()?;
    let ciphertext = cipher(key)?
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;
    Ok((nonce, ciphertext))
}

/// Decrypt and authenticate. Fails with [`CryptoError::Decrypt`] on a wrong
/// key, wrong AAD, or any modification of the nonce or ciphertext.
pub fn decrypt(
    key: &SecretKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    cipher(key)?
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Decrypt)
}

/// What a wrapped copy of the vault key is protected by. Each kind uses its
/// own AAD, so a wrap made for one purpose can't be passed off as another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapKind {
    Password,
    Recovery,
    QuickUnlock,
}

impl WrapKind {
    fn aad(self) -> &'static [u8] {
        match self {
            Self::Password => b"pwm/v1/wrap/password",
            Self::Recovery => b"pwm/v1/wrap/recovery",
            Self::QuickUnlock => b"pwm/v1/wrap/quick-unlock",
        }
    }
}

/// A key encrypted under a KEK. Not secret on its own; stored in the header
/// (or, for quick unlock, in local app data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKey {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: [u8; WRAPPED_KEY_LEN],
}

/// Encrypt `key` under `kek`.
pub fn wrap_key(
    kek: &SecretKey,
    key: &SecretKey,
    kind: WrapKind,
) -> Result<WrappedKey, CryptoError> {
    let (nonce, ct) = encrypt(kek, kind.aad(), key.as_bytes())?;
    let ciphertext = ct.try_into().map_err(|_| CryptoError::Encrypt)?;
    Ok(WrappedKey { nonce, ciphertext })
}

/// Decrypt a wrapped key. A wrong KEK (i.e. wrong password) or a mismatched
/// `kind` fails with [`CryptoError::Decrypt`].
pub fn unwrap_key(
    kek: &SecretKey,
    wrapped: &WrappedKey,
    kind: WrapKind,
) -> Result<SecretKey, CryptoError> {
    let plaintext = decrypt(kek, &wrapped.nonce, kind.aad(), &wrapped.ciphertext)?;
    let mut key = SecretKey::zeroed();
    if plaintext.len() != KEY_LEN {
        return Err(CryptoError::Decrypt);
    }
    key.as_mut_bytes().copy_from_slice(&plaintext);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let key = SecretKey::generate().unwrap();
        let (nonce, ct) = encrypt(&key, b"header", b"secret payload").unwrap();
        assert_eq!(ct.len(), b"secret payload".len() + TAG_LEN);
        let pt = decrypt(&key, &nonce, b"header", &ct).unwrap();
        assert_eq!(pt.as_slice(), b"secret payload");
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let key = SecretKey::generate().unwrap();
        let (nonce, ct) = encrypt(&key, b"", b"").unwrap();
        assert!(decrypt(&key, &nonce, b"", &ct).unwrap().is_empty());
    }

    #[test]
    fn nonces_are_fresh() {
        let key = SecretKey::generate().unwrap();
        let (n1, c1) = encrypt(&key, b"", b"same").unwrap();
        let (n2, c2) = encrypt(&key, b"", b"same").unwrap();
        assert_ne!(n1, n2);
        assert_ne!(c1, c2);
    }

    #[test]
    fn wrong_key_fails() {
        let key = SecretKey::generate().unwrap();
        let other = SecretKey::generate().unwrap();
        let (nonce, ct) = encrypt(&key, b"", b"data").unwrap();
        assert_eq!(decrypt(&other, &nonce, b"", &ct), Err(CryptoError::Decrypt));
    }

    #[test]
    fn wrong_aad_fails() {
        let key = SecretKey::generate().unwrap();
        let (nonce, ct) = encrypt(&key, b"header-v1", b"data").unwrap();
        assert_eq!(
            decrypt(&key, &nonce, b"header-v2", &ct),
            Err(CryptoError::Decrypt)
        );
    }

    #[test]
    fn any_bit_flip_fails() {
        let key = SecretKey::generate().unwrap();
        let (nonce, ct) = encrypt(&key, b"aad", b"data").unwrap();
        for i in 0..ct.len() {
            let mut tampered = ct.clone();
            tampered[i] ^= 0x01;
            assert!(
                decrypt(&key, &nonce, b"aad", &tampered).is_err(),
                "byte {i}"
            );
        }
        let mut bad_nonce = nonce;
        bad_nonce[0] ^= 0x01;
        assert!(decrypt(&key, &bad_nonce, b"aad", &ct).is_err());
        assert!(decrypt(&key, &nonce, b"aad", &ct[..ct.len() - 1]).is_err());
    }

    #[test]
    fn wrap_round_trip() {
        let kek = SecretKey::generate().unwrap();
        let vk = SecretKey::generate().unwrap();
        let wrapped = wrap_key(&kek, &vk, WrapKind::Password).unwrap();
        let unwrapped = unwrap_key(&kek, &wrapped, WrapKind::Password).unwrap();
        assert_eq!(unwrapped.as_bytes(), vk.as_bytes());
    }

    #[test]
    fn unwrap_with_wrong_kek_fails() {
        let vk = SecretKey::generate().unwrap();
        let wrapped = wrap_key(&SecretKey::generate().unwrap(), &vk, WrapKind::Password).unwrap();
        let wrong = SecretKey::generate().unwrap();
        assert_eq!(
            unwrap_key(&wrong, &wrapped, WrapKind::Password).unwrap_err(),
            CryptoError::Decrypt
        );
    }

    #[test]
    fn unwrap_with_wrong_kind_fails() {
        let kek = SecretKey::generate().unwrap();
        let vk = SecretKey::generate().unwrap();
        let wrapped = wrap_key(&kek, &vk, WrapKind::Recovery).unwrap();
        assert!(unwrap_key(&kek, &wrapped, WrapKind::Password).is_err());
        assert!(unwrap_key(&kek, &wrapped, WrapKind::QuickUnlock).is_err());
    }

    /// End to end: password → KEK → unwrap the vault key → decrypt the payload.
    #[test]
    fn password_unlock_flow() {
        use crate::crypto::{KdfParams, Salt, derive_password_kek};

        let params = KdfParams::insecure_for_tests();
        let salt = Salt::generate().unwrap();
        let vk = SecretKey::generate().unwrap();
        let kek = derive_password_kek("correct horse", &salt, &params).unwrap();
        let wrapped = wrap_key(&kek, &vk, WrapKind::Password).unwrap();
        let (nonce, ct) = encrypt(&vk, b"hdr", b"vault contents").unwrap();
        drop((kek, vk));

        let kek = derive_password_kek("correct horse", &salt, &params).unwrap();
        let vk = unwrap_key(&kek, &wrapped, WrapKind::Password).unwrap();
        assert_eq!(
            decrypt(&vk, &nonce, b"hdr", &ct).unwrap().as_slice(),
            b"vault contents"
        );

        let bad = derive_password_kek("wrong horse", &salt, &params).unwrap();
        assert!(unwrap_key(&bad, &wrapped, WrapKind::Password).is_err());
    }
}
