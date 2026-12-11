//! Windows Hello through `KeyCredentialManager`.
//!
//! The Hello key (RSA-2048, held by the TPM or Windows) signs a fixed
//! per-vault challenge. PKCS#1 v1.5 signatures are deterministic, so the
//! same key always gives the same signature: that is the secret. Each
//! signature needs Hello verification (face, fingerprint or PIN).
//!
//! The signature buffer Windows returns isn't zeroized; our copy is.

use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::core::HSTRING;
use zeroize::{Zeroize, Zeroizing};

use super::{KeystoreError, KeystoreSecret};

impl From<windows::core::Error> for KeystoreError {
    fn from(e: windows::core::Error) -> Self {
        Self::Failed(e.message())
    }
}

fn key_name(vault_id: &str) -> HSTRING {
    HSTRING::from(format!(
        "io.github.harleyjm07.deadbolt.quick-unlock.{vault_id}"
    ))
}

fn challenge(vault_id: &str) -> Vec<u8> {
    format!("pwm/v1/quick-unlock-challenge/{vault_id}").into_bytes()
}

fn check(status: KeyCredentialStatus) -> Result<(), KeystoreError> {
    match status {
        KeyCredentialStatus::Success => Ok(()),
        KeyCredentialStatus::NotFound => Err(KeystoreError::NotFound),
        KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => {
            Err(KeystoreError::Cancelled)
        }
        KeyCredentialStatus::SecurityDeviceLocked => Err(KeystoreError::Failed(
            "Windows Hello is locked after too many attempts; sign in to Windows again".into(),
        )),
        other => Err(KeystoreError::Failed(format!(
            "Windows Hello failed (status {})",
            other.0
        ))),
    }
}

pub(super) async fn available() -> bool {
    match KeyCredentialManager::IsSupportedAsync() {
        Ok(op) => op.await.unwrap_or(false),
        Err(_) => false,
    }
}

pub(super) async fn create(vault_id: &str) -> Result<KeystoreSecret, KeystoreError> {
    let result = KeyCredentialManager::RequestCreateAsync(
        &key_name(vault_id),
        KeyCredentialCreationOption::ReplaceExisting,
    )?
    .await?;
    check(result.Status()?)?;
    sign(&result.Credential()?, vault_id).await
}

pub(super) async fn get(vault_id: &str) -> Result<KeystoreSecret, KeystoreError> {
    let result = KeyCredentialManager::OpenAsync(&key_name(vault_id))?.await?;
    check(result.Status()?)?;
    sign(&result.Credential()?, vault_id).await
}

pub(super) async fn delete(vault_id: &str) -> Result<(), KeystoreError> {
    match KeyCredentialManager::DeleteAsync(&key_name(vault_id))?.await {
        Ok(()) => Ok(()),
        // Already gone counts as deleted.
        Err(_)
            if matches!(
                KeyCredentialManager::OpenAsync(&key_name(vault_id))?
                    .await?
                    .Status()?,
                KeyCredentialStatus::NotFound
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

async fn sign(credential: &KeyCredential, vault_id: &str) -> Result<KeystoreSecret, KeystoreError> {
    // `IBuffer` isn't `Send`: drop it before awaiting, so the future can
    // cross threads (Tauri requires that). The request has started by then.
    let request = {
        let data = CryptographicBuffer::CreateFromByteArray(&challenge(vault_id))?;
        credential.RequestSignAsync(&data)?
    };
    let result = request.await?;
    check(result.Status()?)?;
    let mut bytes = windows::core::Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&result.Result()?, &mut bytes)?;
    let secret = Zeroizing::new(bytes.to_vec());
    bytes.zeroize();
    Ok(secret)
}
