//! The error type every command returns. Serialized for the UI as
//! `{ kind, message }`; `kind` lets the UI react to specific cases.

use serde::{Serialize, Serializer, ser::SerializeStruct};
use vault_core::{generator::GeneratorError, model::ModelError, store::StoreError};

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("No vault is open")]
    NoVault,
    #[error("The vault is locked")]
    Locked,
    #[error("Entry not found")]
    EntryNotFound,
    #[error("That field doesn't exist on this entry")]
    NoSuchField,
    #[error(transparent)]
    Vault(#[from] vault_core::Error),
    #[error(transparent)]
    Model(#[from] ModelError),
    #[error(transparent)]
    Generator(#[from] GeneratorError),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Internal(String),
}

impl ApiError {
    fn kind(&self) -> &'static str {
        match self {
            Self::NoVault => "noVault",
            Self::Locked => "locked",
            Self::EntryNotFound | Self::Model(ModelError::UnknownEntry) => "notFound",
            Self::Vault(vault_core::Error::WrongPassword) => "wrongPassword",
            Self::Vault(vault_core::Error::Store(StoreError::ChangedOnDisk)) => "changedOnDisk",
            Self::Vault(vault_core::Error::Store(StoreError::AlreadyExists)) => "alreadyExists",
            Self::Model(_) | Self::Generator(_) | Self::NoSuchField | Self::Invalid(_) => "invalid",
            Self::Vault(_) | Self::Internal(_) => "other",
        }
    }
}

impl Serialize for ApiError {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("ApiError", 2)?;
        s.serialize_field("kind", self.kind())?;
        s.serialize_field("message", &self.to_string())?;
        s.end()
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
