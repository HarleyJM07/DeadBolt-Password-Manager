//! Entry and folder types (SPEC.md §6).
//!
//! Enums use serde's default *externally tagged* representation on purpose:
//! internally tagged enums buffer every field through serde's private
//! `Content` type, which would leave unwiped copies of secrets behind.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::secret::SecretString;

pub type EntryId = Uuid;
pub type FolderId = Uuid;

/// An entry plus the bookkeeping the vault manages. The vault controls the
/// id, timestamps, folder and tags; callers edit [`EntryContent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub(super) id: EntryId,
    pub(super) created_at: u64,
    pub(super) updated_at: u64,
    /// Set while the entry is in Trash.
    pub(super) deleted_at: Option<u64>,
    pub(super) folder_id: Option<FolderId>,
    pub(super) tags: Vec<String>,
    pub(super) content: EntryContent,
}

impl Entry {
    pub fn id(&self) -> EntryId {
        self.id
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn updated_at(&self) -> u64 {
        self.updated_at
    }
    pub fn deleted_at(&self) -> Option<u64> {
        self.deleted_at
    }
    pub fn is_trashed(&self) -> bool {
        self.deleted_at.is_some()
    }
    pub fn folder_id(&self) -> Option<FolderId> {
        self.folder_id
    }
    pub fn tags(&self) -> &[String] {
        &self.tags
    }
    pub fn content(&self) -> &EntryContent {
        &self.content
    }
}

/// The user-editable part of an entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryContent {
    pub title: String,
    pub favorite: bool,
    pub notes: SecretString,
    pub custom_fields: Vec<CustomField>,
    pub kind: EntryKind,
}

impl EntryContent {
    /// Content with the given title and kind, and everything else empty.
    pub fn new(title: impl Into<String>, kind: EntryKind) -> Self {
        Self {
            title: title.into(),
            favorite: false,
            notes: SecretString::default(),
            custom_fields: Vec::new(),
            kind,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomField {
    pub name: String,
    pub value: SecretString,
    /// Secret fields are hidden until revealed, like passwords.
    pub is_secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Login(Login),
    Card(Card),
    Identity(Box<Identity>),
}

impl EntryKind {
    pub fn entry_type(&self) -> EntryType {
        match self {
            Self::Login(_) => EntryType::Login,
            Self::Card(_) => EntryType::Card,
            Self::Identity(_) => EntryType::Identity,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryType {
    Login,
    Card,
    Identity,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub username: String,
    pub password: SecretString,
    pub urls: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Card {
    pub cardholder_name: String,
    pub brand: String,
    pub number: SecretString,
    /// 1–12.
    pub exp_month: Option<u8>,
    pub exp_year: Option<u16>,
    pub cvv: SecretString,
    pub pin: SecretString,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// Mr, Ms, Dr, ...
    pub honorific: String,
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub email: String,
    pub phone: String,
    pub address: Address,
    pub date_of_birth: SecretString,
    pub passport_number: SecretString,
    pub license_number: SecretString,
    pub national_id: SecretString,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Address {
    pub line1: String,
    pub line2: String,
    pub city: String,
    pub region: String,
    pub postal_code: String,
    pub country: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Folder {
    pub(super) id: FolderId,
    pub(super) name: String,
    pub(super) parent_id: Option<FolderId>,
}

impl Folder {
    pub fn id(&self) -> FolderId {
        self.id
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn parent_id(&self) -> Option<FolderId> {
        self.parent_id
    }
}
