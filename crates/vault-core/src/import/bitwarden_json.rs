//! Bitwarden's unencrypted JSON export (`bitwarden_export_*.json`).
//!
//! Item types: 1 login, 2 secure note, 3 card, 4 identity, 5 SSH key.
//! Custom field types: 0 text, 1 hidden, 2 boolean, 3 linked.
//!
//! Plain structs with optional members only, no serde enums: untagged or
//! internally tagged enums would buffer secret values in serde's `Content`.

use std::collections::HashMap;

use serde::Deserialize;
use serde::de::IgnoredAny;

use super::{
    FolderTree, ImportError, ImportNotes, ImportPlan, PlannedEntry, SkipReason, SkippedItem,
    parse_month, parse_year,
};
use crate::model::{Address, Card, CustomField, EntryContent, EntryKind, Identity, Login};
use crate::secret::SecretString;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Export {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    password_protected: bool,
    #[serde(default)]
    folders: Vec<Folder>,
    items: Option<Vec<Item>>,
}

#[derive(Deserialize)]
struct Folder {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    #[serde(rename = "type")]
    kind: u8,
    name: Option<String>,
    notes: Option<SecretString>,
    #[serde(default)]
    favorite: bool,
    folder_id: Option<String>,
    fields: Option<Vec<Field>>,
    login: Option<BwLogin>,
    card: Option<BwCard>,
    identity: Option<BwIdentity>,
    deleted_date: Option<IgnoredAny>,
    password_history: Option<Vec<IgnoredAny>>,
}

#[derive(Deserialize)]
struct Field {
    name: Option<String>,
    value: Option<SecretString>,
    #[serde(rename = "type", default)]
    kind: u8,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwLogin {
    username: Option<String>,
    password: Option<SecretString>,
    totp: Option<SecretString>,
    uris: Option<Vec<Uri>>,
    fido2_credentials: Option<Vec<IgnoredAny>>,
}

#[derive(Deserialize)]
struct Uri {
    uri: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwCard {
    cardholder_name: Option<String>,
    brand: Option<String>,
    number: Option<SecretString>,
    exp_month: Option<String>,
    exp_year: Option<String>,
    code: Option<SecretString>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwIdentity {
    title: Option<String>,
    first_name: Option<String>,
    middle_name: Option<String>,
    last_name: Option<String>,
    address1: Option<String>,
    address2: Option<String>,
    address3: Option<String>,
    city: Option<String>,
    state: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    company: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    ssn: Option<SecretString>,
    username: Option<String>,
    passport_number: Option<SecretString>,
    license_number: Option<SecretString>,
}

pub(super) fn parse(text: &str) -> Result<ImportPlan, ImportError> {
    let export: Export = serde_json::from_str(text).map_err(|e| ImportError::Json {
        line: e.line(),
        column: e.column(),
    })?;
    if export.encrypted || export.password_protected {
        return Err(ImportError::Encrypted);
    }
    let items = export.items.ok_or(ImportError::NotRecognized)?;
    let folder_names: HashMap<String, String> =
        export.folders.into_iter().map(|f| (f.id, f.name)).collect();

    let mut plan = ImportPlan {
        source: "Bitwarden (JSON)",
        folders: FolderTree::default(),
        entries: Vec::new(),
        skipped: Vec::new(),
        notes: ImportNotes::default(),
    };
    for item in items {
        let title = item.name.clone().unwrap_or_default();
        let skip = |reason| SkippedItem {
            name: title.clone(),
            reason,
        };
        if item.deleted_date.is_some() {
            plan.skipped.push(skip(SkipReason::Deleted));
            continue;
        }
        let mut custom_fields = Vec::new();
        let kind = match (item.kind, item.login, item.card, item.identity) {
            (1, login, _, _) => {
                let login = login.unwrap_or(BwLogin {
                    username: None,
                    password: None,
                    totp: None,
                    uris: None,
                    fido2_credentials: None,
                });
                if let Some(totp) = login.totp.filter(|t| !t.is_empty()) {
                    plan.notes.totp_as_custom_field += 1;
                    custom_fields.push(CustomField {
                        name: "TOTP".into(),
                        value: totp,
                        is_secret: true,
                    });
                }
                if login.fido2_credentials.is_some_and(|c| !c.is_empty()) {
                    plan.notes.passkeys_dropped += 1;
                }
                EntryKind::Login(Login {
                    username: login.username.unwrap_or_default(),
                    password: login.password.unwrap_or_default(),
                    urls: login
                        .uris
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|u| u.uri)
                        .map(|u| u.trim().to_owned())
                        .filter(|u| !u.is_empty())
                        .collect(),
                })
            }
            (3, _, card, _) => {
                let card = card.unwrap_or(BwCard {
                    cardholder_name: None,
                    brand: None,
                    number: None,
                    exp_month: None,
                    exp_year: None,
                    code: None,
                });
                EntryKind::Card(Card {
                    cardholder_name: card.cardholder_name.unwrap_or_default(),
                    brand: card.brand.unwrap_or_default(),
                    number: card.number.unwrap_or_default(),
                    exp_month: card.exp_month.as_deref().and_then(parse_month),
                    exp_year: card.exp_year.as_deref().and_then(parse_year),
                    cvv: card.code.unwrap_or_default(),
                    pin: SecretString::default(),
                })
            }
            (4, _, _, identity) => match identity {
                Some(id) => identity_kind(id, &mut custom_fields),
                None => EntryKind::Identity(Box::default()),
            },
            (2, ..) => {
                plan.skipped.push(skip(SkipReason::SecureNote));
                continue;
            }
            (5, ..) => {
                plan.skipped.push(skip(SkipReason::SshKey));
                continue;
            }
            _ => {
                plan.skipped.push(skip(SkipReason::UnknownType));
                continue;
            }
        };

        for field in item.fields.unwrap_or_default() {
            if field.kind == 3 {
                plan.notes.linked_fields_dropped += 1;
                continue;
            }
            custom_fields.push(CustomField {
                name: field.name.unwrap_or_default(),
                value: field.value.unwrap_or_default(),
                is_secret: field.kind == 1,
            });
        }
        if item.password_history.is_some_and(|h| !h.is_empty()) {
            plan.notes.password_history_dropped += 1;
        }

        let mut content = EntryContent::new(title, kind);
        content.favorite = item.favorite;
        content.notes = item.notes.unwrap_or_default();
        content.custom_fields = custom_fields;
        let folder = match item.folder_id.and_then(|id| folder_names.get(&id)) {
            Some(name) => plan.folders.add(name)?,
            None => None,
        };
        plan.entries.push(PlannedEntry { folder, content });
    }
    Ok(plan)
}

/// Bitwarden identity fields with no direct counterpart (company,
/// username, third address line) become plain custom fields.
fn identity_kind(id: BwIdentity, custom_fields: &mut Vec<CustomField>) -> EntryKind {
    for (name, value) in [
        ("Company", id.company),
        ("Username", id.username),
        ("Address line 3", id.address3),
    ] {
        if let Some(value) = value.filter(|v| !v.trim().is_empty()) {
            custom_fields.push(CustomField {
                name: name.into(),
                value: SecretString::new(value),
                is_secret: false,
            });
        }
    }
    EntryKind::Identity(Box::new(Identity {
        honorific: id.title.unwrap_or_default(),
        first_name: id.first_name.unwrap_or_default(),
        middle_name: id.middle_name.unwrap_or_default(),
        last_name: id.last_name.unwrap_or_default(),
        email: id.email.unwrap_or_default(),
        phone: id.phone.unwrap_or_default(),
        address: Address {
            line1: id.address1.unwrap_or_default(),
            line2: id.address2.unwrap_or_default(),
            city: id.city.unwrap_or_default(),
            region: id.state.unwrap_or_default(),
            postal_code: id.postal_code.unwrap_or_default(),
            country: id.country.unwrap_or_default(),
        },
        date_of_birth: SecretString::default(),
        passport_number: id.passport_number.unwrap_or_default(),
        license_number: id.license_number.unwrap_or_default(),
        national_id: id.ssn.unwrap_or_default(),
    }))
}
