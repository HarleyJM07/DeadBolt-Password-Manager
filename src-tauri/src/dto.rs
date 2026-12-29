//! Types that cross the IPC boundary (SPEC.md §3, "minimal-trust webview").
//!
//! Outbound views never carry secret values, only `has*` flags; secrets
//! leave Rust one at a time through `reveal_field`. Inbound secret fields are
//! `Option<SecretString>`: `None` keeps the stored value, so the UI can save
//! an edit without ever having seen the secrets.
//!
//! Enums stay externally tagged (serde default): internally tagged enums
//! buffer every field, leaving unwiped copies of secrets.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vault_core::model::{
    Address, Card, CustomField, Entry, EntryContent, EntryKind, EntryType, Folder, Identity, Login,
};
use vault_core::secret::SecretString;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub state: VaultState,
    pub vault_path: Option<String>,
    /// Unlocked with the recovery key: a new master password must be set.
    pub must_change_password: bool,
    /// The unlocked file is an older version than one seen here before.
    pub older_version: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum VaultState {
    /// No vault chosen yet: show create/open.
    NoVault,
    Locked,
    Unlocked,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderView {
    pub id: Uuid,
    pub name: String,
    pub parent_id: Option<Uuid>,
}

impl From<&Folder> for FolderView {
    fn from(f: &Folder) -> Self {
        Self {
            id: f.id(),
            name: f.name().to_owned(),
            parent_id: f.parent_id(),
        }
    }
}

// ---- outbound: entry detail without secrets --------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryView {
    pub id: Uuid,
    pub entry_type: EntryType,
    pub title: String,
    pub favorite: bool,
    pub folder_id: Option<Uuid>,
    pub tags: Vec<String>,
    pub created_at: u64,
    pub updated_at: u64,
    pub deleted_at: Option<u64>,
    pub has_notes: bool,
    pub custom_fields: Vec<CustomFieldView>,
    pub login: Option<LoginView>,
    pub card: Option<CardView>,
    pub identity: Option<IdentityView>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomFieldView {
    pub name: String,
    pub is_secret: bool,
    /// Only for non-secret fields; secret ones go through `reveal_field`.
    pub value: Option<String>,
    pub has_value: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginView {
    pub username: String,
    pub urls: Vec<String>,
    pub has_password: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CardView {
    pub cardholder_name: String,
    pub brand: String,
    pub exp_month: Option<u8>,
    pub exp_year: Option<u16>,
    pub has_number: bool,
    pub has_cvv: bool,
    pub has_pin: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityView {
    pub honorific: String,
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub email: String,
    pub phone: String,
    pub address: AddressDto,
    pub has_date_of_birth: bool,
    pub has_passport_number: bool,
    pub has_license_number: bool,
    pub has_national_id: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AddressDto {
    pub line1: String,
    pub line2: String,
    pub city: String,
    pub region: String,
    pub postal_code: String,
    pub country: String,
}

impl From<&Address> for AddressDto {
    fn from(a: &Address) -> Self {
        Self {
            line1: a.line1.clone(),
            line2: a.line2.clone(),
            city: a.city.clone(),
            region: a.region.clone(),
            postal_code: a.postal_code.clone(),
            country: a.country.clone(),
        }
    }
}

impl From<AddressDto> for Address {
    fn from(a: AddressDto) -> Self {
        Self {
            line1: a.line1,
            line2: a.line2,
            city: a.city,
            region: a.region,
            postal_code: a.postal_code,
            country: a.country,
        }
    }
}

impl From<&Entry> for EntryView {
    fn from(entry: &Entry) -> Self {
        let content = entry.content();
        let has = |s: &SecretString| !s.is_empty();
        let (mut login, mut card, mut identity) = (None, None, None);
        match &content.kind {
            EntryKind::Login(l) => {
                login = Some(LoginView {
                    username: l.username.clone(),
                    urls: l.urls.clone(),
                    has_password: has(&l.password),
                });
            }
            EntryKind::Card(c) => {
                card = Some(CardView {
                    cardholder_name: c.cardholder_name.clone(),
                    brand: c.brand.clone(),
                    exp_month: c.exp_month,
                    exp_year: c.exp_year,
                    has_number: has(&c.number),
                    has_cvv: has(&c.cvv),
                    has_pin: has(&c.pin),
                });
            }
            EntryKind::Identity(i) => {
                identity = Some(IdentityView {
                    honorific: i.honorific.clone(),
                    first_name: i.first_name.clone(),
                    middle_name: i.middle_name.clone(),
                    last_name: i.last_name.clone(),
                    email: i.email.clone(),
                    phone: i.phone.clone(),
                    address: (&i.address).into(),
                    has_date_of_birth: has(&i.date_of_birth),
                    has_passport_number: has(&i.passport_number),
                    has_license_number: has(&i.license_number),
                    has_national_id: has(&i.national_id),
                });
            }
        }
        Self {
            id: entry.id(),
            entry_type: content.kind.entry_type(),
            title: content.title.clone(),
            favorite: content.favorite,
            folder_id: entry.folder_id(),
            tags: entry.tags().to_vec(),
            created_at: entry.created_at(),
            updated_at: entry.updated_at(),
            deleted_at: entry.deleted_at(),
            has_notes: has(&content.notes),
            custom_fields: content
                .custom_fields
                .iter()
                .map(|f| CustomFieldView {
                    name: f.name.clone(),
                    is_secret: f.is_secret,
                    value: (!f.is_secret).then(|| f.value.expose().to_owned()),
                    has_value: has(&f.value),
                })
                .collect(),
            login,
            card,
            identity,
        }
    }
}

// ---- secret field addressing -------------------------------------------------

/// A secret field to reveal (and, from step 7, copy).
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FieldRef {
    Notes,
    Password,
    CardNumber,
    Cvv,
    Pin,
    DateOfBirth,
    PassportNumber,
    LicenseNumber,
    NationalId,
    /// Index into the entry's custom fields.
    Custom(usize),
}

impl FieldRef {
    pub fn get(self, content: &EntryContent) -> Option<&SecretString> {
        use EntryKind as K;
        match (self, &content.kind) {
            (Self::Notes, _) => Some(&content.notes),
            (Self::Custom(i), _) => content.custom_fields.get(i).map(|f| &f.value),
            (Self::Password, K::Login(l)) => Some(&l.password),
            (Self::CardNumber, K::Card(c)) => Some(&c.number),
            (Self::Cvv, K::Card(c)) => Some(&c.cvv),
            (Self::Pin, K::Card(c)) => Some(&c.pin),
            (Self::DateOfBirth, K::Identity(i)) => Some(&i.date_of_birth),
            (Self::PassportNumber, K::Identity(i)) => Some(&i.passport_number),
            (Self::LicenseNumber, K::Identity(i)) => Some(&i.license_number),
            (Self::NationalId, K::Identity(i)) => Some(&i.national_id),
            _ => None,
        }
    }
}

// ---- inbound: create / edit ------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryInput {
    pub title: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub folder_id: Option<Uuid>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: Option<SecretString>,
    #[serde(default)]
    pub custom_fields: Vec<CustomFieldInput>,
    pub kind: KindInput,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomFieldInput {
    pub name: String,
    #[serde(default)]
    pub is_secret: bool,
    /// New value, or `None` to keep the value of custom field `from`.
    #[serde(default)]
    pub value: Option<SecretString>,
    /// Index of the existing custom field this one was edited from.
    #[serde(default)]
    pub from: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KindInput {
    Login(LoginInput),
    Card(CardInput),
    Identity(Box<IdentityInput>),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[derive(Default)]
pub struct LoginInput {
    pub username: String,
    pub urls: Vec<String>,
    pub password: Option<SecretString>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CardInput {
    pub cardholder_name: String,
    pub brand: String,
    pub exp_month: Option<u8>,
    pub exp_year: Option<u16>,
    pub number: Option<SecretString>,
    pub cvv: Option<SecretString>,
    pub pin: Option<SecretString>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IdentityInput {
    pub honorific: String,
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub email: String,
    pub phone: String,
    pub address: AddressDto,
    pub date_of_birth: Option<SecretString>,
    pub passport_number: Option<SecretString>,
    pub license_number: Option<SecretString>,
    pub national_id: Option<SecretString>,
}

/// `Some(new)` replaces, `None` keeps `old` (or empty if there is none).
fn merge(new: Option<SecretString>, old: Option<&SecretString>) -> SecretString {
    new.unwrap_or_else(|| old.cloned().unwrap_or_default())
}

impl EntryInput {
    /// Build the content to store, keeping any secret the UI left as `None`
    /// from `existing`. Changing an entry's type keeps nothing type-specific.
    pub fn into_content(self, existing: Option<&EntryContent>) -> EntryContent {
        let old_kind = existing.map(|c| &c.kind);
        let kind = match self.kind {
            KindInput::Login(i) => {
                let old = match old_kind {
                    Some(EntryKind::Login(l)) => Some(l),
                    _ => None,
                };
                EntryKind::Login(Login {
                    username: i.username,
                    urls: i
                        .urls
                        .into_iter()
                        .map(|u| u.trim().to_owned())
                        .filter(|u| !u.is_empty())
                        .collect(),
                    password: merge(i.password, old.map(|l| &l.password)),
                })
            }
            KindInput::Card(i) => {
                let old = match old_kind {
                    Some(EntryKind::Card(c)) => Some(c),
                    _ => None,
                };
                EntryKind::Card(Card {
                    cardholder_name: i.cardholder_name,
                    brand: i.brand,
                    exp_month: i.exp_month,
                    exp_year: i.exp_year,
                    number: merge(i.number, old.map(|c| &c.number)),
                    cvv: merge(i.cvv, old.map(|c| &c.cvv)),
                    pin: merge(i.pin, old.map(|c| &c.pin)),
                })
            }
            KindInput::Identity(i) => {
                let i = *i;
                let old = match old_kind {
                    Some(EntryKind::Identity(id)) => Some(id),
                    _ => None,
                };
                EntryKind::Identity(Box::new(Identity {
                    honorific: i.honorific,
                    first_name: i.first_name,
                    middle_name: i.middle_name,
                    last_name: i.last_name,
                    email: i.email,
                    phone: i.phone,
                    address: i.address.into(),
                    date_of_birth: merge(i.date_of_birth, old.map(|o| &o.date_of_birth)),
                    passport_number: merge(i.passport_number, old.map(|o| &o.passport_number)),
                    license_number: merge(i.license_number, old.map(|o| &o.license_number)),
                    national_id: merge(i.national_id, old.map(|o| &o.national_id)),
                }))
            }
        };
        let old_fields = existing.map_or(&[][..], |c| &c.custom_fields[..]);
        EntryContent {
            title: self.title,
            favorite: self.favorite,
            notes: merge(self.notes, existing.map(|c| &c.notes)),
            custom_fields: self
                .custom_fields
                .into_iter()
                .map(|f| CustomField {
                    name: f.name,
                    is_secret: f.is_secret,
                    value: merge(
                        f.value,
                        f.from.and_then(|i| old_fields.get(i)).map(|o| &o.value),
                    ),
                })
                .collect(),
            kind,
        }
    }
}

/// User-editable settings (SPEC.md §8 "Settings").
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    /// 0 = only clear on lock; otherwise 10–300.
    pub clipboard_clear_seconds: u64,
    /// 0 = never; otherwise 1–60.
    pub auto_lock_minutes: u64,
    /// 1–90.
    pub quick_unlock_days: u64,
    pub check_for_updates: bool,
    /// Closing the window hides it instead of quitting.
    pub keep_running: bool,
}

impl Settings {
    pub fn validate(&self) -> Result<(), crate::error::ApiError> {
        let invalid = |m: &str| Err(crate::error::ApiError::Invalid(m.to_owned()));
        if self.clipboard_clear_seconds != 0 && !(10..=300).contains(&self.clipboard_clear_seconds)
        {
            return invalid("Clipboard clearing must be off or 10–300 seconds");
        }
        if self.auto_lock_minutes != 0 && !(1..=60).contains(&self.auto_lock_minutes) {
            return invalid("Auto-lock must be off or 1–60 minutes");
        }
        if !(1..=90).contains(&self.quick_unlock_days) {
            return invalid("Quick unlock must expire after 1–90 days");
        }
        Ok(())
    }
}

impl From<&crate::state::AppConfig> for Settings {
    fn from(c: &crate::state::AppConfig) -> Self {
        Self {
            clipboard_clear_seconds: c.clipboard_clear_seconds,
            auto_lock_minutes: c.auto_lock_minutes,
            quick_unlock_days: c.quick_unlock_days,
            check_for_updates: c.check_for_updates,
            keep_running: c.keep_running,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserStatus {
    /// This build has an extension to work with.
    pub available: bool,
    pub enabled: bool,
    pub browsers: Vec<crate::connected::BrowserView>,
}

/// The open vault's Argon2 settings, for display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockCost {
    pub memory_mib: u32,
    pub passes: u32,
}

impl From<&vault_core::crypto::KdfParams> for UnlockCost {
    fn from(kdf: &vault_core::crypto::KdfParams) -> Self {
        Self {
            memory_mib: kdf.m_cost_kib() / 1024,
            passes: kdf.t_cost(),
        }
    }
}

/// What the unlock screen and settings need to know about quick unlock.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickUnlockStatus {
    /// What this machine offers: "windowsHello", "secretService", or null.
    pub available: Option<&'static str>,
    /// Turned on for the current vault.
    pub enabled: bool,
    /// Can be used right now from the locked screen.
    pub ready: bool,
}

pub fn keystore_kind_name(kind: platform::keystore::KeystoreKind) -> &'static str {
    match kind {
        platform::keystore::KeystoreKind::WindowsHello => "windowsHello",
        platform::keystore::KeystoreKind::SecretService => "secretService",
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedDto {
    pub value: SecretString,
    pub entropy_bits: f64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::model::Vault;

    fn login_input(json: serde_json::Value) -> EntryInput {
        serde_json::from_value(json).unwrap()
    }

    fn stored_login() -> EntryContent {
        let mut content = EntryContent::new(
            "Site",
            EntryKind::Login(Login {
                username: "me".into(),
                password: "OLD-PASSWORD".into(),
                urls: vec!["https://site.example".into()],
            }),
        );
        content.notes = "OLD-NOTES".into();
        content.custom_fields.push(CustomField {
            name: "token".into(),
            value: "OLD-TOKEN".into(),
            is_secret: true,
        });
        content
    }

    #[test]
    fn omitted_secrets_are_kept() {
        let input = login_input(serde_json::json!({
            "title": "Renamed",
            "customFields": [{ "name": "token (renamed)", "isSecret": true, "from": 0 }],
            "kind": { "login": { "username": "me2", "urls": ["  https://new.example ", ""] } }
        }));
        let content = input.into_content(Some(&stored_login()));
        assert_eq!(content.title, "Renamed");
        assert_eq!(content.notes.expose(), "OLD-NOTES");
        assert_eq!(content.custom_fields[0].value.expose(), "OLD-TOKEN");
        let EntryKind::Login(login) = &content.kind else {
            panic!()
        };
        assert_eq!(login.password.expose(), "OLD-PASSWORD");
        assert_eq!(login.username, "me2");
        assert_eq!(login.urls, ["https://new.example"]);
    }

    #[test]
    fn provided_secrets_replace() {
        let input = login_input(serde_json::json!({
            "title": "Site",
            "notes": "",
            "customFields": [{ "name": "new", "isSecret": false, "value": "v" }],
            "kind": { "login": { "password": "NEW" } }
        }));
        let content = input.into_content(Some(&stored_login()));
        assert!(content.notes.is_empty());
        assert_eq!(content.custom_fields[0].value.expose(), "v");
        let EntryKind::Login(login) = &content.kind else {
            panic!()
        };
        assert_eq!(login.password.expose(), "NEW");
    }

    #[test]
    fn changing_type_keeps_no_old_secrets() {
        let input = login_input(serde_json::json!({
            "title": "Now a card",
            "kind": { "card": { "brand": "Visa" } }
        }));
        let content = input.into_content(Some(&stored_login()));
        let EntryKind::Card(card) = &content.kind else {
            panic!()
        };
        assert!(card.number.is_empty());
        assert_eq!(content.notes.expose(), "OLD-NOTES"); // notes are type-independent
    }

    #[test]
    fn entry_view_contains_no_secrets() {
        let mut vault = Vault::new();
        let mut content = stored_login();
        content.custom_fields.push(CustomField {
            name: "plain".into(),
            value: "visible".into(),
            is_secret: false,
        });
        let id = vault.add_entry(content, None, vec![], 0).unwrap();
        let json = serde_json::to_string(&EntryView::from(vault.entry(id).unwrap())).unwrap();
        assert!(!json.contains("OLD-"), "{json}");
        assert!(json.contains("\"hasPassword\":true"));
        assert!(json.contains("\"value\":\"visible\""));
    }

    #[test]
    fn field_ref_parses_from_ui_json() {
        let content = stored_login();
        let get = |json: serde_json::Value| {
            let field: FieldRef = serde_json::from_value(json).unwrap();
            field.get(&content).map(|s| s.expose().to_owned())
        };
        assert_eq!(
            get(serde_json::json!("password")).as_deref(),
            Some("OLD-PASSWORD")
        );
        assert_eq!(
            get(serde_json::json!({ "custom": 0 })).as_deref(),
            Some("OLD-TOKEN")
        );
        assert_eq!(get(serde_json::json!("cvv")), None); // not a card
        assert_eq!(get(serde_json::json!({ "custom": 5 })), None);
    }
}
