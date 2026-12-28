//! Bitwarden's CSV export. Only logins and secure notes are exported this
//! way. Columns: `folder,favorite,type,name,notes,fields,reprompt,
//! login_uri,login_username,login_password,login_totp` (organization
//! exports have `collections` instead of `folder`).
//!
//! Custom fields come as "name: value" lines; their hidden/text type is
//! lost, so they're imported as hidden to be safe.

use super::{
    FolderTree, ImportError, ImportNotes, ImportPlan, PlannedEntry, SkipReason, SkippedItem, Text,
    csv,
};
use crate::model::{CustomField, EntryContent, EntryKind, Login};
use crate::secret::SecretString;

pub(super) fn parse(text: &str) -> Result<ImportPlan, ImportError> {
    let mut rows = csv::parse(text)?.into_iter();
    let header = rows.next().ok_or(ImportError::NotRecognized)?;
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(ty), Some(name), Some(password)) = (col("type"), col("name"), col("login_password"))
    else {
        return Err(ImportError::NotRecognized);
    };
    let (folder, favorite, notes, fields) =
        (col("folder"), col("favorite"), col("notes"), col("fields"));
    let (uri, username, totp) = (col("login_uri"), col("login_username"), col("login_totp"));

    let mut plan = ImportPlan {
        source: "Bitwarden (CSV)",
        folders: FolderTree::default(),
        entries: Vec::new(),
        skipped: Vec::new(),
        notes: ImportNotes::default(),
    };
    for row in rows {
        let get = |c: Option<usize>| c.and_then(|c| row.get(c)).map_or("", |s: &Text| s.as_str());
        let title = get(Some(name)).to_owned();
        match get(Some(ty)).trim() {
            "login" => {}
            "note" => {
                plan.skipped.push(SkippedItem {
                    name: title,
                    reason: SkipReason::SecureNote,
                });
                continue;
            }
            _ => {
                plan.skipped.push(SkippedItem {
                    name: title,
                    reason: SkipReason::UnknownType,
                });
                continue;
            }
        }

        let mut custom_fields = Vec::new();
        let totp = get(totp);
        if !totp.trim().is_empty() {
            plan.notes.totp_as_custom_field += 1;
            custom_fields.push(CustomField {
                name: "TOTP".into(),
                value: SecretString::new(totp.trim().to_owned()),
                is_secret: true,
            });
        }
        for line in get(fields).lines().filter(|l| !l.trim().is_empty()) {
            let (field_name, value) = line.split_once(": ").unwrap_or((line, ""));
            custom_fields.push(CustomField {
                name: field_name.trim().to_owned(),
                value: SecretString::new(value.to_owned()),
                is_secret: true,
            });
        }

        let login = Login {
            username: get(username).to_owned(),
            password: SecretString::new(get(Some(password)).to_owned()),
            urls: get(uri)
                .split(',')
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .map(str::to_owned)
                .collect(),
        };
        let mut content = EntryContent::new(title, EntryKind::Login(login));
        content.favorite = get(favorite).trim() == "1";
        content.notes = SecretString::new(get(notes).to_owned());
        content.custom_fields = custom_fields;
        let folder = plan.folders.add(get(folder))?;
        plan.entries.push(PlannedEntry { folder, content });
    }
    Ok(plan)
}
