//! Import from other password managers (SPEC.md §8): Bitwarden's
//! unencrypted JSON and CSV exports.
//!
//! Parsing produces an [`ImportPlan`] without touching the vault, so the
//! UI can show a preview ([`ImportPlan::summary`]) before anything is
//! committed with [`ImportPlan::apply`].
//!
//! The input is a plaintext export full of secrets: buffers are zeroized
//! where we control them, and errors never quote the input.

mod bitwarden_csv;
mod bitwarden_json;
mod csv;

use std::collections::HashMap;

use serde::Serialize;
use zeroize::Zeroizing;

use crate::model::{EntryContent, EntryKind, FolderId, ModelError, Vault};

/// Larger files are refused: a real export is far smaller.
pub const MAX_IMPORT_BYTES: usize = 64 * 1024 * 1024;

/// Limits on folders, far above any real export. Without them a small file
/// could describe nesting so deep that it takes minutes to process.
pub const MAX_FOLDER_DEPTH: usize = 32;
pub const MAX_FOLDERS: usize = 2_000;
/// Longest folder name, with its parents ("Work/Servers"), in bytes.
pub const MAX_FOLDER_NAME_BYTES: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    #[error("The file is too large to be an export (over 64 MiB).")]
    TooLarge,
    #[error("This isn't a Bitwarden JSON or CSV export.")]
    NotRecognized,
    #[error(
        "This Bitwarden export is encrypted. Export again and choose the unencrypted .json or .csv format."
    )]
    Encrypted,
    #[error("The export nests folders more than {MAX_FOLDER_DEPTH} levels deep.")]
    FoldersTooDeep,
    #[error("The export has more than {MAX_FOLDERS} folders.")]
    TooManyFolders,
    #[error("The export has a folder name that is too long.")]
    FolderNameTooLong,
    #[error("The file isn't valid UTF-8 text.")]
    NotUtf8,
    /// Position only: parser messages can quote the input.
    #[error("The JSON is malformed or not a Bitwarden export (line {line}, column {column}).")]
    Json { line: usize, column: usize },
    #[error("The CSV is malformed (line {line}): {problem}.")]
    Csv { line: usize, problem: &'static str },
}

/// Why an item wasn't imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SkipReason {
    SecureNote,
    SshKey,
    /// In Bitwarden's trash.
    Deleted,
    UnknownType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedItem {
    pub name: String,
    pub reason: SkipReason,
}

/// Things that couldn't be carried over exactly, counted for the preview.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportNotes {
    /// TOTP seeds, kept as a hidden custom field named "TOTP".
    pub totp_as_custom_field: usize,
    /// Passkeys can't be moved between managers.
    pub passkeys_dropped: usize,
    /// Items whose password history was left behind.
    pub password_history_dropped: usize,
    /// Bitwarden "linked" custom fields, which have no value of their own.
    pub linked_fields_dropped: usize,
}

/// What an import would do, for the preview. Contains no secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSummary {
    pub source: &'static str,
    pub logins: usize,
    pub cards: usize,
    pub identities: usize,
    /// Folders that don't exist yet and will be created.
    pub new_folders: usize,
    pub skipped: Vec<SkippedItem>,
    pub notes: ImportNotes,
}

#[derive(Debug)]
struct PlannedEntry {
    /// Index into [`FolderTree::nodes`].
    folder: Option<usize>,
    content: EntryContent,
}

/// The folders an import needs, each once, parents before children.
#[derive(Debug, Default)]
struct FolderTree {
    /// (index of the parent, name)
    nodes: Vec<(Option<usize>, String)>,
    index: HashMap<(Option<usize>, String), usize>,
}

impl FolderTree {
    /// The node for a Bitwarden folder name ("Work/Servers" is nested),
    /// adding what is missing. `None` for an empty name.
    fn add(&mut self, name: &str) -> Result<Option<usize>, ImportError> {
        if name.len() > MAX_FOLDER_NAME_BYTES {
            return Err(ImportError::FolderNameTooLong);
        }
        let mut parent = None;
        let segments = name.split('/').map(str::trim).filter(|s| !s.is_empty());
        for (depth, segment) in segments.enumerate() {
            if depth == MAX_FOLDER_DEPTH {
                return Err(ImportError::FoldersTooDeep);
            }
            let key = (parent, segment.to_owned());
            parent = Some(match self.index.get(&key) {
                Some(&node) => node,
                None if self.nodes.len() == MAX_FOLDERS => {
                    return Err(ImportError::TooManyFolders);
                }
                None => {
                    self.nodes.push(key.clone());
                    self.index.insert(key, self.nodes.len() - 1);
                    self.nodes.len() - 1
                }
            });
        }
        Ok(parent)
    }
}

/// Parsed, not yet applied. Holds secrets: drop it when the vault locks.
#[derive(Debug)]
pub struct ImportPlan {
    source: &'static str,
    folders: FolderTree,
    entries: Vec<PlannedEntry>,
    skipped: Vec<SkippedItem>,
    notes: ImportNotes,
}

/// Parse a Bitwarden export, detecting JSON or CSV.
pub fn parse_bitwarden(bytes: &[u8]) -> Result<ImportPlan, ImportError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ImportError::NotUtf8)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim_start().starts_with('{') {
        bitwarden_json::parse(text)
    } else {
        bitwarden_csv::parse(text)
    }
}

impl ImportPlan {
    pub fn summary(&self, vault: &Vault) -> ImportSummary {
        let count = |want: fn(&EntryKind) -> bool| {
            self.entries
                .iter()
                .filter(|e| want(&e.content.kind))
                .count()
        };
        // A folder exists already if its parent does and has a child by its
        // name. Parents come first, so theirs is known by then.
        let mut existing: Vec<Option<FolderId>> = Vec::with_capacity(self.folders.nodes.len());
        for (parent, name) in &self.folders.nodes {
            existing.push(match parent {
                None => find_folder(vault, None, name),
                Some(p) => existing[*p].and_then(|id| find_folder(vault, Some(id), name)),
            });
        }
        ImportSummary {
            source: self.source,
            logins: count(|k| matches!(k, EntryKind::Login(_))),
            cards: count(|k| matches!(k, EntryKind::Card(_))),
            identities: count(|k| matches!(k, EntryKind::Identity(_))),
            new_folders: existing.iter().filter(|id| id.is_none()).count(),
            skipped: self.skipped.clone(),
            notes: self.notes.clone(),
        }
    }

    /// Add everything to `vault`, all or nothing. Folders are matched by
    /// name and parent, so importing into a vault that already has "Work"
    /// reuses it. Returns the number of entries added.
    pub fn apply(self, vault: &mut Vault, now: u64) -> Result<usize, ModelError> {
        let mut next = vault.clone();
        let added = self.entries.len();
        let mut ids: Vec<FolderId> = Vec::with_capacity(self.folders.nodes.len());
        for (parent, name) in &self.folders.nodes {
            let parent = parent.map(|p| ids[p]);
            ids.push(match find_folder(&next, parent, name) {
                Some(id) => id,
                None => next.create_folder(name, parent)?,
            });
        }
        for entry in self.entries {
            let folder = entry.folder.map(|f| ids[f]);
            next.add_entry(entry.content, folder, Vec::new(), now)?;
        }
        *vault = next;
        Ok(added)
    }
}

fn find_folder(vault: &Vault, parent: Option<FolderId>, name: &str) -> Option<FolderId> {
    vault
        .folders()
        .iter()
        .find(|f| f.parent_id() == parent && f.name() == name)
        .map(|f| f.id())
}

/// "2030" or "30" -> 2030.
fn parse_year(s: &str) -> Option<u16> {
    let year: u16 = s.trim().parse().ok()?;
    match year {
        0..=99 => Some(2000 + year),
        1900..=9999 => Some(year),
        _ => None,
    }
}

fn parse_month(s: &str) -> Option<u8> {
    s.trim().parse().ok().filter(|m| (1..=12).contains(m))
}

/// Owned text that is wiped on drop.
type Text = Zeroizing<String>;

#[cfg(test)]
mod tests;
