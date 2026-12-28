//! The decrypted vault: entries, folders, tags, Trash and search
//! (SPEC.md §6). Serialized as CBOR into the encrypted file payload.
//!
//! Every method that changes something takes `now` (Unix seconds) instead of
//! reading the clock, so behaviour is deterministic and testable.

mod entry;
mod summary;

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

pub use entry::{
    Address, Card, CustomField, Entry, EntryContent, EntryId, EntryKind, EntryType, Folder,
    FolderId, Identity, Login,
};
pub use summary::EntrySummary;

/// Version of the payload schema, separate from the file format version.
pub const MODEL_VERSION: u32 = 1;
/// Trashed entries older than this are purged by [`Vault::purge_expired_trash`].
pub const TRASH_RETENTION_SECS: u64 = 30 * 24 * 60 * 60;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ModelError {
    #[error("entry not found")]
    UnknownEntry,
    #[error("folder not found")]
    UnknownFolder,
    #[error("a folder can't be moved inside itself")]
    FolderCycle,
    #[error("folder name can't be empty")]
    EmptyFolderName,
    #[error("invalid field: {0}")]
    InvalidField(&'static str),
    #[error("unsupported vault data version {0}")]
    UnsupportedVersion(u32),
    #[error("vault data is malformed: {0}")]
    Malformed(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    version: u32,
    folders: Vec<Folder>,
    entries: Vec<Entry>,
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

impl Vault {
    pub fn new() -> Self {
        Self {
            version: MODEL_VERSION,
            folders: Vec::new(),
            entries: Vec::new(),
        }
    }

    // ---- serialization ----------------------------------------------------

    /// Decode and validate a decrypted payload.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ModelError> {
        let mut reader = bytes;
        // Every string passes through this buffer, so wipe it. Large enough
        // for any of them to pass in one piece: longer ones are collected in
        // a growing String, which frees old copies without wiping them.
        let mut scratch = Zeroizing::new(vec![0; bytes.len()]);
        let vault: Self = ciborium::de::from_reader_with_buffer(&mut reader, &mut scratch)
            .map_err(|_| ModelError::Malformed("invalid CBOR or schema"))?;
        if !reader.is_empty() {
            return Err(ModelError::Malformed("trailing bytes"));
        }
        if vault.version != MODEL_VERSION {
            return Err(ModelError::UnsupportedVersion(vault.version));
        }
        vault.validate()?;
        Ok(vault)
    }

    /// Encode for sealing into the file.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, ModelError> {
        // Measure first, then write into an exactly-sized buffer: growing a
        // Vec would free old copies of the plaintext without wiping them.
        let mut counter = CountingSink(0);
        ciborium::into_writer(self, &mut counter)
            .map_err(|_| ModelError::Malformed("failed to encode"))?;
        let mut out = Zeroizing::new(Vec::with_capacity(counter.0));
        ciborium::into_writer(self, &mut *out)
            .map_err(|_| ModelError::Malformed("failed to encode"))?;
        Ok(out)
    }

    /// Structural invariants, checked on load so a bad payload can't put the
    /// vault in a state the editing methods would never produce.
    fn validate(&self) -> Result<(), ModelError> {
        let mut parents = HashMap::with_capacity(self.folders.len());
        for folder in &self.folders {
            if parents.insert(folder.id, folder.parent_id).is_some() {
                return Err(ModelError::Malformed("duplicate folder id"));
            }
            if folder.name.trim().is_empty() {
                return Err(ModelError::EmptyFolderName);
            }
        }
        // Walk up from each folder, stopping at one already known to reach
        // the top. Every folder is passed once, so deep nesting stays cheap.
        let mut rooted = HashSet::with_capacity(self.folders.len());
        for folder in &self.folders {
            let mut path = HashSet::new();
            let mut current = Some(folder.id);
            while let Some(id) = current.filter(|id| !rooted.contains(id)) {
                if !path.insert(id) {
                    return Err(ModelError::FolderCycle);
                }
                current = *parents.get(&id).ok_or(ModelError::UnknownFolder)?;
            }
            rooted.extend(path);
        }
        let mut entry_ids = HashSet::new();
        for entry in &self.entries {
            if !entry_ids.insert(entry.id) {
                return Err(ModelError::Malformed("duplicate entry id"));
            }
            if entry.folder_id.is_some_and(|f| !parents.contains_key(&f)) {
                return Err(ModelError::UnknownFolder);
            }
            validate_content(&entry.content)?;
        }
        Ok(())
    }

    // ---- entries ----------------------------------------------------------

    /// Entries not in Trash.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|e| !e.is_trashed())
    }

    /// Entries in Trash.
    pub fn trash(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|e| e.is_trashed())
    }

    /// Any entry, trashed or not.
    pub fn entry(&self, id: EntryId) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    fn entry_mut(&mut self, id: EntryId) -> Result<&mut Entry, ModelError> {
        self.entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(ModelError::UnknownEntry)
    }

    pub fn add_entry(
        &mut self,
        content: EntryContent,
        folder_id: Option<FolderId>,
        tags: Vec<String>,
        now: u64,
    ) -> Result<EntryId, ModelError> {
        validate_content(&content)?;
        self.check_folder(folder_id)?;
        let id = Uuid::new_v4();
        self.entries.push(Entry {
            id,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            folder_id,
            tags: normalize_tags(tags),
            content,
        });
        Ok(id)
    }

    /// Replace an entry's content (the edit form's "Save").
    pub fn update_entry(
        &mut self,
        id: EntryId,
        content: EntryContent,
        now: u64,
    ) -> Result<(), ModelError> {
        validate_content(&content)?;
        let entry = self.entry_mut(id)?;
        entry.content = content;
        entry.updated_at = now;
        Ok(())
    }

    pub fn set_entry_folder(
        &mut self,
        id: EntryId,
        folder_id: Option<FolderId>,
        now: u64,
    ) -> Result<(), ModelError> {
        self.check_folder(folder_id)?;
        let entry = self.entry_mut(id)?;
        entry.folder_id = folder_id;
        entry.updated_at = now;
        Ok(())
    }

    pub fn set_entry_tags(
        &mut self,
        id: EntryId,
        tags: Vec<String>,
        now: u64,
    ) -> Result<(), ModelError> {
        let entry = self.entry_mut(id)?;
        entry.tags = normalize_tags(tags);
        entry.updated_at = now;
        Ok(())
    }

    /// Move an entry to Trash. Trashing an already-trashed entry keeps its
    /// original deletion time.
    pub fn trash_entry(&mut self, id: EntryId, now: u64) -> Result<(), ModelError> {
        let entry = self.entry_mut(id)?;
        if entry.deleted_at.is_none() {
            entry.deleted_at = Some(now);
            entry.updated_at = now;
        }
        Ok(())
    }

    pub fn restore_entry(&mut self, id: EntryId, now: u64) -> Result<(), ModelError> {
        let entry = self.entry_mut(id)?;
        if entry.deleted_at.take().is_some() {
            entry.updated_at = now;
        }
        Ok(())
    }

    /// Delete an entry outright, whether or not it is in Trash.
    pub fn delete_entry_permanently(&mut self, id: EntryId) -> Result<(), ModelError> {
        let before = self.entries.len();
        self.entries.retain(|e| e.id != id);
        if self.entries.len() == before {
            Err(ModelError::UnknownEntry)
        } else {
            Ok(())
        }
    }

    /// Delete everything in Trash. Returns how many entries were removed.
    pub fn empty_trash(&mut self) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| !e.is_trashed());
        before - self.entries.len()
    }

    /// Delete entries trashed more than [`TRASH_RETENTION_SECS`] ago.
    /// Returns how many were removed.
    pub fn purge_expired_trash(&mut self, now: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| {
            e.deleted_at
                .is_none_or(|t| now.saturating_sub(t) < TRASH_RETENTION_SECS)
        });
        before - self.entries.len()
    }

    // ---- folders ----------------------------------------------------------

    pub fn folders(&self) -> &[Folder] {
        &self.folders
    }

    pub fn folder(&self, id: FolderId) -> Option<&Folder> {
        self.folders.iter().find(|f| f.id == id)
    }

    fn check_folder(&self, id: Option<FolderId>) -> Result<(), ModelError> {
        match id {
            Some(id) if self.folder(id).is_none() => Err(ModelError::UnknownFolder),
            _ => Ok(()),
        }
    }

    pub fn create_folder(
        &mut self,
        name: &str,
        parent_id: Option<FolderId>,
    ) -> Result<FolderId, ModelError> {
        let name = folder_name(name)?;
        self.check_folder(parent_id)?;
        let id = Uuid::new_v4();
        self.folders.push(Folder {
            id,
            name,
            parent_id,
        });
        Ok(id)
    }

    pub fn rename_folder(&mut self, id: FolderId, name: &str) -> Result<(), ModelError> {
        let name = folder_name(name)?;
        let folder = self
            .folders
            .iter_mut()
            .find(|f| f.id == id)
            .ok_or(ModelError::UnknownFolder)?;
        folder.name = name;
        Ok(())
    }

    pub fn move_folder(
        &mut self,
        id: FolderId,
        new_parent: Option<FolderId>,
    ) -> Result<(), ModelError> {
        self.check_folder(Some(id))?;
        self.check_folder(new_parent)?;
        if new_parent.is_some_and(|p| self.is_descendant_or_self(p, id)) {
            return Err(ModelError::FolderCycle);
        }
        if let Some(folder) = self.folders.iter_mut().find(|f| f.id == id) {
            folder.parent_id = new_parent;
        }
        Ok(())
    }

    /// Delete a folder. Its entries (including trashed ones) and subfolders
    /// move up to its parent, so nothing is lost.
    pub fn delete_folder(&mut self, id: FolderId, now: u64) -> Result<(), ModelError> {
        let parent = self.folder(id).ok_or(ModelError::UnknownFolder)?.parent_id;
        for folder in &mut self.folders {
            if folder.parent_id == Some(id) {
                folder.parent_id = parent;
            }
        }
        for entry in &mut self.entries {
            if entry.folder_id == Some(id) {
                entry.folder_id = parent;
                entry.updated_at = now;
            }
        }
        self.folders.retain(|f| f.id != id);
        Ok(())
    }

    /// Whether `candidate` is `ancestor` or sits somewhere beneath it.
    /// Bounded by the folder count, so it terminates even on a corrupt cycle.
    fn is_descendant_or_self(&self, candidate: FolderId, ancestor: FolderId) -> bool {
        let mut current = Some(candidate);
        for _ in 0..=self.folders.len() {
            match current {
                Some(id) if id == ancestor => return true,
                Some(id) => current = self.folder(id).and_then(|f| f.parent_id),
                None => return false,
            }
        }
        true // still walking after more steps than folders: a cycle
    }

    // ---- tags & search ----------------------------------------------------

    /// Every tag in use on non-trashed entries, sorted case-insensitively.
    pub fn all_tags(&self) -> Vec<String> {
        let mut tags: Vec<String> = Vec::new();
        for tag in self.entries().flat_map(|e| e.tags.iter()) {
            if !tags.iter().any(|t| t.to_lowercase() == tag.to_lowercase()) {
                tags.push(tag.clone());
            }
        }
        tags.sort_by_key(|t| t.to_lowercase());
        tags
    }

    /// Summaries of all non-trashed entries, sorted by title.
    pub fn summaries(&self) -> Vec<EntrySummary> {
        sorted(self.entries().map(Entry::summary).collect())
    }

    /// Summaries of trashed entries, sorted by title.
    pub fn trash_summaries(&self) -> Vec<EntrySummary> {
        sorted(self.trash().map(Entry::summary).collect())
    }

    /// Case-insensitive search over non-trashed entries. Every whitespace-
    /// separated term must match title, subtitle, a URL host, a tag or the
    /// folder name. Secret fields are never searched.
    pub fn search(&self, query: &str) -> Vec<EntrySummary> {
        let terms: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
        let matches = self.entries().filter(|entry| {
            let mut haystack = entry.search_haystack();
            if let Some(folder) = entry.folder_id.and_then(|id| self.folder(id)) {
                haystack.push(folder.name.to_lowercase());
            }
            terms
                .iter()
                .all(|term| haystack.iter().any(|field| field.contains(term)))
        });
        sorted(matches.map(Entry::summary).collect())
    }
}

fn sorted(mut summaries: Vec<EntrySummary>) -> Vec<EntrySummary> {
    summaries.sort_by_cached_key(|s| (s.title.to_lowercase(), s.id));
    summaries
}

fn validate_content(content: &EntryContent) -> Result<(), ModelError> {
    if let EntryKind::Card(card) = &content.kind
        && card.exp_month.is_some_and(|m| !(1..=12).contains(&m))
    {
        return Err(ModelError::InvalidField("expiry month must be 1–12"));
    }
    Ok(())
}

fn folder_name(name: &str) -> Result<String, ModelError> {
    let name = name.trim();
    if name.is_empty() {
        Err(ModelError::EmptyFolderName)
    } else {
        Ok(name.to_owned())
    }
}

/// Trim, drop empties, and de-duplicate case-insensitively (first spelling
/// wins).
fn normalize_tags(tags: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(tags.len());
    for tag in tags {
        let tag = tag.trim();
        if !tag.is_empty() && !out.iter().any(|t| t.to_lowercase() == tag.to_lowercase()) {
            out.push(tag.to_owned());
        }
    }
    out
}

/// Counts bytes written, to size the real output buffer.
struct CountingSink(usize);

impl Write for CountingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
