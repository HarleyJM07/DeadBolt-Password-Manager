//! Durable vault file I/O (SPEC.md §7 "Vault file safety").
//!
//! - Writes are atomic: temp file in the same directory, fsync, rename over
//!   the original, then fsync the directory (Unix).
//! - Before overwriting, the current file is copied to
//!   `backups/<name>.bak.<UTC timestamp>` and old backups are pruned.
//! - Saves check a [`Fingerprint`] of the file taken when it was loaded, so a
//!   change made by another program (e.g. a sync client) is never silently
//!   overwritten.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

/// Default number of rolling backups kept next to the vault.
pub const DEFAULT_BACKUP_COUNT: usize = 10;
const BACKUP_DIR: &str = "backups";
/// Largest vault file read or written. Far above any real vault, so that a
/// planted file can't fill the memory.
pub const MAX_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Length of a `utc_timestamp`: `YYYYMMDDTHHMMSSmmmZ`.
const STAMP_LEN: usize = 19;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("vault file I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("the vault file was changed by another program since it was opened")]
    ChangedOnDisk,
    #[error("the vault file is too large (over 256 MiB)")]
    TooLarge,
    #[error("a file already exists at that path")]
    AlreadyExists,
    #[error("the vault path must name a file")]
    InvalidPath,
}

/// SHA-256 of a file's bytes, recorded when it is read or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Read a vault file and fingerprint it.
pub fn read(path: &Path) -> Result<(Vec<u8>, Fingerprint), StoreError> {
    let bytes = read_limited(path, MAX_FILE_BYTES)?;
    let fingerprint = Fingerprint::of(&bytes);
    Ok((bytes, fingerprint))
}

/// Read at most `limit` bytes. Counts what is read rather than trusting the
/// file's stated size, which is 0 for devices and pipes.
fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>, StoreError> {
    let file = File::open(path)?;
    let size = usize::try_from(file.metadata()?.len()).unwrap_or(usize::MAX);
    if size > limit {
        return Err(StoreError::TooLarge);
    }
    let mut bytes = Vec::with_capacity(size + 1);
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(StoreError::TooLarge);
    }
    Ok(bytes)
}

/// Write a brand-new vault file. Fails if something already exists there.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<Fingerprint, StoreError> {
    if path.try_exists()? {
        return Err(StoreError::AlreadyExists);
    }
    replace_atomically(path, bytes)?;
    Ok(Fingerprint::of(bytes))
}

/// Atomically replace an existing vault file, keeping `backups` old copies.
///
/// `expected` is the fingerprint from when the file was loaded (or last
/// saved). If the file on disk no longer matches, nothing is written and
/// [`StoreError::ChangedOnDisk`] is returned. Pass `None` only when the user
/// has explicitly chosen to overwrite.
pub fn write(
    path: &Path,
    bytes: &[u8],
    expected: Option<&Fingerprint>,
    backups: usize,
) -> Result<Fingerprint, StoreError> {
    let current = match read_limited(path, MAX_FILE_BYTES) {
        Ok(current) => Some(current),
        Err(StoreError::Io(e)) if e.kind() == io::ErrorKind::NotFound => None,
        // We never write one this large.
        Err(StoreError::TooLarge) if expected.is_some() => return Err(StoreError::ChangedOnDisk),
        Err(e) => return Err(e),
    };
    if let Some(expected) = expected
        && current.as_deref().map(Fingerprint::of).as_ref() != Some(expected)
    {
        return Err(StoreError::ChangedOnDisk);
    }
    if let (Some(current), true) = (&current, backups > 0) {
        write_backup(path, current, backups)?;
    }
    replace_atomically(path, bytes)?;
    Ok(Fingerprint::of(bytes))
}

/// Backups of `path`, oldest first.
pub fn list_backups(path: &Path) -> Result<Vec<PathBuf>, StoreError> {
    Ok(backups_with_keys(path)?
        .into_iter()
        .map(|(_, p)| p)
        .collect())
}

/// Delete every backup of `path`. Returns how many there were.
pub fn delete_backups(path: &Path) -> Result<usize, StoreError> {
    let backups = list_backups(path)?;
    for backup in &backups {
        fs::remove_file(backup)?;
    }
    Ok(backups.len())
}

/// A backup's position in time: its timestamp, then a counter that orders
/// several backups made within the same millisecond.
type BackupKey = (String, u32);

/// Backups with their parsed keys, oldest first. Sorted by the parsed key,
/// not the file name, so `-10` comes after `-9`.
fn backups_with_keys(path: &Path) -> Result<Vec<(BackupKey, PathBuf)>, StoreError> {
    let (dir, name) = split(path)?;
    let prefix = format!("{name}.bak.");
    let mut backups = Vec::new();
    match fs::read_dir(dir.join(BACKUP_DIR)) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let file_name = entry.file_name();
                if let Some(key) = file_name
                    .to_str()
                    .and_then(|n| n.strip_prefix(&prefix))
                    .and_then(parse_backup_suffix)
                {
                    backups.push((key, entry.path()));
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    backups.sort();
    Ok(backups)
}

/// `<stamp>` or `<stamp>-<n>`. The stamp is fixed-width, so comparing stamps
/// as strings compares them as times.
fn parse_backup_suffix(suffix: &str) -> Option<BackupKey> {
    let (stamp, n) = match suffix.split_once('-') {
        Some((stamp, n)) => (stamp, n.parse().ok()?),
        None => (suffix, 0),
    };
    (stamp.len() == STAMP_LEN && stamp.ends_with('Z')).then(|| (stamp.to_owned(), n))
}

fn write_backup(path: &Path, current: &[u8], keep: usize) -> Result<(), StoreError> {
    let (dir, name) = split(path)?;
    let backup_dir = dir.join(BACKUP_DIR);
    create_private_dir(&backup_dir)?;

    // The new backup must sort after every existing one, even if this save
    // lands in the same millisecond or the clock went backwards. (Reusing a
    // free name instead would let a pruned name come back as the "oldest".)
    let stamp = utc_timestamp(SystemTime::now());
    let (stamp, n) = match backups_with_keys(path)?.pop() {
        Some(((newest, newest_n), _)) if newest >= stamp => (newest, newest_n + 1),
        _ => (stamp, 0),
    };
    let file_name = if n == 0 {
        format!("{name}.bak.{stamp}")
    } else {
        format!("{name}.bak.{stamp}-{n}")
    };
    replace_atomically(&backup_dir.join(file_name), current)?;

    let backups = list_backups(path)?;
    for old in &backups[..backups.len().saturating_sub(keep)] {
        fs::remove_file(old)?;
    }
    Ok(())
}

/// Write to a temp file beside `path`, fsync, then rename over `path`.
fn replace_atomically(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(StoreError::TooLarge); // it couldn't be opened again
    }
    let (dir, name) = split(path)?;
    let tmp = dir.join(format!("{name}.tmp"));
    let result = (|| {
        let mut file = open_private(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        sync_dir(dir)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(StoreError::Io)
}

fn split(path: &Path) -> Result<(&Path, &str), StoreError> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(StoreError::InvalidPath)?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok((dir, name))
}

/// Creates a file that must not exist yet, for writing by this user only.
pub type FileCreator = fn(&Path) -> io::Result<File>;

static FILE_CREATOR: OnceLock<FileCreator> = OnceLock::new();

/// Choose how vault files and backups are created, for access rules that
/// need OS calls (Windows). Without one, they are private only on Unix.
/// Only the first call counts; make it at startup.
pub fn set_file_creator(creator: FileCreator) {
    let _ = FILE_CREATOR.set(creator);
}

/// Create a file readable only by the current user. Anything already
/// there is removed rather than reused: a leftover would keep its looser
/// permissions, and a planted symlink would redirect the write.
fn open_private(path: &Path) -> io::Result<File> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    if let Some(create) = FILE_CREATOR.get() {
        return create(path);
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

/// Make a rename durable. Windows has no directory fsync; NTFS journals the
/// rename itself.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// `YYYYMMDDTHHMMSSmmmZ`: sortable, and valid in Windows file names.
fn utc_timestamp(time: SystemTime) -> String {
    let since_epoch = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = since_epoch.as_secs();
    let (year, month, day) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        since_epoch.subsec_millis()
    )
}

/// `YYYY-MM-DD` for a time in Unix seconds, for file names.
pub fn utc_date(unix_secs: u64) -> String {
    let (year, month, day) = civil_from_days((unix_secs / 86_400) as i64);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Days since 1970-01-01 to a proleptic Gregorian (year, month, day).
/// Howard Hinnant's `civil_from_days`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn timestamps_format_correctly() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(951_868_799), "2000-02-29");
        assert_eq!(utc_timestamp(UNIX_EPOCH), "19700101T000000000Z");
        // 2000-02-29 12:34:56.789 UTC (leap day)
        let t = UNIX_EPOCH + Duration::from_millis(951_827_696_789);
        assert_eq!(utc_timestamp(t), "20000229T123456789Z");
        let t = UNIX_EPOCH + Duration::from_secs(1_798_761_599); // 2026-12-31 23:59:59
        assert_eq!(utc_timestamp(t), "20261231T235959000Z");
    }

    #[test]
    fn oversized_files_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.vault");
        fs::write(&path, [0u8; 100]).unwrap();
        assert_eq!(read_limited(&path, 100).unwrap().len(), 100);
        assert!(matches!(read_limited(&path, 99), Err(StoreError::TooLarge)));
        // No size to go by, and it never ends.
        #[cfg(unix)]
        assert!(matches!(
            read_limited(Path::new("/dev/zero"), 1000),
            Err(StoreError::TooLarge)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn planted_temp_files_are_not_reused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.vault");
        let tmp = dir.path().join("v.vault.tmp");
        let victim = dir.path().join("victim");
        fs::write(&victim, b"precious").unwrap();
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();
        write(&path, b"one", None, 0).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
        assert!(!fs::symlink_metadata(&path).unwrap().is_symlink());

        fs::write(&tmp, b"loose").unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o666)).unwrap();
        write(&path, b"two", None, 0).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn write_new_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.vault");
        let fp = write_new(&path, b"one").unwrap();
        assert_eq!(fp, Fingerprint::of(b"one"));
        assert!(matches!(
            write_new(&path, b"two"),
            Err(StoreError::AlreadyExists)
        ));
        assert_eq!(fs::read(&path).unwrap(), b"one");
    }

    #[test]
    fn write_replaces_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.vault");
        let fp = write_new(&path, b"one").unwrap();
        let fp = write(&path, b"two", Some(&fp), 0).unwrap();
        assert_eq!(read(&path).unwrap(), (b"two".to_vec(), fp));
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["v.vault"]);
    }

    #[test]
    fn write_detects_external_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.vault");
        let fp = write_new(&path, b"mine").unwrap();
        fs::write(&path, b"synced from elsewhere").unwrap();
        assert!(matches!(
            write(&path, b"new", Some(&fp), 3),
            Err(StoreError::ChangedOnDisk)
        ));
        assert_eq!(fs::read(&path).unwrap(), b"synced from elsewhere");
        assert!(list_backups(&path).unwrap().is_empty());

        fs::remove_file(&path).unwrap();
        assert!(matches!(
            write(&path, b"new", Some(&fp), 3),
            Err(StoreError::ChangedOnDisk)
        ));

        // An explicit overwrite skips the check.
        write(&path, b"forced", None, 3).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"forced");
    }

    #[test]
    fn keeps_the_newest_backups() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.vault");
        let mut fp = write_new(&path, b"v0").unwrap();
        for i in 1..=5 {
            fp = write(&path, format!("v{i}").as_bytes(), Some(&fp), 3).unwrap();
        }
        let backups = list_backups(&path).unwrap();
        let contents: Vec<_> = backups.iter().map(|p| fs::read(p).unwrap()).collect();
        assert_eq!(contents, [b"v2", b"v3", b"v4"]);
        assert_eq!(fs::read(&path).unwrap(), b"v5");
    }

    #[test]
    fn backups_made_in_the_same_millisecond_stay_ordered() {
        // Many saves in a tight loop share timestamps; the newest must never
        // be pruned, and ordering must survive counters past 9.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.vault");
        let mut fp = write_new(&path, b"v0").unwrap();
        for i in 1..=25 {
            fp = write(&path, format!("v{i}").as_bytes(), Some(&fp), 3).unwrap();
        }
        let contents: Vec<_> = list_backups(&path)
            .unwrap()
            .iter()
            .map(|p| fs::read(p).unwrap())
            .collect();
        assert_eq!(
            contents,
            [b"v22".to_vec(), b"v23".to_vec(), b"v24".to_vec()]
        );
    }

    #[test]
    fn backup_names_sort_by_time_then_counter() {
        let stamp = "20261211T081811313Z";
        assert_eq!(parse_backup_suffix(stamp), Some((stamp.to_owned(), 0)));
        assert_eq!(
            parse_backup_suffix(&format!("{stamp}-10")),
            Some((stamp.to_owned(), 10))
        );
        assert!(
            parse_backup_suffix(&format!("{stamp}-10"))
                > parse_backup_suffix(&format!("{stamp}-9"))
        );
        assert_eq!(parse_backup_suffix("not-a-backup"), None);
        assert_eq!(parse_backup_suffix(&format!("{stamp}.tmp")), None);
        assert_eq!(utc_timestamp(SystemTime::now()).len(), STAMP_LEN);
    }

    #[test]
    fn backups_are_per_vault_file() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.vault");
        let b = dir.path().join("b.vault");
        let fa = write_new(&a, b"a0").unwrap();
        let fb = write_new(&b, b"b0").unwrap();
        write(&a, b"a1", Some(&fa), 1).unwrap();
        write(&b, b"b1", Some(&fb), 1).unwrap();
        assert_eq!(list_backups(&a).unwrap().len(), 1);
        assert_eq!(fs::read(&list_backups(&b).unwrap()[0]).unwrap(), b"b0");

        assert_eq!(delete_backups(&a).unwrap(), 1);
        assert!(list_backups(&a).unwrap().is_empty());
        assert_eq!(list_backups(&b).unwrap().len(), 1, "b's are untouched");
        assert_eq!(fs::read(&a).unwrap(), b"a1");
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.vault");
        let fp = write_new(&path, b"x").unwrap();
        write(&path, b"y", Some(&fp), 1).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir.path().join(BACKUP_DIR)), 0o700);
        assert_eq!(mode(&list_backups(&path).unwrap()[0]), 0o600);
    }
}
