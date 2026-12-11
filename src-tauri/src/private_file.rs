//! Writing the app's own JSON files (settings, quick-unlock data): atomic,
//! and readable only by the current user on Unix. On Windows the files sit
//! in the user's profile, whose ACLs already keep other users out.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use serde::Serialize;

/// Replace `path` with `value` as JSON: write a 0600 temp file, sync it,
/// rename it over the old one. Also tightens an older, looser file, since
/// the rename swaps in the new file with its permissions.
pub fn write_json(path: &Path, value: &impl Serialize) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir)?;
    }
    let json = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    let mut tmp_name = path.as_os_str().to_owned();
    tmp_name.push(".tmp");
    let tmp = Path::new(&tmp_name);
    // A leftover temp file would keep its old mode: `mode` only applies on create.
    match fs::remove_file(tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(tmp)?;
    file.write_all(&json)?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_atomically_and_privately() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/config.json");
        write_json(&path, &serde_json::json!({ "a": 1 })).unwrap();
        assert_eq!(
            fs::read_to_string(&path)
                .unwrap()
                .replace(char::is_whitespace, ""),
            r#"{"a":1}"#
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);

            // An older world-readable file is replaced by a private one.
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            fs::write(dir.path().join("sub/config.json.tmp"), b"stale").unwrap();
            fs::set_permissions(
                dir.path().join("sub/config.json.tmp"),
                fs::Permissions::from_mode(0o666),
            )
            .unwrap();
            write_json(&path, &serde_json::json!({ "a": 2 })).unwrap();
            assert_eq!(mode(&path), 0o600);
            assert!(!dir.path().join("sub/config.json.tmp").exists());
        }
    }
}
