//! Tells the user's browsers where the helper is (SPEC.md §12, "Installing
//! the helper"), for this user only and only while the extension is on.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use browser_host::APP_ID;
use serde::Serialize;
use tauri::utils::config::BundleType;
use tauri::utils::platform::bundle_type;
use tauri::{AppHandle, Manager};

use crate::private_file::write_json;
use crate::state::AppState;

const HELPER: &str = if cfg!(windows) {
    "deadbolt-browser.exe"
} else {
    "deadbolt-browser"
};

/// The only extension that browsers let start the helper. Debug builds take
/// the one with the key in `extension/dev-key.pub`. Nothing is published
/// yet, so release builds take none.
const EXTENSION: Option<&str> = if cfg!(debug_assertions) {
    Some("pikooapnlagpdlonlnijiimdnbamogpb")
} else {
    None
};

/// Whether there is an extension to turn on.
pub fn available() -> bool {
    EXTENSION.is_some()
}

/// What browsers read to find the helper.
#[derive(Serialize)]
struct HostManifest {
    name: &'static str,
    description: &'static str,
    path: PathBuf,
    r#type: &'static str,
    allowed_origins: [String; 1],
}

/// Register the helper, or remove it, to match the setting. Also done at
/// every start, since an update can change the helper or its place.
pub fn update(app: &AppHandle) -> io::Result<()> {
    let path = app.path();
    let data_dir = path.app_local_data_dir().map_err(io::Error::other)?;
    let on = app.state::<AppState>().config().browser_extension;
    let (true, Some(extension)) = (on, EXTENSION) else {
        return unregister(&path.config_dir().map_err(io::Error::other)?, &data_dir);
    };
    // Inside an AppImage too, unlike `tauri::process::current_binary`.
    let app_path = tauri::utils::platform::current_exe()?;
    // On Windows that is a `\\?\` path. Chrome can start the helper through
    // cmd.exe, which doesn't take those.
    let packaged = dunce::simplified(&app_path).with_file_name(HELPER);
    // An AppImage is somewhere else at every start, so it can't stay there.
    let helper = if bundle_type() == Some(BundleType::AppImage) {
        copy_helper(&packaged, &data_dir)?
    } else {
        packaged.metadata()?;
        packaged
    };
    let manifest = HostManifest {
        name: APP_ID,
        description: "Lets the DeadBolt extension reach DeadBolt",
        path: helper,
        r#type: "stdio",
        allowed_origins: [format!("chrome-extension://{extension}/")],
    };
    register(
        &manifest,
        &path.config_dir().map_err(io::Error::other)?,
        &data_dir,
    )
}

/// Keep a copy of `packaged` in `dir`, unless it is already there. A copy in
/// use is replaced, not written to.
fn copy_helper(packaged: &Path, dir: &Path) -> io::Result<PathBuf> {
    let copy = dir.join(HELPER);
    let new = fs::read(packaged)?;
    if fs::read(&copy).is_ok_and(|old| old == new) {
        return Ok(copy);
    }
    let tmp = dir.join(format!("{HELPER}.tmp"));
    let _ = fs::remove_file(&tmp);
    {
        use std::io::Write;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o700);
        let mut file = options.open(&tmp)?;
        file.write_all(&new)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, &copy)?;
    Ok(copy)
}

/// Browsers look in their own settings folder, so only those that have one.
#[cfg(not(windows))]
fn manifests(config_dir: &Path) -> impl Iterator<Item = PathBuf> {
    ["google-chrome", "chromium"]
        .map(|browser| config_dir.join(browser))
        .into_iter()
        .filter(|dir| dir.is_dir())
        .map(|dir| dir.join(format!("NativeMessagingHosts/{APP_ID}.json")))
}

#[cfg(not(windows))]
fn register(manifest: &HostManifest, config_dir: &Path, _data_dir: &Path) -> io::Result<()> {
    manifests(config_dir).try_for_each(|path| write_json(&path, manifest))
}

#[cfg(not(windows))]
fn unregister(config_dir: &Path, data_dir: &Path) -> io::Result<()> {
    manifests(config_dir).try_for_each(|path| remove(&path))?;
    remove(&data_dir.join(HELPER))
}

/// Browsers look in the registry for the manifest's path.
#[cfg(windows)]
fn keys() -> [String; 2] {
    [r"Google\Chrome", "Chromium"]
        .map(|browser| format!(r"Software\{browser}\NativeMessagingHosts\{APP_ID}"))
}

#[cfg(windows)]
const MANIFEST: &str = "browser-host.json";

#[cfg(windows)]
fn register(manifest: &HostManifest, _config_dir: &Path, data_dir: &Path) -> io::Result<()> {
    let path = data_dir.join(MANIFEST);
    write_json(&path, manifest)?;
    let path = path.to_str().ok_or(io::ErrorKind::InvalidFilename)?;
    keys()
        .iter()
        .try_for_each(|key| platform::registry::set_user_key(key, path))
}

#[cfg(windows)]
fn unregister(_config_dir: &Path, data_dir: &Path) -> io::Result<()> {
    keys()
        .iter()
        .try_for_each(|key| platform::registry::delete_user_key(key))?;
    remove(&data_dir.join(MANIFEST))
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_copy_follows_the_packaged_helper() {
        let dir = tempfile::tempdir().unwrap();
        let packaged = dir.path().join("packaged");
        for version in ["one", "two", "two"] {
            fs::write(&packaged, version).unwrap();
            let copy = copy_helper(&packaged, dir.path()).unwrap();
            assert_eq!(fs::read_to_string(&copy).unwrap(), version);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&copy).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o700);
            }
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn only_browsers_that_are_there_are_told_and_only_our_file_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        let hosts = config.join("chromium/NativeMessagingHosts");
        fs::create_dir_all(&hosts).unwrap();
        fs::write(hosts.join("other.json"), "{}").unwrap();
        let manifest = HostManifest {
            name: APP_ID,
            description: "test",
            path: "/x/deadbolt-browser".into(),
            r#type: "stdio",
            allowed_origins: ["chrome-extension://abc/".into()],
        };
        register(&manifest, &config, dir.path()).unwrap();
        assert!(!config.join("google-chrome").exists());
        let ours = hosts.join(format!("{APP_ID}.json"));
        let written: serde_json::Value = serde_json::from_slice(&fs::read(&ours).unwrap()).unwrap();
        assert_eq!(
            written,
            serde_json::json!({
                "name": APP_ID,
                "description": "test",
                "path": "/x/deadbolt-browser",
                "type": "stdio",
                "allowed_origins": ["chrome-extension://abc/"],
            })
        );

        for _ in 0..2 {
            unregister(&config, dir.path()).unwrap();
            assert!(!ours.exists() && hosts.join("other.json").exists());
        }
    }
}
