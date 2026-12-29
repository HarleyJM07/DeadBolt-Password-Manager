//! Tauri shell around `vault-core`. See SPEC.md §3: decrypted data stays in
//! Rust, and the webview gets metadata plus explicitly revealed fields only.

mod browser;
#[cfg(fuzzing)]
pub use browser::fuzzing;
mod clipboard;
mod commands;
mod connected;
mod dto;
mod error;
mod files;
mod helper;
mod history;
mod instance;
mod key_memory;
mod navigation;
mod password;
mod private_file;
mod questions;
mod quick_unlock;
mod state;
mod throttle;
mod tray;
mod updates;

use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use tauri::{Emitter, Manager};

/// Event sent to the UI when the backend locks the vault by itself.
pub const LOCKED_EVENT: &str = "vault-locked";

/// How often the idle check runs. Auto-lock fires within this much of the
/// configured timeout.
const IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Wait before watching for OS events again after that failed (D-Bus
/// restarted, no logind).
const WATCH_RETRY: Duration = Duration::from_secs(30);

/// A second copy was started: hide its window, bring up the first one's, and
/// quit before it starts any background work.
fn already_running(app: &tauri::AppHandle, data_dir: PathBuf) {
    use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
    let app = app.clone();
    thread::spawn(move || {
        if browser::show_running_copy(data_dir) {
            return app.exit(0);
        }
        let handle = app.clone();
        app.dialog()
            .message("DeadBolt is already running. Switch to its window to use it.")
            .title("DeadBolt")
            .kind(MessageDialogKind::Info)
            .show(move |_| handle.exit(0));
    });
}

pub fn run() {
    // Linux debug builds stay dumpable so a debugger can attach. On Windows a
    // debugger that starts the app isn't affected, and hardening debug builds
    // lets the end-to-end tests show that WebView2 copes with it.
    #[cfg(any(windows, not(debug_assertions)))]
    if let Err(e) = platform::harden_process() {
        // Not fatal: the vault is still encrypted at rest. Say why on stderr.
        #[allow(clippy::print_stderr)]
        {
            eprintln!("warning: could not protect the app's memory: {e}");
        }
    }
    key_memory::install();
    vault_core::store::set_file_creator(platform::create_private_file);
    let mut context = tauri::generate_context!();
    navigation::cut_off_network(context.config_mut());
    tauri::Builder::default()
        .plugin(navigation::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .on_window_event(tray::on_window_event)
        .on_menu_event(tray::on_menu)
        .on_tray_icon_event(tray::on_click)
        .setup(|app| {
            let config_path = app
                .path()
                .app_config_dir()
                .ok()
                .map(|d| d.join("config.json"));
            // Local, not roaming: quick-unlock data must stay on this device.
            let quick_unlock_path = app
                .path()
                .app_local_data_dir()
                .ok()
                .map(|dir| dir.join("quick-unlock.json"));
            let history_path = quick_unlock_path
                .as_ref()
                .map(|p| p.with_file_name("history.json"));
            let browsers_path = quick_unlock_path
                .as_ref()
                .map(|p| p.with_file_name("browsers.json"));
            app.manage(state::AppState::load(
                config_path,
                quick_unlock_path,
                history_path,
                browsers_path,
            ));
            app.manage(updates::Updates::default());

            if let Ok(dir) = app.path().app_local_data_dir() {
                match instance::acquire(&dir.join("instance.lock")) {
                    Ok(Some(lock)) => {
                        app.manage(lock);
                        let handle = app.handle().clone();
                        // Without it, a second copy says that DeadBolt is
                        // already running instead.
                        if let Ok(on) = browser::listen(dir, handle) {
                            app.manage(on);
                        }
                    }
                    Ok(None) => {
                        already_running(app.handle(), dir);
                        return Ok(());
                    }
                    // Can't tell (odd filesystem): carry on.
                    Err(_) => {}
                }
            }
            tray::update(app.handle());
            // Without it, the extension says that it can't reach DeadBolt.
            let _ = helper::update(app.handle());

            tauri::async_runtime::spawn(updates::check_on_startup(app.handle().clone()));

            let handle = app.handle().clone();
            thread::spawn(move || {
                loop {
                    thread::sleep(IDLE_CHECK_INTERVAL);
                    if handle.state::<state::AppState>().lock_if_idle() {
                        let _ = handle.emit(LOCKED_EVENT, "idle");
                    }
                }
            });

            // Lock when the OS session locks or the machine is about to
            // sleep. If notifications are unavailable (no logind, say),
            // idle auto-lock still applies.
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    let handle = handle.clone();
                    let watch = platform::watch(move |event| {
                        if handle.state::<state::AppState>().lock() {
                            let reason = match event {
                                platform::OsEvent::SessionLocked => "session-locked",
                                platform::OsEvent::Suspending => "suspending",
                            };
                            let _ = handle.emit(LOCKED_EVENT, reason);
                        }
                    });
                    // Ok: it carries on by itself (Windows).
                    if watch.await.is_ok() {
                        break;
                    }
                    // On a blocking thread, since tokio isn't a dependency here.
                    let _ =
                        tauri::async_runtime::spawn_blocking(|| thread::sleep(WATCH_RETRY)).await;
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_status,
            commands::choose_file,
            commands::create_vault,
            commands::open_vault,
            commands::unlock,
            commands::lock,
            commands::overwrite_vault_file,
            commands::accept_older_version,
            commands::list_entries,
            commands::list_folders,
            commands::list_tags,
            commands::get_entry,
            commands::reveal_field,
            commands::save_entry,
            commands::set_favorite,
            commands::trash_entry,
            commands::restore_entry,
            commands::delete_entry,
            commands::empty_trash,
            commands::create_folder,
            commands::rename_folder,
            commands::delete_folder,
            commands::generate_password,
            commands::generate_passphrase,
            commands::copy_field,
            commands::copy_text,
            commands::report_activity,
            commands::get_settings,
            commands::update_settings,
            commands::quick_unlock_status,
            commands::enable_quick_unlock,
            commands::disable_quick_unlock,
            commands::quick_unlock,
            commands::browser_status,
            commands::enable_browser_extension,
            commands::disable_browser_extension,
            commands::disconnect_browser,
            commands::browser_question,
            commands::answer_browser_question,
            commands::has_recovery_key,
            commands::create_recovery_key,
            commands::replace_recovery_key,
            commands::remove_recovery_key,
            commands::unlock_with_recovery_key,
            commands::change_master_password,
            commands::password_strength,
            commands::delete_backups,
            commands::get_unlock_cost,
            commands::set_unlock_cost,
            commands::import_preview,
            commands::import_commit,
            commands::import_cancel,
            commands::export_backup,
            commands::update_status,
            commands::check_for_updates,
            commands::install_update,
        ])
        .build(context)
        .expect("error while starting the application")
        .run(|app, event| {
            // The timer that clears a copied secret ends with the process.
            if let tauri::RunEvent::Exit = event {
                app.state::<state::AppState>().lock_before_exit();
            }
        });
}
