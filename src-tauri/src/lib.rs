//! Tauri shell around `vault-core`. See SPEC.md §3: decrypted data stays in
//! Rust, and the webview gets metadata plus explicitly revealed fields only.

mod commands;
mod dto;
mod error;
mod state;

use tauri::Manager;

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let config_path = app
                .path()
                .app_config_dir()
                .ok()
                .map(|d| d.join("config.json"));
            app.manage(state::AppState::load(config_path));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_status,
            commands::create_vault,
            commands::open_vault,
            commands::unlock,
            commands::lock,
            commands::overwrite_vault_file,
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
        ])
        .run(tauri::generate_context!())
        .expect("error while running the application");
}
