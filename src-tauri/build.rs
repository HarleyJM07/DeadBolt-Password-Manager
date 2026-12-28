/// Every IPC command. Listing them here makes Tauri generate an
/// `allow-<command>` permission for each, and refuse any command that a
/// capability file doesn't explicitly allow.
const COMMANDS: &[&str] = &[
    "app_status",
    "choose_file",
    "create_vault",
    "open_vault",
    "unlock",
    "lock",
    "overwrite_vault_file",
    "accept_older_version",
    "list_entries",
    "list_folders",
    "list_tags",
    "get_entry",
    "reveal_field",
    "save_entry",
    "set_favorite",
    "trash_entry",
    "restore_entry",
    "delete_entry",
    "empty_trash",
    "create_folder",
    "rename_folder",
    "delete_folder",
    "generate_password",
    "generate_passphrase",
    "copy_field",
    "copy_text",
    "report_activity",
    "get_settings",
    "update_settings",
    "quick_unlock_status",
    "enable_quick_unlock",
    "disable_quick_unlock",
    "quick_unlock",
    "has_recovery_key",
    "create_recovery_key",
    "replace_recovery_key",
    "remove_recovery_key",
    "unlock_with_recovery_key",
    "change_master_password",
    "password_strength",
    "delete_backups",
    "get_unlock_cost",
    "set_unlock_cost",
    "import_preview",
    "import_commit",
    "import_cancel",
    "export_backup",
    "update_status",
    "check_for_updates",
    "install_update",
];

fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("failed to run tauri-build");
}
