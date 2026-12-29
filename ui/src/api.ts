// Typed wrappers over the Rust commands (src-tauri/src/commands.rs).
// Tauri maps camelCase argument names here to snake_case parameters there.

import { invoke } from "@tauri-apps/api/core";
import type {
  ApiError,
  BrowserStatus,
  EntryInput,
  EntrySummary,
  EntryView,
  FieldRef,
  FilePurpose,
  Folder,
  Generated,
  PassphraseOptions,
  PasswordOptions,
  ImportSummary,
  OpenQuestion,
  QuickUnlockStatus,
  Settings,
  Status,
  UnlockCost,
  UpdateInfo,
  UpdateStatus,
} from "./types";

export function isApiError(e: unknown): e is ApiError {
  return typeof e === "object" && e !== null && "kind" in e && "message" in e;
}

export function errorMessage(e: unknown): string {
  if (isApiError(e)) return e.message;
  return e instanceof Error ? e.message : String(e);
}

export const api = {
  status: () => invoke<Status>("app_status"),
  /**
   * Shows a file dialog. Returns the chosen path, only to show it: the
   * command for that purpose uses the file by itself. Null if cancelled.
   */
  chooseFile: (purpose: FilePurpose) => invoke<string | null>("choose_file", { purpose }),
  /** `acceptWeak`: the user confirmed a password that is easy to guess. */
  createVault: (password: string, acceptWeak: boolean) =>
    invoke<void>("create_vault", { password, acceptWeak }),
  openVault: (password: string) => invoke<void>("open_vault", { password }),
  unlock: (password: string) => invoke<void>("unlock", { password }),
  lock: () => invoke<void>("lock"),
  overwriteVaultFile: () => invoke<void>("overwrite_vault_file"),
  acceptOlderVersion: () => invoke<void>("accept_older_version"),

  listEntries: (query: string | null, trash: boolean) =>
    invoke<EntrySummary[]>("list_entries", { query, trash }),
  listFolders: () => invoke<Folder[]>("list_folders"),
  listTags: () => invoke<string[]>("list_tags"),
  getEntry: (id: string) => invoke<EntryView>("get_entry", { id }),
  revealField: (id: string, field: FieldRef) => invoke<string>("reveal_field", { id, field }),

  saveEntry: (id: string | null, input: EntryInput) => invoke<string>("save_entry", { id, input }),
  setFavorite: (id: string, favorite: boolean) => invoke<void>("set_favorite", { id, favorite }),
  trashEntry: (id: string) => invoke<void>("trash_entry", { id }),
  restoreEntry: (id: string) => invoke<void>("restore_entry", { id }),
  deleteEntry: (id: string) => invoke<void>("delete_entry", { id }),
  emptyTrash: () => invoke<number>("empty_trash"),

  createFolder: (name: string, parentId: string | null) =>
    invoke<string>("create_folder", { name, parentId }),
  renameFolder: (id: string, name: string) => invoke<void>("rename_folder", { id, name }),
  deleteFolder: (id: string) => invoke<void>("delete_folder", { id }),

  generatePassword: (options: PasswordOptions) =>
    invoke<Generated>("generate_password", { options }),
  generatePassphrase: (options: PassphraseOptions) =>
    invoke<Generated>("generate_passphrase", { options }),

  /** Copies in Rust: the secret never passes through this webview. */
  copyField: (id: string, field: FieldRef) => invoke<void>("copy_field", { id, field }),
  copyText: (value: string) => invoke<void>("copy_text", { value }),
  reportActivity: () => invoke<void>("report_activity"),
  getSettings: () => invoke<Settings>("get_settings"),
  updateSettings: (settings: Settings) => invoke<Settings>("update_settings", { settings }),

  quickUnlockStatus: () => invoke<QuickUnlockStatus>("quick_unlock_status"),
  enableQuickUnlock: (password: string) => invoke<void>("enable_quick_unlock", { password }),
  disableQuickUnlock: () => invoke<void>("disable_quick_unlock"),
  quickUnlock: () => invoke<void>("quick_unlock"),

  browserStatus: () => invoke<BrowserStatus>("browser_status"),
  enableBrowserExtension: (password: string) => invoke<void>("enable_browser_extension", { password }),
  /** Also disconnects every browser. */
  disableBrowserExtension: () => invoke<void>("disable_browser_extension"),
  disconnectBrowser: (id: string) => invoke<void>("disconnect_browser", { id }),
  browserQuestion: () => invoke<OpenQuestion | null>("browser_question"),
  answerBrowserQuestion: (id: number, allow: boolean) =>
    invoke<void>("answer_browser_question", { id, allow }),

  hasRecoveryKey: () => invoke<boolean>("has_recovery_key"),
  /** Returns the new key, to show once. Like the two below, needs the master password. */
  createRecoveryKey: (password: string) => invoke<string>("create_recovery_key", { password }),
  /** The old key stops working. */
  replaceRecoveryKey: (password: string) => invoke<string>("replace_recovery_key", { password }),
  removeRecoveryKey: (password: string) => invoke<void>("remove_recovery_key", { password }),
  unlockWithRecoveryKey: (recoveryKey: string) =>
    invoke<void>("unlock_with_recovery_key", { recoveryKey }),
  /** If the vault has a recovery key, returns its replacement, to show once. */
  changeMasterPassword: (current: string | null, newPassword: string, acceptWeak: boolean) =>
    invoke<string | null>("change_master_password", { current, newPassword, acceptWeak }),
  /** How hard it is to guess, 0–4. */
  passwordStrength: (password: string) => invoke<number>("password_strength", { password }),
  /** Deletes the automatic copies of earlier versions; returns how many. */
  deleteBackups: () => invoke<number>("delete_backups"),
  getUnlockCost: () => invoke<UnlockCost>("get_unlock_cost"),
  /** Measures this computer, then re-keys the vault; takes a few seconds. */
  setUnlockCost: (password: string, seconds: number) =>
    invoke<UnlockCost>("set_unlock_cost", { password, seconds }),

  /** Rust reads and parses the file; returns only the preview. */
  importPreview: () => invoke<ImportSummary>("import_preview"),
  importCommit: () => invoke<number>("import_commit"),
  importCancel: () => invoke<void>("import_cancel"),
  /** `master` is the vault's own password, `password` the new one for the backup. */
  exportBackup: (master: string, password: string, acceptWeak: boolean) =>
    invoke<void>("export_backup", { master, password, acceptWeak }),
  updateStatus: () => invoke<UpdateStatus>("update_status"),
  checkForUpdates: () => invoke<UpdateInfo | null>("check_for_updates"),
  installUpdate: () => invoke<void>("install_update"),
};
