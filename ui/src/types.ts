// Mirrors src-tauri/src/dto.rs and vault-core's EntrySummary. Keep in sync.

export type VaultState = "noVault" | "locked" | "unlocked";
export type EntryType = "login" | "card" | "identity";

export interface Status {
  state: VaultState;
  vaultPath: string | null;
  /** Unlocked with the recovery key: a new master password must be set. */
  mustChangePassword: boolean;
  /** The unlocked file is an older version than one seen on this computer before. */
  olderVersion: boolean;
}

export interface EntrySummary {
  id: string;
  entryType: EntryType;
  title: string;
  subtitle: string;
  urlHost: string | null;
  folderId: string | null;
  tags: string[];
  favorite: boolean;
  createdAt: number;
  updatedAt: number;
  deletedAt: number | null;
}

export interface Folder {
  id: string;
  name: string;
  parentId: string | null;
}

export interface Address {
  line1: string;
  line2: string;
  city: string;
  region: string;
  postalCode: string;
  country: string;
}

export interface EntryView {
  id: string;
  entryType: EntryType;
  title: string;
  favorite: boolean;
  folderId: string | null;
  tags: string[];
  createdAt: number;
  updatedAt: number;
  deletedAt: number | null;
  hasNotes: boolean;
  customFields: { name: string; isSecret: boolean; value: string | null; hasValue: boolean }[];
  login: { username: string; urls: string[]; hasPassword: boolean } | null;
  card: {
    cardholderName: string;
    brand: string;
    expMonth: number | null;
    expYear: number | null;
    hasNumber: boolean;
    hasCvv: boolean;
    hasPin: boolean;
  } | null;
  identity: {
    honorific: string;
    firstName: string;
    middleName: string;
    lastName: string;
    email: string;
    phone: string;
    address: Address;
    hasDateOfBirth: boolean;
    hasPassportNumber: boolean;
    hasLicenseNumber: boolean;
    hasNationalId: boolean;
  } | null;
}

/** A secret field. Externally tagged, matching Rust's FieldRef. */
export type FieldRef =
  | "notes"
  | "password"
  | "cardNumber"
  | "cvv"
  | "pin"
  | "dateOfBirth"
  | "passportNumber"
  | "licenseNumber"
  | "nationalId"
  | { custom: number };

/** Secret inputs: null keeps the stored value; a string replaces it. */
export type SecretInput = string | null;

export interface EntryInput {
  title: string;
  favorite: boolean;
  folderId: string | null;
  tags: string[];
  notes: SecretInput;
  customFields: { name: string; isSecret: boolean; value: SecretInput; from: number | null }[];
  kind:
    | { login: { username: string; urls: string[]; password: SecretInput } }
    | {
        card: {
          cardholderName: string;
          brand: string;
          expMonth: number | null;
          expYear: number | null;
          number: SecretInput;
          cvv: SecretInput;
          pin: SecretInput;
        };
      }
    | {
        identity: {
          honorific: string;
          firstName: string;
          middleName: string;
          lastName: string;
          email: string;
          phone: string;
          address: Address;
          dateOfBirth: SecretInput;
          passportNumber: SecretInput;
          licenseNumber: SecretInput;
          nationalId: SecretInput;
        };
      };
}

export interface PasswordOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

export interface PassphraseOptions {
  words: number;
  separator: string;
  capitalize: boolean;
  includeNumber: boolean;
}

export interface Generated {
  value: string;
  entropyBits: number;
}

export interface Settings {
  /** 0 = only on lock. */
  clipboardClearSeconds: number;
  /** 0 = never. */
  autoLockMinutes: number;
  /** Quick unlock needs the master password again after this many days. */
  quickUnlockDays: number;
  /** Check for updates at startup, at most once a day. */
  checkForUpdates: boolean;
  /** Closing the window hides it instead of quitting. */
  keepRunning: boolean;
}

export type KeystoreKind = "windowsHello" | "secretService";

export type SkipReason = "secureNote" | "sshKey" | "deleted" | "unknownType";

/** Preview of an import; mirrors vault_core::import::ImportSummary. */
export interface ImportSummary {
  source: string;
  logins: number;
  cards: number;
  identities: number;
  newFolders: number;
  skipped: { name: string; reason: SkipReason }[];
  notes: {
    totpAsCustomField: number;
    passkeysDropped: number;
    passwordHistoryDropped: number;
    linkedFieldsDropped: number;
  };
}

/** The open vault's Argon2 settings. */
export interface UnlockCost {
  memoryMib: number;
  passes: number;
}

export interface QuickUnlockStatus {
  /** What this machine offers, if anything. */
  available: KeystoreKind | null;
  /** Turned on for the current vault. */
  enabled: boolean;
  /** Usable right now from the locked screen. */
  ready: boolean;
}

export const KEYSTORE_NAME: Record<KeystoreKind, string> = {
  windowsHello: "Windows Hello",
  secretService: "the system keyring",
};

export interface BrowserStatus {
  /** This build has an extension to work with. */
  available: boolean;
  enabled: boolean;
  /** `connectedAt` is in Unix seconds. */
  browsers: { id: string; name: string; connectedAt: number }[];
}

/** What a browser's request asks the user. Mirrors Rust's OpenQuestion. */
export interface OpenQuestion {
  id: number;
  question:
    | { connect: { browser: string } }
    | { fill: { title: string; username: string; site: string } };
}

/** Emitted when that question, or the list of connected browsers, changes. */
export const BROWSER_EVENT = "browser-changed";

/** Emitted by Rust when it locks the vault by itself (e.g. idle timeout). */
export const LOCKED_EVENT = "vault-locked";

/** Emitted when the startup update check finds a newer version. */
export const UPDATE_EVENT = "update-available";

export interface UpdateInfo {
  version: string;
  notes: string | null;
}

export interface UpdateStatus {
  currentVersion: string;
  /** "notifyOnly" for .deb/.rpm installs and dev builds. */
  installMode: "inApp" | "notifyOnly";
  /** Unix seconds; 0 if never. */
  lastCheck: number;
  available: UpdateInfo | null;
}

/** What a file is chosen for. Rust shows the dialog and remembers the file. */
export type FilePurpose = "createVault" | "openVault" | "exportBackup" | "importBitwarden";

export interface ApiError {
  kind:
    | "noVault"
    | "locked"
    | "mustChangePassword"
    | "notFound"
    | "wrongPassword"
    | "wrongRecoveryKey"
    | "changedOnDisk"
    | "alreadyExists"
    | "invalid"
    | "weakPassword"
    | "quickUnlockInvalid"
    | "quickUnlockNotReady"
    | "cancelled"
    | "unavailable"
    | "other";
  message: string;
}
