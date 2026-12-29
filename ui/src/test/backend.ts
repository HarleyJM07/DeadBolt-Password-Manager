import { mockIPC } from "@tauri-apps/api/mocks";
import type { ApiError, EntryView, Settings, Status } from "../types";

type Handler = (args: Record<string, unknown>) => unknown;

export interface Call {
  cmd: string;
  args: Record<string, unknown>;
}

/**
 * Stands in for the Rust side. Every command a test's UI may call must have
 * a handler (or a plain value to return): anything else is rejected and
 * recorded in `unexpected`.
 */
export function mockBackend(handlers: Record<string, Handler | unknown>) {
  const calls: Call[] = [];
  const unexpected: string[] = [];
  mockIPC(
    (cmd, payload) => {
      const args = (payload ?? {}) as Record<string, unknown>;
      calls.push({ cmd, args });
      if (!(cmd in handlers)) {
        unexpected.push(cmd);
        throw apiError("other", `no mock for ${cmd}`);
      }
      const h = handlers[cmd];
      return typeof h === "function" ? (h as Handler)(args) : h;
    },
    { shouldMockEvents: true },
  );
  return {
    calls,
    unexpected,
    /** Arguments of every call to `cmd`, in order. */
    args: (cmd: string) => calls.filter((c) => c.cmd === cmd).map((c) => c.args),
  };
}

export const apiError = (kind: ApiError["kind"], message = kind as string): ApiError => ({ kind, message });

/** A handler that fails the way a Rust command does. */
export const fails = (kind: ApiError["kind"], message?: string) => () => {
  throw apiError(kind, message);
};

export const status = (patch: Partial<Status> = {}): Status => ({
  state: "unlocked",
  vaultPath: "/home/me/my.vault",
  mustChangePassword: false,
  olderVersion: false,
  ...patch,
});

export const SETTINGS: Settings = {
  clipboardClearSeconds: 30,
  autoLockMinutes: 5,
  quickUnlockDays: 14,
  checkForUpdates: true,
  keepRunning: false,
};

export const loginView = (patch: Partial<EntryView> = {}): EntryView => ({
  id: "e1",
  entryType: "login",
  title: "GitHub",
  favorite: false,
  folderId: null,
  tags: [],
  createdAt: 1,
  updatedAt: 1,
  deletedAt: null,
  hasNotes: false,
  customFields: [],
  login: { username: "octocat", urls: ["https://github.com"], hasPassword: true },
  card: null,
  identity: null,
  ...patch,
});

/** What the main screen asks for as soon as it opens. */
export const MAIN_SCREEN = {
  list_entries: [],
  list_folders: [],
  list_tags: [],
  report_activity: null,
  browser_status: { available: false, enabled: false, browsers: [] },
  update_status: { currentVersion: "0.1.0", installMode: "inApp", lastCheck: 0, available: null },
};
