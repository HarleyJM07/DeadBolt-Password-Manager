import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { emit } from "@tauri-apps/api/event";
import { expect, test, vi } from "vitest";
import Settings from "./Settings";
import { BROWSER_EVENT, type BrowserStatus, type ImportSummary } from "../types";
import { MAIN_SCREEN, SETTINGS, apiError, mockBackend } from "../test/backend";

async function open(handlers: Record<string, unknown> = {}) {
  const backend = mockBackend({
    ...MAIN_SCREEN,
    get_settings: SETTINGS,
    get_unlock_cost: { memoryMib: 256, passes: 3 },
    has_recovery_key: false,
    quick_unlock_status: { available: "secretService", enabled: false, ready: false },
    ...handlers,
  });
  const onImported = vi.fn();
  render(<Settings onError={(e) => expect.fail(JSON.stringify(e))} onImported={onImported} />);
  await screen.findByText(/256 MiB of memory and 3 passes/);
  await screen.findByText("Recovery key");
  return { backend, onImported, user: userEvent.setup() };
}
const row = (label: string) => within(screen.getByText(label, { selector: ".form-row > .row-label" }).parentElement!);

test("a changed setting is saved together with the others", async () => {
  const { backend, user } = await open({
    update_settings: ({ settings }: Record<string, unknown>) => settings,
  });
  await user.selectOptions(screen.getByLabelText("Lock after"), "15");
  await screen.findByText("Saved");
  expect(backend.args("update_settings")).toEqual([{ settings: { ...SETTINGS, autoLockMinutes: 15 } }]);
});

test("keeping DeadBolt running is off until chosen", async () => {
  const { backend, user } = await open({
    update_settings: ({ settings }: Record<string, unknown>) => settings,
  });
  const box = screen.getByRole<HTMLInputElement>("checkbox", { name: "Keep DeadBolt running in the tray" });
  expect(box.checked).toBe(false);
  await user.click(box);
  await screen.findByText("Saved");
  expect(box.checked).toBe(true);
  expect(backend.args("update_settings")).toEqual([{ settings: { ...SETTINGS, keepRunning: true } }]);
});

test("changing the unlock time needs the right password and re-checks quick unlock", async () => {
  const { backend, user } = await open({
    set_unlock_cost: ({ password }: Record<string, unknown>) => {
      if (password !== "right") throw apiError("wrongPassword");
      return { memoryMib: 512, passes: 9 };
    },
  });
  await user.click(row("Unlock time").getByRole("button", { name: "Change…" }));
  const submit = screen.getByRole("button", { name: "Change unlock time" });
  expect(submit).toHaveProperty("disabled", true);
  await user.selectOptions(screen.getByLabelText("Time to unlock on this computer"), "2");
  const password = screen.getByLabelText("Master password", { selector: "input" });
  await user.type(password, "wrong");
  await user.click(submit);
  await screen.findByText("Your master password is wrong.");

  await user.clear(password);
  await user.type(password, "right");
  await user.click(submit);
  await screen.findByText(/512 MiB of memory and 9 passes/);
  expect(screen.getByText("Unlock time changed")).toBeTruthy();
  expect(backend.args("set_unlock_cost").at(-1)).toEqual({ password: "right", seconds: 2 });
  await waitFor(() => expect(backend.args("quick_unlock_status")).toHaveLength(2));
});

test("an unlock time that changes nothing says so and leaves quick unlock alone", async () => {
  const { backend, user } = await open({ set_unlock_cost: { memoryMib: 256, passes: 3 } });
  await user.click(row("Unlock time").getByRole("button", { name: "Change…" }));
  await user.type(screen.getByLabelText("Master password", { selector: "input" }), "right{Enter}");
  await screen.findByText("No change needed");
  expect(backend.args("quick_unlock_status")).toHaveLength(1);
});

test("a backup is exported with its own password, to a .vault file", async () => {
  const { backend, user } = await open({
    choose_file: "/media/usb/backup.vault",
    export_backup: null,
    password_strength: 3,
  });
  await user.click(screen.getByRole("button", { name: "Export encrypted backup…" }));
  await user.type(screen.getByLabelText("Your master password"), "right");
  await user.type(screen.getByLabelText("Backup password"), "backup password");
  await user.type(screen.getByLabelText("Confirm backup password"), "backup password{Enter}");
  await screen.findByText("Backup saved and checked: /media/usb/backup.vault");
  expect(backend.args("choose_file")).toEqual([{ purpose: "exportBackup" }]);
  expect(backend.args("export_backup")).toEqual([
    { master: "right", password: "backup password", acceptWeak: false },
  ]);
});

test("replacing or removing the recovery key needs the right password", async () => {
  let has = true;
  const checked = (result: () => unknown) => ({ password }: Record<string, unknown>) => {
    if (password !== "right") throw apiError("wrongPassword");
    return result();
  };
  const { backend, user } = await open({
    has_recovery_key: () => has,
    replace_recovery_key: checked(() => "NEWK-EYYY"),
    remove_recovery_key: checked(() => void (has = false)),
  });
  const password = () => screen.getByLabelText("Master password", { selector: "input" });
  await user.click(row("Recovery key").getByRole("button", { name: "Replace…" }));
  await user.type(password(), "wrong{Enter}");
  await screen.findByText("Your master password is wrong.");
  await user.clear(password());
  await user.type(password(), "right{Enter}");
  await screen.findByText("NEWK-EYYY");
  await waitFor(() => expect(backend.args("quick_unlock_status")).toHaveLength(2));
  await user.click(screen.getByRole("checkbox", { name: /written down/ }));
  await user.click(screen.getByRole("button", { name: "Done" }));

  await user.click(row("Recovery key").getByRole("button", { name: "Remove…" }));
  await user.type(password(), "right{Enter}");
  await screen.findByRole("button", { name: "Create recovery key" });
  expect(backend.args("remove_recovery_key")).toEqual([{ password: "right" }]);
});

test("turning on quick unlock needs the master password", async () => {
  let enabled = false;
  const { backend, user } = await open({
    quick_unlock_status: () => ({ available: "secretService", enabled, ready: enabled }),
    enable_quick_unlock: ({ password }: Record<string, unknown>) => {
      if (password === "cancel") throw apiError("cancelled");
      if (password !== "right") throw apiError("wrongPassword");
      enabled = true;
    },
    disable_quick_unlock: () => void (enabled = false),
  });
  const box = () => screen.getByRole("checkbox", { name: /Unlock with/ });
  const password = () => screen.findByLabelText("Master password", { selector: "input" });
  await user.click(box());
  expect(backend.args("enable_quick_unlock")).toHaveLength(0);
  await user.type(await password(), "wrong{Enter}");
  await screen.findByText("Your master password is wrong.");
  // Closing the OS prompt just closes the form.
  await user.clear(await password());
  await user.type(await password(), "cancel{Enter}");
  await waitFor(() => expect(box()).toHaveProperty("checked", false));

  await user.click(box());
  await user.type(await password(), "right{Enter}");
  await screen.findByLabelText("Require the master password every");
  await user.click(box());
  await waitFor(() => expect(box()).toHaveProperty("checked", false));
  expect(backend.args("disable_quick_unlock")).toHaveLength(1);
});

test("the browser extension is turned on with the master password, and browsers can be disconnected", async () => {
  let status: BrowserStatus = { available: true, enabled: false, browsers: [] };
  const { backend, user } = await open({
    browser_status: () => status,
    enable_browser_extension: ({ password }: Record<string, unknown>) => {
      if (password !== "right") throw apiError("wrongPassword");
      status = { ...status, enabled: true };
    },
    disable_browser_extension: () => void (status = { ...status, enabled: false, browsers: [] }),
    disconnect_browser: () => void (status = { ...status, browsers: [] }),
  });
  const box = () => screen.getByRole("checkbox", { name: "Fill logins in Chrome and Chromium" });
  const password = () => screen.getByLabelText("Master password", { selector: "input" });
  await user.click(box());
  expect(backend.args("enable_browser_extension")).toHaveLength(0);
  await user.type(password(), "wrong{Enter}");
  await screen.findByText("Your master password is wrong.");
  await user.clear(password());
  await user.type(password(), "right{Enter}");
  await screen.findByText(/No browser is connected yet/);

  status = { ...status, browsers: [{ id: "b1", name: "Google Chrome", connectedAt: 1 }] };
  await act(() => emit(BROWSER_EVENT));
  await user.click(await screen.findByRole("button", { name: "Disconnect…" }));
  expect(backend.args("disconnect_browser")).toHaveLength(0);
  await user.click(screen.getByRole("button", { name: "Disconnect" }));
  await screen.findByText(/No browser is connected yet/);
  expect(backend.args("disconnect_browser")).toEqual([{ id: "b1" }]);

  await user.click(box());
  await waitFor(() => expect(box()).toHaveProperty("checked", false));
  expect(backend.args("disable_browser_extension")).toHaveLength(1);
});

test("without an extension to use, there is no setting for it", async () => {
  await open();
  expect(screen.queryByText("Browser extension")).toBeNull();
});

test("earlier versions are deleted only after asking", async () => {
  const { backend, user } = await open({ delete_backups: 10 });
  await user.click(screen.getByRole("button", { name: "Delete earlier versions…" }));
  expect(backend.args("delete_backups")).toHaveLength(0);
  await user.click(screen.getByRole("button", { name: "Delete copies" }));
  await screen.findByText("Deleted 10 earlier versions");
});

test("an import adds nothing until confirmed, then says to delete the export", async () => {
  const preview: ImportSummary = {
    source: "Bitwarden JSON",
    logins: 2,
    cards: 0,
    identities: 1,
    newFolders: 0,
    skipped: [{ name: "My note", reason: "secureNote" }],
    notes: { totpAsCustomField: 1, passkeysDropped: 0, passwordHistoryDropped: 0, linkedFieldsDropped: 0 },
  };
  const { backend, onImported, user } = await open({
    choose_file: "/tmp/export.json",
    import_preview: preview,
    import_commit: 3,
    import_cancel: null,
  });
  await user.click(screen.getByRole("button", { name: "Import from Bitwarden…" }));
  await screen.findByText("1 item won't be imported");
  expect(screen.getByText(/My note/).textContent).toContain("not supported yet");
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(backend.args("import_cancel")).toHaveLength(1);
  expect(backend.args("import_commit")).toHaveLength(0);

  await user.click(screen.getByRole("button", { name: "Import from Bitwarden…" }));
  await user.click(await screen.findByRole("button", { name: "Import 3 items" }));
  await screen.findByText("Imported 3 items.");
  expect(screen.getByText("Delete the export file now.")).toBeTruthy();
  expect(onImported).toHaveBeenCalledOnce();
});
