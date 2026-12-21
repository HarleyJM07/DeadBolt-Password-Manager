import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { emit } from "@tauri-apps/api/event";
import { expect, test } from "vitest";
import App from "./App";
import { LOCKED_EVENT, type EntrySummary, type VaultState } from "./types";
import { MAIN_SCREEN, fails, loginView, mockBackend, status } from "./test/backend";

const NO_QUICK_UNLOCK = { available: null, enabled: false, ready: false };
const summary: EntrySummary = {
  id: "e1",
  entryType: "login",
  title: "GitHub",
  subtitle: "octocat",
  urlHost: "github.com",
  folderId: null,
  tags: [],
  favorite: false,
  createdAt: 1,
  updatedAt: 1,
  deletedAt: null,
};

test("creating a vault offers a recovery key, shown until the user says it is saved", async () => {
  let state: VaultState = "noVault";
  const backend = mockBackend({
    ...MAIN_SCREEN,
    app_status: () => status({ state }),
    "plugin:dialog|save": "/home/me/passwords", // no extension typed
    create_vault: () => void (state = "unlocked"),
    create_recovery_key: "AAAA-BBBB-CCCC",
  });
  const user = userEvent.setup();
  render(<App />);

  const create = await screen.findByRole("button", { name: "Create vault" });
  await user.click(screen.getByRole("button", { name: "Choose location…" }));
  await user.type(screen.getByLabelText("Master password"), "short");
  await user.type(screen.getByLabelText("Confirm master password"), "short");
  expect(screen.getByText("Use at least 8 characters.")).toBeTruthy();
  expect(create).toHaveProperty("disabled", true);

  await user.type(screen.getByLabelText("Master password"), " but longer");
  expect(screen.getByText("The passwords don't match.")).toBeTruthy();
  expect(create).toHaveProperty("disabled", true);

  await user.type(screen.getByLabelText("Confirm master password"), " but longer");
  await user.click(create);
  expect(backend.args("create_vault")).toEqual([
    { path: "/home/me/passwords.vault", password: "short but longer" },
  ]);

  await user.click(await screen.findByRole("button", { name: "Create recovery key" }));
  await screen.findByText("AAAA-BBBB-CCCC");
  const done = screen.getByRole("button", { name: "Done" });
  expect(done).toHaveProperty("disabled", true);
  await user.click(screen.getByRole("checkbox"));
  await user.click(done);

  await screen.findByText("Nothing here.");
  expect(document.body.textContent).not.toContain("AAAA-BBBB-CCCC");
  expect(backend.unexpected).toEqual([]);
});

test("when Rust locks the vault, everything it held leaves the page", async () => {
  let state: VaultState = "unlocked";
  mockBackend({
    ...MAIN_SCREEN,
    app_status: () => status({ state }),
    list_entries: [summary],
    get_entry: loginView(),
    reveal_field: "hunter2-secret",
    quick_unlock_status: NO_QUICK_UNLOCK,
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(await screen.findByText("GitHub"));
  await user.click(await screen.findByRole("button", { name: "Reveal" }));
  await screen.findByText("hunter2-secret");

  state = "locked";
  await act(() => emit(LOCKED_EVENT, "idle"));
  await screen.findByText("Vault locked");
  expect(document.body.innerHTML).not.toMatch(/hunter2-secret|GitHub|octocat/);
});

test("a command that finds the vault locked returns to the unlock screen", async () => {
  let state: VaultState = "unlocked";
  mockBackend({
    ...MAIN_SCREEN,
    app_status: () => status({ state }),
    list_entries: [summary],
    get_entry: () => {
      state = "locked";
      return fails("locked")();
    },
    quick_unlock_status: NO_QUICK_UNLOCK,
  });
  render(<App />);
  await userEvent.click(await screen.findByText("GitHub"));
  await screen.findByText("Vault locked");
});

test("after a recovery unlock, nothing is shown until a new password is set", async () => {
  let mustChangePassword = true;
  const backend = mockBackend({
    ...MAIN_SCREEN,
    app_status: () => status({ mustChangePassword }),
    change_master_password: () => void (mustChangePassword = false),
  });
  const user = userEvent.setup();
  render(<App />);
  await screen.findByText("Set a new master password");
  expect(screen.queryByLabelText("Current master password")).toBeNull();
  expect(backend.args("list_entries")).toEqual([]);

  await user.type(screen.getByLabelText("New master password"), "a new password");
  await user.type(screen.getByLabelText("Confirm new password"), "a new password");
  await user.click(screen.getByRole("button", { name: "Change password" }));
  await screen.findByText("Nothing here.");
  expect(backend.args("change_master_password")).toEqual([{ current: null, newPassword: "a new password" }]);
});

test("a file changed by another program is only overwritten when the user says so", async () => {
  const backend = mockBackend({
    ...MAIN_SCREEN,
    app_status: status(),
    list_entries: [summary],
    get_entry: loginView(),
    set_favorite: fails("changedOnDisk", "The vault file changed on disk"),
    overwrite_vault_file: null,
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(await screen.findByText("GitHub"));
  await user.click(await screen.findByTitle("Add to favorites"));
  await screen.findByText("The vault file changed on disk");
  expect(backend.args("overwrite_vault_file")).toHaveLength(0);

  await user.click(screen.getByRole("button", { name: "Overwrite file" }));
  await waitFor(() => expect(screen.queryByText("The vault file changed on disk")).toBeNull());
  expect(backend.args("overwrite_vault_file")).toHaveLength(1);
});
