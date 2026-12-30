import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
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
    choose_file: "/home/me/passwords.vault",
    create_vault: () => void (state = "unlocked"),
    password_strength: 3,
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
  expect(backend.args("choose_file")).toEqual([{ purpose: "createVault" }]);
  expect(backend.args("create_vault")).toEqual([
    { password: "short but longer", acceptWeak: false },
  ]);

  await user.type(await screen.findByLabelText("Master password"), "short but longer");
  await user.click(screen.getByRole("button", { name: "Create recovery key" }));
  await screen.findByText("AAAA-BBBB-CCCC");
  expect(backend.args("create_recovery_key")).toEqual([{ password: "short but longer" }]);
  const done = screen.getByRole("button", { name: "Done" });
  expect(done).toHaveProperty("disabled", true);
  await user.click(screen.getByRole("checkbox"));
  await user.click(done);

  await screen.findByText("Nothing here.");
  expect(document.body.textContent).not.toContain("AAAA-BBBB-CCCC");
  expect(backend.unexpected).toEqual([]);
});

test("a weak master password is only used if the user insists", async () => {
  const backend = mockBackend({
    app_status: status({ state: "noVault" }),
    choose_file: "/home/me/passwords.vault",
    password_strength: ({ password }: Record<string, unknown>) => (password === "password" ? 0 : 1),
    create_vault: fails("other", "stop here"),
  });
  const user = userEvent.setup();
  render(<App />);
  const create = await screen.findByRole("button", { name: "Create vault" });
  await user.click(screen.getByRole("button", { name: "Choose location…" }));
  await user.type(screen.getByLabelText("Master password"), "password");
  await user.type(screen.getByLabelText("Confirm master password"), "password1");
  await screen.findByText(/Very weak/);
  const accept = () => screen.getByRole("checkbox", { name: "Use this weak password anyway" });
  await user.click(accept());

  // Accepting one password says nothing about the next.
  await user.type(screen.getByLabelText("Master password"), "1");
  await screen.findByText(/Strength: Weak/);
  expect(accept()).toHaveProperty("checked", false);
  expect(create).toHaveProperty("disabled", true);
  await user.click(accept());
  await user.click(create);
  await screen.findByText("stop here");
  expect(backend.args("create_vault")).toEqual([
    { password: "password1", acceptWeak: true },
  ]);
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
  await user.click(await screen.findByRole("button", { name: "Reveal Password" }));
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
    change_master_password: () => ((mustChangePassword = false), "NEWK-EYYY"),
    password_strength: 4,
  });
  const user = userEvent.setup();
  render(<App />);
  await screen.findByText("Set a new master password");
  expect(screen.queryByLabelText("Current master password")).toBeNull();
  expect(backend.args("list_entries")).toEqual([]);

  await user.type(screen.getByLabelText("New master password"), "a new password");
  await user.type(screen.getByLabelText("Confirm new password"), "a new password");
  await user.click(screen.getByRole("button", { name: "Change password" }));

  // The key that was used is replaced: the new one must be saved first.
  await screen.findByText("NEWK-EYYY");
  expect(backend.args("list_entries")).toEqual([]);
  await user.click(screen.getByRole("checkbox"));
  await user.click(screen.getByRole("button", { name: "Done" }));
  await screen.findByText("Nothing here.");
  expect(backend.args("change_master_password")).toEqual([
    { current: null, newPassword: "a new password", acceptWeak: false },
  ]);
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

/** The main screen with a two-entry list that deleting removes from. */
async function showList(trashed = false, handlers: Record<string, unknown> = {}) {
  let list = [summary, { ...summary, id: "e2", title: "Mail" }];
  const remove = ({ id }: Record<string, unknown>) => void (list = list.filter((e) => e.id !== id));
  const backend = mockBackend({
    ...MAIN_SCREEN,
    app_status: status(),
    list_entries: () => list,
    get_entry: ({ id }: Record<string, unknown>) =>
      loginView({ ...list.find((e) => e.id === id), deletedAt: trashed ? 1 : null }),
    trash_entry: remove,
    delete_entry: remove,
    empty_trash: () => ((list = []), 2),
    ...handlers,
  });
  render(<App />);
  await screen.findByRole("option", { name: /GitHub/ });
  return { backend, user: userEvent.setup() };
}
const focused = () => document.activeElement as HTMLElement;

test("entries can be reached, opened and left with the keyboard", async () => {
  const { user } = await showList();
  expect(focused()).toBe(screen.getByLabelText("Search"));
  await user.tab(); // + New
  await user.tab();
  expect(focused().textContent).toContain("GitHub");
  await user.keyboard("{ArrowDown}{ArrowDown}");
  expect(focused().textContent).toContain("Mail");
  await user.keyboard("{Enter}");
  await screen.findByRole("heading", { name: "Mail" });
  expect(focused().getAttribute("aria-selected")).toBe("true");
  // One Tab from the list to the open entry, not through the other items.
  await user.tab(); // Back, which styles.css hides in wide windows
  await user.tab();
  expect(focused()).toBe(screen.getByRole("button", { name: "Add to favorites" }));

  await user.click(screen.getByRole("button", { name: "Edit" }));
  expect(focused().textContent).toBe("Edit item");
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(focused().textContent).toBe("Mail"));

  await user.click(screen.getByRole("button", { name: "Move to trash" }));
  await screen.findByText("Moved to trash");
  expect(focused()).toBe(screen.getByRole("region", { name: "All items" }));
});

test("what is opened while an entry is still being trashed stays open", async () => {
  let saved = () => {};
  const saving = new Promise<void>((done) => (saved = done));
  const { user } = await showList(false, { trash_entry: () => saving });
  await user.click(screen.getByRole("option", { name: /Mail/ }));
  await user.click(await screen.findByRole("button", { name: "Move to trash" }));
  await user.click(screen.getByRole("button", { name: "+ New" }));
  await user.type(screen.getByLabelText("Title"), "Typed meanwhile");
  saved();
  await screen.findByText("Moved to trash");
  expect(screen.getByLabelText<HTMLInputElement>("Title").value).toBe("Typed meanwhile");
  expect(focused()).toBe(screen.getByLabelText("Title"));
});

test("an entry that is opened again while it is being deleted still closes", async () => {
  for (const reopen of ["view", "edit"]) {
    let saved = () => {};
    const saving = new Promise<void>((done) => (saved = done));
    const { user } = await showList(false, { trash_entry: () => saving });
    await user.click(screen.getByRole("option", { name: /Mail/ }));
    await user.click(await screen.findByRole("button", { name: "Move to trash" }));
    if (reopen === "view") await user.click(screen.getByRole("option", { name: /Mail/ }));
    else await user.click(screen.getByRole("button", { name: "Edit" }));
    saved();
    await screen.findByText("Moved to trash");
    expect(screen.getByText("Select an item")).toBeTruthy();
    expect(focused()).toBe(screen.getByRole("region", { name: "All items" }));
    cleanup();
  }
});

test("the trash never shows the list that was open before it", async () => {
  let loaded = () => {};
  const loading = new Promise<void>((done) => (loaded = done));
  const { user } = await showList(false, {
    list_entries: ({ trash }: { trash: boolean }) => (trash ? loading.then(() => []) : [summary]),
  });
  await user.click(screen.getByRole("button", { name: "Trash" }));
  expect(screen.queryByRole("option")).toBeNull();
  expect(screen.queryByText("Nothing here.")).toBeNull(); // not known yet
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Empty trash" }).disabled).toBe(true);
  loaded();
  await screen.findByText("Nothing here.");
});

test("an entry opened from the trash stays open when trashing it reports back late", async () => {
  let saved = () => {};
  const saving = new Promise<void>((done) => (saved = done));
  let trashed = false;
  const { user } = await showList(false, {
    list_entries: ({ trash }: { trash: boolean }) => (trash === trashed ? [summary] : []),
    get_entry: () => loginView({ deletedAt: trashed ? 2 : null }),
    trash_entry: () => {
      trashed = true;
      return saving;
    },
  });
  await user.click(screen.getByRole("option", { name: /GitHub/ }));
  await user.click(await screen.findByRole("button", { name: "Move to trash" }));
  await user.click(screen.getByRole("button", { name: "Trash" }));
  await user.click(await screen.findByRole("option", { name: /GitHub/ }));
  await screen.findByRole("button", { name: "Delete forever" });
  saved();
  await screen.findByText("Moved to trash");
  expect(screen.getByRole("button", { name: "Delete forever" })).toBeTruthy();
});

test("going back while an entry is being trashed leaves the keyboard in the list", async () => {
  let saved = () => {};
  const saving = new Promise<void>((done) => (saved = done));
  const { user } = await showList(false, { trash_entry: () => saving });
  await user.click(screen.getByRole("option", { name: /Mail/ }));
  await user.click(await screen.findByRole("button", { name: "Move to trash" }));
  await user.click(screen.getByRole("button", { name: /Back to list/ }));
  expect(focused()).toBe(screen.getByRole("option", { name: /Mail/ }));
  saved();
  await screen.findByText("Moved to trash");
  expect(focused()).toBe(screen.getByRole("region", { name: "All items" }));
});

test("Back returns to the item that was open", async () => {
  const { user } = await showList();
  await user.click(screen.getByRole("option", { name: /Mail/ }));
  await user.click(await screen.findByRole("button", { name: "← Back to list" }));
  expect(screen.queryByRole("heading", { name: "Mail" })).toBeNull();
  expect(focused().textContent).toContain("Mail");
});

test("deleting for good asks first, and Enter twice doesn't confirm", async () => {
  const { backend, user } = await showList(true);
  await user.click(screen.getByRole("button", { name: "Trash" }));
  await user.click(await screen.findByRole("option", { name: /GitHub/ }));

  (await screen.findByRole("button", { name: "Delete forever" })).focus();
  await user.keyboard("{Enter}");
  expect(focused().textContent).toBe("Keep");
  await user.keyboard("{Enter}");
  expect(focused().textContent).toBe("Delete forever");
  expect(backend.args("delete_entry")).toHaveLength(0);

  await user.keyboard("{Enter}");
  await user.click(screen.getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(1));
  expect(backend.args("delete_entry")).toEqual([{ id: "e1" }]);

  await user.click(screen.getByRole("button", { name: "Empty trash" }));
  expect(backend.args("empty_trash")).toHaveLength(0);
  expect(screen.getByText("Delete 1 item forever?")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Delete all" }));
  await screen.findByText("Nothing here.");
  expect(backend.args("empty_trash")).toHaveLength(1);
});

test("an older version of the vault file is pointed out until it is accepted", async () => {
  let olderVersion = true;
  const backend = mockBackend({
    ...MAIN_SCREEN,
    app_status: () => status({ olderVersion }),
    accept_older_version: () => void (olderVersion = false),
  });
  render(<App />);
  expect((await screen.findByRole("alert")).textContent).toMatch(/older version/);
  await userEvent.click(screen.getByRole("button", { name: "Use this version" }));
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  expect(backend.args("accept_older_version")).toHaveLength(1);
});
