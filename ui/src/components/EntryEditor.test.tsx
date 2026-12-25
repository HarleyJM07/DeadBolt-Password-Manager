import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import EntryEditor from "./EntryEditor";
import type { EntryInput, EntryView } from "../types";
import { loginView, mockBackend } from "../test/backend";

/** The form row with this label. */
const row = (label: string) => within(screen.getByText(label, { selector: "label" }).closest<HTMLElement>(".form-row")!);

async function edit(view: EntryView | null, handlers: Record<string, unknown> = {}) {
  const backend = mockBackend({ get_entry: view, save_entry: "e1", ...handlers });
  const onSaved = vi.fn();
  render(
    <EntryEditor
      id={view?.id ?? null}
      folders={[]}
      defaultFolderId={null}
      onSaved={onSaved}
      onCancel={() => {}}
      onError={(e) => expect.fail(JSON.stringify(e))}
    />,
  );
  await screen.findByText("Title", { selector: "label" });
  const save = async (): Promise<EntryInput> => {
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith("e1"));
    expect(backend.args("reveal_field"), "the editor never loads stored secrets").toHaveLength(0);
    return backend.args("save_entry")[0].input as EntryInput;
  };
  return { save, backend };
}

const stored = loginView({
  hasNotes: true,
  customFields: [
    { name: "Token", isSecret: true, value: null, hasValue: true },
    { name: "Plan", isSecret: false, value: "free", hasValue: true },
  ],
});

test("secrets that weren't touched are sent as null, which keeps them", async () => {
  const { save } = await edit(stored);
  await userEvent.type(row("Title").getByRole("textbox"), " work");
  expect(await save()).toEqual({
    title: "GitHub work",
    favorite: false,
    folderId: null,
    tags: [""],
    notes: null,
    customFields: [
      { name: "Token", isSecret: true, value: null, from: 0 },
      { name: "Plan", isSecret: false, value: "free", from: 1 },
    ],
    kind: { login: { username: "octocat", urls: ["https://github.com"], password: null } },
  });
});

test("Clear erases a stored secret, and Keep saved value undoes that", async () => {
  const { save } = await edit(stored);
  const user = userEvent.setup();
  await user.click(row("Password").getByRole("button", { name: "Clear Password" }));
  expect(row("Password").getByText(/Will be cleared/)).toBeTruthy();
  await user.click(row("Notes").getByRole("button", { name: "Clear Notes" }));
  await user.click(row("Notes").getByRole("button", { name: "Keep saved value" }));
  const input = await save();
  expect(input.kind).toMatchObject({ login: { password: "" } });
  expect(input.notes).toBeNull();
});

test("changing the type warns and keeps nothing of the old type", async () => {
  const { save } = await edit(stored);
  await userEvent.selectOptions(row("Type").getByRole("combobox"), "card");
  expect(screen.getByText(/discards this item's login fields/)).toBeTruthy();
  const { kind } = await save();
  expect(kind).toEqual({
    card: { cardholderName: "", brand: "", expMonth: null, expYear: null, number: "", cvv: "", pin: "" },
  });
});

test("a card can't be saved with an impossible month", async () => {
  const { backend } = await edit(null);
  const user = userEvent.setup();
  await user.selectOptions(row("Type").getByRole("combobox"), "card");
  await user.type(screen.getByPlaceholderText("MM"), "13");
  expect(screen.getByRole("button", { name: "Save" })).toHaveProperty("disabled", true);
  await user.clear(screen.getByPlaceholderText("MM"));
  await user.type(screen.getByPlaceholderText("MM"), "1x2"); // letters are ignored
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(backend.args("save_entry")[0].input).toMatchObject({ kind: { card: { expMonth: 12 } } });
});

test("a generated password is used only after Use this", async () => {
  const { save } = await edit(null, { generate_password: { value: "gen-pw", entropyBits: 128.9 } });
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "Generate…" }));
  await screen.findByText("Very strong · 128 bits");
  await user.click(screen.getByRole("button", { name: "Use this" }));
  expect((await save()).kind).toMatchObject({ login: { password: "gen-pw" } });
});

test.each(["login", "card", "identity"])("every input of a %s has a name for screen readers", async (type) => {
  await edit(null);
  const user = userEvent.setup();
  await user.selectOptions(screen.getByLabelText("Type"), type);
  await user.click(screen.getByRole("button", { name: "+ Add field" }));
  await user.click(screen.getByLabelText("Hidden"));
  const inputs = [...document.querySelectorAll<HTMLInputElement>("input, select, textarea")];
  const unnamed = inputs.filter((i) => !i.getAttribute("aria-label") && ![...i.labels!].some((l) => l.textContent));
  expect(unnamed.map((i) => i.outerHTML)).toEqual([]);
});
