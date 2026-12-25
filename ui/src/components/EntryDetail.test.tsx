import { act, fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import EntryDetail from "./EntryDetail";
import { loginView, mockBackend } from "../test/backend";

const SECRET = "hunter2-secret";
const show = () =>
  render(<EntryDetail id="e1" version={0} folders={[]} onEdit={() => {}} onAction={() => {}} onError={(e) => expect.fail(String(e))} />);

afterEach(() => {
  vi.useRealTimers();
});

test("a secret is fetched only on Reveal and dropped on Hide", async () => {
  const backend = mockBackend({ get_entry: loginView(), reveal_field: SECRET });
  show();
  await screen.findByText("octocat");
  expect(backend.args("reveal_field")).toHaveLength(0);

  await userEvent.click(screen.getByRole("button", { name: "Reveal Password" }));
  await screen.findByText(SECRET);
  expect(backend.args("reveal_field")).toEqual([{ id: "e1", field: "password" }]);

  await userEvent.click(screen.getByRole("button", { name: "Hide Password" }));
  expect(document.body.innerHTML).not.toContain(SECRET);
});

test("a revealed secret hides itself after 30 seconds", async () => {
  mockBackend({ get_entry: loginView(), reveal_field: SECRET });
  show();
  const reveal = await screen.findByRole("button", { name: "Reveal Password" });
  vi.useFakeTimers();
  fireEvent.click(reveal);
  await act(() => vi.advanceTimersByTimeAsync(29_000));
  expect(document.body.innerHTML).toContain(SECRET);
  await act(() => vi.advanceTimersByTimeAsync(1_000));
  expect(document.body.innerHTML).not.toContain(SECRET);
});

test("copying a secret happens in Rust, without revealing it", async () => {
  const entry = loginView({
    login: { username: "", urls: [], hasPassword: false },
    customFields: [{ name: "Token", isSecret: true, value: null, hasValue: true }],
  });
  const backend = mockBackend({ get_entry: entry, copy_field: null });
  show();
  await userEvent.click(await screen.findByTitle("Copy"));
  await screen.findByText("Copied");
  expect(screen.getByText("Token copied").getAttribute("role")).toBe("status");
  expect(backend.args("copy_field")).toEqual([{ id: "e1", field: { custom: 0 } }]);
  expect(backend.args("reveal_field")).toHaveLength(0);
  expect(backend.args("copy_text")).toHaveLength(0);
});
