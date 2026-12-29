import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { emit } from "@tauri-apps/api/event";
import { expect, test } from "vitest";
import BrowserQuestion from "./BrowserQuestion";
import { BROWSER_EVENT, type OpenQuestion } from "../types";
import { mockBackend } from "../test/backend";

const CONNECT: OpenQuestion = { id: 1, question: { connect: { browser: "Google Chrome" } } };
const FILL: OpenQuestion = {
  id: 2,
  question: { fill: { title: "GitHub", username: "octocat", site: "github.com" } },
};

function open() {
  let question: OpenQuestion | null = null;
  const backend = mockBackend({ browser_question: () => question, answer_browser_question: null });
  render(<BrowserQuestion />);
  const show = async (next: OpenQuestion | null) => {
    question = next;
    await act(() => emit(BROWSER_EVENT));
  };
  return { backend, show, user: userEvent.setup() };
}

test("nothing is allowed by a click or key press meant for something else", async () => {
  const { backend, show, user } = open();
  await show(CONNECT);
  const allow = await screen.findByRole("button", { name: "Connect" });
  expect(screen.getByRole("dialog").textContent).toContain("Google Chrome");
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Don't allow" }));
  await user.click(allow);
  expect(backend.args("answer_browser_question")).toEqual([]);

  await waitFor(() => expect(allow).toHaveProperty("disabled", false), { timeout: 2000 });
  await user.click(allow);
  expect(backend.args("answer_browser_question")).toEqual([{ id: 1, allow: true }]);
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("a login's question says what goes where, and Escape is a no", async () => {
  const { backend, show } = open();
  await show(FILL);
  await screen.findByRole("heading", { name: "Fill “GitHub” on github.com?" });
  expect(screen.getByText("Username: octocat")).toBeTruthy();
  fireEvent(screen.getByRole("dialog"), new Event("cancel"));
  await waitFor(() => expect(backend.args("answer_browser_question")).toEqual([{ id: 2, allow: false }]));
});

test("a question that is over goes away, and the next one starts afresh", async () => {
  const { show } = open();
  await show(CONNECT);
  const first = await screen.findByRole("button", { name: "Connect" });
  await waitFor(() => expect(first).toHaveProperty("disabled", false), { timeout: 2000 });
  await show(FILL);
  expect(await screen.findByRole("button", { name: "Fill" })).toHaveProperty("disabled", true);
  await show(null);
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
});
