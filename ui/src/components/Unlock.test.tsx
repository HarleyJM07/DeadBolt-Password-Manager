import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import Unlock from "./Unlock";
import { fails, mockBackend } from "../test/backend";

const show = () => {
  const onUnlocked = vi.fn();
  render(<Unlock vaultPath="/home/me/my.vault" onUnlocked={onUnlocked} onOpenOther={() => {}} />);
  return onUnlocked;
};
const quick = (ready: boolean) => ({ available: "secretService", enabled: true, ready });

test("wrong passwords are cleared, and the wait is explained after three", async () => {
  mockBackend({ unlock: fails("wrongPassword"), quick_unlock_status: quick(false) });
  const user = userEvent.setup();
  const onUnlocked = show();
  const input = screen.getByLabelText("Master password") as HTMLInputElement;
  for (let i = 1; i <= 3; i++) {
    expect(screen.queryByText(/waits a little longer/)).toBeNull();
    await user.type(input, "nope{Enter}");
    await screen.findByText("Wrong password.");
    expect(input.value).toBe("");
  }
  expect(screen.getByText(/waits a little longer/)).toBeTruthy();
  expect(onUnlocked).not.toHaveBeenCalled();
});

test("quick unlock is only offered when it can be used right now", async () => {
  const backend = mockBackend({ quick_unlock_status: quick(false) });
  show();
  await vi.waitFor(() => expect(backend.args("quick_unlock_status")).toHaveLength(1));
  expect(screen.queryByRole("button", { name: /system keyring/ })).toBeNull();
});

test("a rejected quick unlock says why and stops being offered", async () => {
  let ready = true;
  mockBackend({
    quick_unlock_status: () => quick(ready),
    quick_unlock: () => {
      ready = false;
      return fails("quickUnlockInvalid")();
    },
  });
  const onUnlocked = show();
  await userEvent.click(await screen.findByRole("button", { name: "Unlock with the system keyring" }));
  await screen.findByText(/it has been turned off/);
  await vi.waitFor(() => expect(screen.queryByRole("button", { name: /system keyring/ })).toBeNull());
  expect(onUnlocked).not.toHaveBeenCalled();
});

test("cancelling the OS prompt is not an error", async () => {
  mockBackend({ quick_unlock_status: quick(true), quick_unlock: fails("cancelled", "Cancelled") });
  show();
  const button = await screen.findByRole("button", { name: "Unlock with the system keyring" });
  await userEvent.click(button);
  await vi.waitFor(() => expect(button).toHaveProperty("disabled", false));
  expect(document.querySelector(".error")).toBeNull();
});

test("the recovery key opens the vault through Forgot password", async () => {
  const backend = mockBackend({ quick_unlock_status: quick(false), unlock_with_recovery_key: null });
  const user = userEvent.setup();
  const onUnlocked = show();
  await user.click(screen.getByRole("button", { name: "Forgot password?" }));
  await user.type(screen.getByLabelText("Recovery key"), "AAAA-BBBB");
  await user.click(screen.getByRole("button", { name: "Unlock" }));
  await vi.waitFor(() => expect(onUnlocked).toHaveBeenCalledOnce());
  expect(backend.args("unlock_with_recovery_key")).toEqual([{ recoveryKey: "AAAA-BBBB" }]);
});
