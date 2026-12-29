import { afterEach } from "vitest";
import { cleanup } from "@testing-library/react";
import { clearMocks } from "@tauri-apps/api/mocks";

// jsdom doesn't have these yet. They are enough to find the dialog by its role.
HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) {
  this.open = true;
};

afterEach(async () => {
  cleanup();
  // Components unsubscribe from events asynchronously as they unmount, and
  // still need the mocked backend for it.
  await new Promise((done) => setTimeout(done));
  clearMocks();
});
