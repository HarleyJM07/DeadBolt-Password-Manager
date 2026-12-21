import { afterEach } from "vitest";
import { cleanup } from "@testing-library/react";
import { clearMocks } from "@tauri-apps/api/mocks";

afterEach(async () => {
  cleanup();
  // Components unsubscribe from events asynchronously as they unmount, and
  // still need the mocked backend for it.
  await new Promise((done) => setTimeout(done));
  clearMocks();
});
