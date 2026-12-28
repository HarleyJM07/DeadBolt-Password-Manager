// Adding an IPC command means editing several files by hand. A missed one
// only shows up when the UI calls the command, so check they agree.
import { expect, test } from "vitest";
import api from "./api.ts?raw";
import build from "../../src-tauri/build.rs?raw";
import lib from "../../src-tauri/src/lib.rs?raw";
import capabilities from "../../src-tauri/capabilities/default.json";
import config from "../../src-tauri/tauri.conf.json";

const names = (source: string, pattern: RegExp) => [...source.matchAll(pattern)].map((m) => m[1]).sort();

const inApi = names(api, /invoke<[^(]*>\(\s*"(\w+)"/g);

test("every command the UI calls is registered, and nothing extra is exposed", () => {
  expect(inApi.length).toBeGreaterThan(40);
  expect(names(lib, /commands::(\w+),/g)).toEqual(inApi);
});

test("build.rs lists the same commands", () => {
  expect(names(build, /^ {4}"(\w+)",$/gm)).toEqual(inApi);
});

test("the capability file allows the same commands, plus only what is listed here", () => {
  const own = capabilities.permissions.filter((p) => p.startsWith("allow-"));
  expect(own.map((p) => p.replace("allow-", "").replaceAll("-", "_")).sort()).toEqual(inApi);
  // Granting the webview anything more is a security decision (SPEC.md §3).
  expect(capabilities.permissions.filter((p) => !p.startsWith("allow-")).sort()).toEqual([
    "core:event:allow-listen",
    "core:event:allow-unlisten",
    "dialog:allow-open",
    "dialog:allow-save",
  ]);
});

test("the web view doesn't save what is typed into forms", () => {
  // On by default, WebView2 would keep it unencrypted, outside the vault.
  expect(config.app.windows.map((w) => w.generalAutofillEnabled)).toEqual([false]);
});
