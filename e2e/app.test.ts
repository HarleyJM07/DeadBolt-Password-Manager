// End-to-end smoke test: the real app, a real vault file. The steps build on
// each other, so the first failure skips the rest.
//
//   npx tauri build --debug --no-bundle && npm run e2e
//
// Never copies to the clipboard: on a developer's machine that is the real one.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { App, Profile, TEST_VAULT_PASSWORD as PASSWORD, annotate, describe, until } from "./driver.ts";

const NEW_PASSWORD = "a different long password";
const SECRET = "s3cret-Entry-pw";

let profile: Profile;
let app: App;
let vault: string;
let recoveryKey: string;
let failed = false;

before(async () => {
  profile = new Profile();
  app = await App.start(profile);
});
after(async () => {
  await app?.stop();
  await profile?.remove();
});

function step(name: string, run: () => Promise<void>) {
  test(name, async (t) => {
    if (failed) return t.skip("an earlier step failed");
    try {
      await run();
    } catch (e) {
      failed = true;
      const page = await app.text().catch(() => "(unavailable)");
      annotate(`e2e step failed`, `${name}\n${describe(e)}\npage text: ${page}\ndriver output:\n${profile.log()}`);
      throw e;
    }
  });
}

/** An input in the form row with this label. */
const field = (label: string) =>
  `//div[contains(@class,'form-row')][label[normalize-space()='${label}']]//input`;
const item = (title: string) => `//section[@class='list']//li[contains(., '${title}')]`;

async function unlock(password: string) {
  await app.type("//input[@id='pw']", password);
  await app.button("Unlock");
}

step("first run offers to create a vault", async () => {
  await app.see("Create a new vault");
  const create = (args: object) => app.invoke("create_vault", { acceptWeak: false, ...args });
  assert.match(JSON.stringify(await create({ password: "password" })), /weakPassword/);
  assert.match(JSON.stringify(await create({ password: "short", acceptWeak: true })), /at least 8 characters/);

  // Only the user can choose where files are read and written.
  const path = join(profile.dir, "from-the-page.vault");
  assert.match(JSON.stringify(await create({ password: PASSWORD, path })), /Choose a file first/);
  assert.match(JSON.stringify(await app.invoke("open_vault", { password: PASSWORD, path })), /Choose a file first/);
  assert.ok(!existsSync(path));
});

step("an existing vault opens, and entries can be deleted for good", async () => {
  await app.stop();
  vault = profile.addVault();
  app = await App.start(profile);
  await app.see("Vault locked");
  await unlock(PASSWORD);
  await app.click(item("Recovered"));
  await app.button("Move to trash");
  await app.button("Trash");
  await app.click(item("Recovered"));
  await app.button("Delete forever");
  await app.button("Delete");
  await app.see("Nothing here.");
  await app.button("All items");
  await app.see("Nothing here.");
});

step("a new login is listed, with its password masked until revealed", async () => {
  // Not the folder sidebar's "+ New".
  await app.click("//section[@class='list']//button[normalize-space()='+ New']");
  await app.type(field("Title"), "Example Mail");
  await app.type(field("Username"), "someone@example.com");
  await app.type(field("Password"), SECRET);
  await app.type(field("Websites").replace("//input", "//textarea"), "mail.example");
  await app.button("Save");
  await app.see("••••••••");
  await app.see("someone@example.com");
  assert.ok(!(await app.source()).includes(SECRET), "password not in the page");

  await app.button("Reveal");
  await app.see(SECRET);
  await app.button("Hide");
  await app.see("••••••••");
  assert.ok(!(await app.source()).includes(SECRET), "password gone again");
});

step("the vault file holds nothing readable", async () => {
  const bytes = readFileSync(vault).toString("latin1");
  assert.ok(bytes.startsWith("PWMVAULT"));
  for (const text of [SECRET, PASSWORD, "Example Mail", "someone@example.com"]) {
    assert.ok(!bytes.includes(text), `${text} is not in the file`);
  }
});

step("other users can't read the vault file", async () => {
  if (process.platform === "win32") {
    // "(I)" marks access inherited from the folder.
    const access = execFileSync("icacls", [vault], { encoding: "utf8" });
    assert.ok(access.includes("(F)") && !access.includes("(I)"), access);
  } else {
    assert.equal(statSync(vault).mode & 0o777, 0o600);
  }
});

step("search finds entries, but never by password", async () => {
  const search = "//input[@type='search']";
  await app.type(search, "someone");
  await app.click(item("Example Mail"));
  await app.type(search, SECRET);
  await app.see("Nothing here.");
  await app.type(search, "example");
  await app.click(item("Example Mail"));
});

step("the webview can't use anything it wasn't granted", async () => {
  for (const cmd of ["plugin:dialog|message", "plugin:dialog|open", "plugin:dialog|save", "plugin:updater|check", "plugin:event|emit"]) {
    const { error } = await app.invoke(cmd, {});
    assert.match(String(error), /not allowed/, cmd);
  }
});

step("the webview can't take data out by leaving the page", async () => {
  // Stands in for an attacker's server. The CSP doesn't cover navigation.
  const requests: string[] = [];
  const server = createServer((req, res) => {
    requests.push(req.url ?? "");
    res.end("elsewhere");
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  try {
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const attempts = {
      location: "location.href = url",
      link: "const a = document.createElement('a'); a.href = url; document.body.append(a); a.click(); a.remove()",
      form: "const f = document.createElement('form'); f.action = url; document.body.append(f); f.submit(); f.remove()",
      open: "window.open(url)",
      frame: "const i = document.createElement('iframe'); i.src = url; document.body.append(i); setTimeout(() => i.remove(), 400)",
      fetch: "fetch(url).catch(() => {})",
      image: "new Image().src = url",
    };
    for (const [name, script] of Object.entries(attempts)) {
      await app.execute(`const url = arguments[0]; ${script};`, `${url}/${name}?stolen`);
      await sleep(500);
      assert.deepEqual(requests, [], name);
    }
    await app.see("Example Mail"); // still the app
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

step("locking hides everything and needs the right password", async () => {
  await app.button("Lock");
  await app.see("Vault locked");
  assert.ok(!(await app.source()).includes("Example Mail"));
  assert.deepEqual((await app.invoke("list_entries", { query: null, trash: false })).ok, undefined);

  await unlock("not the password");
  await app.see("Wrong password.");
  await unlock(PASSWORD);
  await app.click(item("Example Mail"));
});

step("trashed entries can be restored", async () => {
  await app.button("Move to trash");
  await app.see("Nothing here.");
  await app.button("Trash");
  await app.click(item("Example Mail"));
  await app.button("Restore");
  await app.see("Nothing here.");
  await app.button("All items");
  await app.click(item("Example Mail"));
});

step("the unlock time can be changed", async () => {
  await app.button("Settings");
  await app.click("//div[span[normalize-space()='Unlock time']]//button[normalize-space()='Change…']");
  await app.type("//input[@id='unlock-cost-pw']", "not the password");
  await app.button("Change unlock time");
  await app.see("Your master password is wrong.");
  await app.click("//select[@id='unlock-seconds']/option[@value='2']");
  await app.type("//input[@id='unlock-cost-pw']", PASSWORD);
  await app.button("Change unlock time");
  // Which one depends on how fast the machine is.
  await app.see(/Unlock time changed|No change needed/);
});

step("closing the window can keep the app running, and starting it again brings it back", async () => {
  assert.equal(await App.startAgain(profile), 0, "a second copy leaves");
  await app.click("//label[contains(., 'Keep DeadBolt running in the tray')]/input");
  await app.see("Saved");
  assert.ok(await app.windowVisible());
  if (app.closeWindow()) {
    await until("the window to hide", async () => !(await app.windowVisible()));
  } else {
    console.log("Can't close the window here, so that part is only tested in CI.");
  }
  assert.equal(await App.startAgain(profile), 0);
  await until("the window to come back", () => app.windowVisible());
  await app.see("Recovery key"); // still unlocked, where it was
});

step("a browser gets only what the user allows", async () => {
  const PAGE = "https://mail.example/login";
  const browser = () => App.helper(profile) ?? assert.fail("the helper isn't registered");
  const setting = "//label[contains(., 'Fill logins in Chrome and Chromium')]/input";
  const answer = (name: string) => app.click(`//dialog//button[normalize-space()=${JSON.stringify(name)} and not(@disabled)]`);

  assert.equal(App.helper(profile), null, "nothing is registered until it is turned on");
  await app.click(setting);
  await app.type("//div[@role='group'][.//button[normalize-space()='Turn on']]//input[@type='password']", PASSWORD);
  await app.button("Turn on");
  await app.see("No browser is connected yet");

  for (const request of [{ unlock: {} }, { list_entries: { query: null, trash: false } }, { show: { extra: 1 } }, { match: { page: PAGE } }]) {
    const stranger = browser();
    assert.deepEqual(await stranger.ask(request), { badRequest: {} });
    await stranger.close();
  }

  const first = browser();
  assert.deepEqual(await first.ask({ show: {} }), { done: {} });
  assert.deepEqual(await first.ask({ hello: { version: 1, token: null } }), { notConnected: {} });
  const connecting = first.ask({ connect: { browser: "Test Browser" } });
  await app.see("Connect this browser?");
  await answer("Connect");
  const { token } = (await connecting).connected;
  await app.see("Test Browser since");
  await first.close();

  const second = browser();
  assert.deepEqual(await second.ask({ hello: { version: 1, token } }), { ready: {} });
  assert.deepEqual(await second.ask({ match: { page: "https://mail.example.evil.example/" } }), { logins: { logins: [], more: false } });
  const { logins } = (await second.ask({ match: { page: PAGE } })).logins;
  assert.deepEqual(logins.map((l: { title: string }) => l.title), ["Example Mail"]);
  const fill = { fill: { page: PAGE, login: logins[0].id, username: true, password: true } };
  const refused = second.ask(fill);
  await app.see("Fill “Example Mail” on mail.example?");
  await answer("Don't allow");
  assert.deepEqual(await refused, { denied: {} });
  // Out of the way in the tray, it comes up to ask and then goes again.
  const hidden = app.closeWindow();
  if (hidden) await until("the window to hide", async () => !(await app.windowVisible()));
  const allowed = second.ask(fill);
  await until("the window to come up", () => app.windowVisible());
  // Not through the driver: WebKit's can wait forever if a click hides the window.
  const button = "document.querySelector('dialog button.primary')";
  await until("the button to work", async () => (await app.execute(`return ${button}?.disabled === false`)) === true);
  await app.execute(`setTimeout(() => ${button}.click(), 50)`);
  const filled = { filled: { username: "someone@example.com", password: SECRET } };
  assert.deepEqual(await allowed, filled);
  if (hidden) {
    await until("the window to hide again", async () => !(await app.windowVisible()));
    assert.equal(await App.startAgain(profile), 0);
    await until("the window to come back", () => app.windowVisible());
  }
  assert.deepEqual(await second.ask(fill), filled, "asked only once");
  assert.ok(!(await app.source()).includes(SECRET), "the password doesn't pass through the page");

  await app.button("Disconnect…");
  await app.button("Disconnect");
  await app.see("No browser is connected yet");
  assert.deepEqual(await second.ask(fill), { notConnected: {} });
  await second.close();
  await app.click(setting);
  await until("the helper to be unregistered", async () => App.helper(profile) === null);
});

step("a recovery key resets a forgotten password", async () => {
  await app.click("//div[span[normalize-space()='Recovery key']]//button[normalize-space()='Replace…']");
  const confirm = "//div[@role='group']//form//input[@type='password']";
  await app.type(confirm, "not the password");
  await app.button("Replace recovery key");
  await app.see("Your master password is wrong.");
  await app.type(confirm, PASSWORD);
  await app.button("Replace recovery key");
  await app.see("This is the only time it is shown.");
  recoveryKey = /(?:[A-Z2-7]{4}-){13}[A-Z2-7]{4}/.exec(await app.text())?.[0] ?? "";
  assert.ok(recoveryKey, "recovery key shown");
  await app.click("//div[@class='recovery']//input[@type='checkbox']");
  await app.button("Done");
  await app.button("Lock");

  await app.button("Forgot password?");
  await app.type("//textarea[@id='recovery-key']", recoveryKey);
  await app.button("Unlock");
  await app.see("Set a new master password");
  for (const cmd of ["list_entries", "has_recovery_key", "delete_backups"]) {
    assert.match(JSON.stringify(await app.invoke(cmd, { trash: false })), /mustChangePassword/, cmd);
  }
  await app.type("//input[@id='new-pw']", NEW_PASSWORD);
  await app.type("//input[@id='confirm-pw']", NEW_PASSWORD);
  await app.button("Change password");
  // The used key is replaced, and the new one shown.
  await app.see("This is the only time it is shown.");
  const newKey = /(?:[A-Z2-7]{4}-){13}[A-Z2-7]{4}/.exec(await app.text())?.[0] ?? "";
  assert.ok(newKey && newKey !== recoveryKey, "a new recovery key");
  await app.click("//div[@class='recovery']//input[@type='checkbox']");
  await app.button("Done");
  await app.click(item("Example Mail"));
  await app.button("Lock");
  assert.match(JSON.stringify(await app.invoke("unlock_with_recovery_key", { recoveryKey })), /wrongRecoveryKey/);
});

step("after a restart the vault is remembered and only the new password opens it", async () => {
  await app.stop();
  app = await App.start(profile);
  await app.see("Vault locked");
  await app.see("test.vault");
  await unlock(PASSWORD);
  await app.see("Wrong password.");
  await unlock(NEW_PASSWORD);
  await app.click(item("Example Mail"));
  await app.button("Reveal");
  await app.see(SECRET);
});

step("an older version of the vault file put in its place is noticed", async () => {
  const warning = "This vault file is an older version";
  const old = readFileSync(vault);
  await app.button("Move to trash");
  await app.see("Nothing here.");
  await app.button("Lock");
  writeFileSync(vault, old);
  for (let i = 0; i < 2; i++) {
    await unlock(NEW_PASSWORD);
    await app.see(warning);
    await app.click(item("Example Mail"));
    if (i === 0) await app.button("Lock");
  }
  await app.button("Use this version");
  await until("the warning to go", async () => !(await app.text()).includes(warning));
  await app.button("Lock");
  await unlock(NEW_PASSWORD);
  await app.click(item("Example Mail"));
  assert.ok(!(await app.text()).includes(warning), "accepted for good");
});
