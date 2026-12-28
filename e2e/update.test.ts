// Updates a real AppImage from a local server: it must refuse a package that
// was tampered with, install a good one, restart as the new version and
// leave nothing of the old one running. Linux only. The steps build on each
// other, so the first failure skips the rest.
//
//   npm run e2e:update:build && npm run e2e:update

import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, readFileSync, readdirSync, readlinkSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { NEW_APPIMAGE, NEW_VERSION, OLD_APPIMAGE, OLD_VERSION, UPDATE_PORT } from "./build-update.ts";
import { App, Profile, annotate, describe, until } from "./driver.ts";

const PASSWORD = "correct horse battery staple";

let profile: Profile;
let app: App | undefined;
let appImage: string;
let vault: string;
let oldHelper: number;
let failed = false;

const newPackage = readFileSync(NEW_APPIMAGE);
/** What the server sends as the new version. */
let served = Buffer.from(newPackage);
let downloads = 0;

const server = createServer((request, response) => {
  if (request.url === "/latest.json") {
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/new.AppImage`;
    const signature = readFileSync(`${NEW_APPIMAGE}.sig`, "utf8").trim();
    response.setHeader("Content-Type", "application/json");
    response.end(JSON.stringify({ version: NEW_VERSION, notes: "Test notes", platforms: { "linux-x86_64": { url, signature } } }));
  } else if (request.url === "/new.AppImage") {
    downloads++;
    response.end(served);
  } else {
    response.writeHead(404).end();
  }
});

before(async () => {
  await new Promise<void>((done, fail) => server.once("error", fail).listen(UPDATE_PORT, "127.0.0.1", done));
  profile = new Profile();
  // AppImages mount themselves here; apart from any the developer has open.
  profile.env.TMPDIR = join(profile.dir, "tmp");
  mkdirSync(profile.env.TMPDIR);
  vault = join(profile.dir, "test.vault");
  appImage = join(profile.dir, "DeadBolt.AppImage");
  copyFileSync(OLD_APPIMAGE, appImage);
  app = await App.start(profile, appImage);
});
after(async () => {
  server.close();
  server.closeAllConnections();
  await app?.kill();
  await profile?.remove();
});

function step(name: string, run: () => Promise<void>) {
  test(name, async (t) => {
    if (failed) return t.skip("an earlier step failed");
    try {
      await run();
    } catch (e) {
      failed = true;
      const page = (await app?.text().catch(() => undefined)) ?? "(unavailable)";
      annotate("update test step failed", `${name}\n${describe(e)}\npage text: ${page}\ndriver output:\n${profile.log()}`);
      throw e;
    }
  });
}

/** Pids of processes for which `matches` holds. They can exit at any moment. */
function processes(matches: (proc: string) => boolean): number[] {
  return readdirSync("/proc")
    .filter((name) => /^\d+$/.test(name))
    .filter((pid) => {
      try {
        return matches(`/proc/${pid}`);
      } catch {
        return false;
      }
    })
    .map(Number);
}

/** The processes that keep an AppImage mounted, one per running copy. Still found after its file is replaced. */
const helpers = () => processes((proc) => readFileSync(`${proc}/cmdline`, "utf8").split("\0")[0] === appImage);

/** Where AppImages are mounted now. */
const mounts = () =>
  readFileSync("/proc/mounts", "utf8")
    .split("\n")
    .map((line) => line.split(" ")[1] ?? "")
    .filter((dir) => dir.startsWith(`${profile.env.TMPDIR}/.mount_`));

/** The web processes showing a page for the copy mounted at `mount`. */
const pages = (mount: string) =>
  processes(
    (proc) =>
      readFileSync(`${proc}/cmdline`, "utf8").includes("WebKitWebProcess") &&
      readlinkSync(`${proc}/cwd`).startsWith(mount),
  );

async function openSettings() {
  await app!.button("Settings");
  await app!.see("Check for updates");
}

step("the old version offers the update", async () => {
  await app!.see("Create a new vault");
  assert.deepEqual(await app!.invoke("create_vault", { path: vault, password: PASSWORD, acceptWeak: false }), { ok: null });
  await app!.refresh();
  await openSettings();
  await app!.see(`You're on version ${OLD_VERSION}.`);
  await app!.button("Check now");
  await app!.see(`DeadBolt ${NEW_VERSION} is available.`);
  await app!.see("Test notes");

  assert.equal(mounts().length, 1, "one copy is mounted");
  const running = helpers();
  assert.equal(running.length, 1, "one helper process");
  oldHelper = running[0]!;
});

step("a package that was tampered with is refused", async () => {
  served[served.length - 1]! ^= 1;
  await app!.button("Install and restart");
  await app!.see(/signature/i);
  assert.equal(downloads, 1, "it was downloaded");
  assert.ok(readFileSync(appImage).equals(readFileSync(OLD_APPIMAGE)), "the AppImage is unchanged");
  assert.deepEqual(helpers(), [oldHelper], "the app is still running");
  served = Buffer.from(newPackage);
});

step("installing replaces the AppImage and restarts, leaving no old process or mount", async () => {
  const [oldMount] = mounts();
  await app!.button("Install and restart");
  await until("the new version alone, showing its window", async () => {
    const [running, mounted] = [helpers(), mounts()];
    const state = `helpers ${running} (old: ${oldHelper}), mounts ${mounted} (old: ${oldMount})`;
    assert.ok(running.length === 1 && running[0] !== oldHelper, state);
    assert.ok(mounted.length === 1 && mounted[0] !== oldMount, state);
    assert.ok(pages(mounted[0]!).length > 0, `no page yet; ${state}`);
    return true;
  });
  assert.equal(downloads, 2);
  assert.ok(readFileSync(appImage).equals(newPackage), "the AppImage is the new version");
});

step("the new version opens the vault and is up to date", async () => {
  // WebDriver can't take over a copy it didn't start.
  await app!.kill();
  await until("the restarted copy to stop", async () => helpers().length === 0 && mounts().length === 0);
  app = await App.start(profile, appImage);
  await app.see("Vault locked");
  await app.type("//input[@id='pw']", PASSWORD);
  await app.button("Unlock");
  await openSettings();
  await app.see(`You're on version ${NEW_VERSION}.`);
  await app.button("Check now");
  await app.see("DeadBolt is up to date.");
});
