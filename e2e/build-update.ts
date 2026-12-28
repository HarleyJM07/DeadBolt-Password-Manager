// Builds the two AppImages update.test.ts needs: this version, and the same
// code calling itself NEW_VERSION. Both are release builds, since debug ones
// don't harden the process, but they trust a throwaway signing key and look
// for updates on this machine only. They get their own target folder, so
// they can't be mistaken for real builds.
//
//   npm run e2e:update:build

import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "..");
const TARGET = join(ROOT, "target/update-test");

export const NEW_VERSION = "99.0.0";
export const OLD_VERSION = (JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { version: string }).version;
export const UPDATE_PORT = 4644;
export const OLD_APPIMAGE = join(TARGET, "old.AppImage");
export const NEW_APPIMAGE = join(TARGET, "new.AppImage");

function build(version: string, output: string, pubkey: string, privateKeyFile: string) {
  const config = {
    version,
    plugins: {
      updater: {
        pubkey,
        endpoints: [`http://127.0.0.1:${UPDATE_PORT}/latest.json`],
        dangerousInsecureTransportProtocol: true,
      },
    },
  };
  execFileSync("npx", ["tauri", "build", "--ci", "--bundles", "appimage", "--config", JSON.stringify(config)], {
    cwd: ROOT,
    stdio: "inherit",
    env: { ...process.env, CARGO_TARGET_DIR: TARGET },
  });
  const built = join(TARGET, "release/bundle/appimage", `DeadBolt_${version}_amd64.AppImage`);
  // Signed separately, as in release.yml: the build never sees the key.
  execFileSync("npx", ["tauri", "signer", "sign", "--app-version", version, built], {
    cwd: ROOT,
    stdio: "inherit",
    env: {
      ...process.env,
      TAURI_SIGNING_PRIVATE_KEY: readFileSync(privateKeyFile, "utf8"),
      TAURI_SIGNING_PRIVATE_KEY_PASSWORD: "",
    },
  });
  copyFileSync(built, output);
  copyFileSync(`${built}.sig`, `${output}.sig`);
}

if (import.meta.main) {
  const keys = mkdtempSync(join(tmpdir(), "deadbolt-update-key-"));
  try {
    const key = join(keys, "key");
    execFileSync("npx", ["tauri", "signer", "generate", "--ci", "--password", "", "--write-keys", key], {
      cwd: ROOT,
      stdio: "ignore", // it prints the key
    });
    const pubkey = readFileSync(`${key}.pub`, "utf8").trim();
    mkdirSync(TARGET, { recursive: true });
    build(OLD_VERSION, OLD_APPIMAGE, pubkey, key);
    build(NEW_VERSION, NEW_APPIMAGE, pubkey, key);
  } finally {
    rmSync(keys, { recursive: true, force: true });
  }
}
