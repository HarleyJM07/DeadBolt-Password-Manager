// Builds the extension into extension/dist, to load unpacked or to zip.
// The files are only stripped of their types, not bundled or minified, so
// what is published can be compared with the source.
//
//   npm run extension:build          for the store, which adds its own key
//   npm run extension:build -- --dev with the ID that debug builds accept

import { execFileSync } from "node:child_process";
import { copyFileSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const HERE = import.meta.dirname;
const ROOT = resolve(HERE, "..");
const OUT = join(HERE, "dist");
const read = (path: string) => readFileSync(path, "utf8");

rmSync(OUT, { recursive: true, force: true });
const tsc = join(ROOT, "node_modules/typescript/bin/tsc");
execFileSync(process.execPath, [tsc, "-p", HERE, "--noEmit", "false"], { stdio: "inherit" });

for (const file of ["popup.html", "popup.css"]) copyFileSync(join(HERE, "src", file), join(OUT, file));
copyFileSync(join(ROOT, "src-tauri/icons/32x32.png"), join(OUT, "icon-32.png"));
copyFileSync(join(ROOT, "src-tauri/icons/128x128.png"), join(OUT, "icon-128.png"));

const { version } = JSON.parse(read(join(ROOT, "package.json"))) as { version: string };
const manifest = { ...JSON.parse(read(join(HERE, "manifest.json"))), version };
if (process.argv.includes("--dev")) manifest.key = read(join(HERE, "dev-key.pub")).trim();
writeFileSync(join(OUT, "manifest.json"), JSON.stringify(manifest, null, 2));
