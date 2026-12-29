#!/usr/bin/env python3
"""Release helpers for .github/workflows/release.yml (SPEC.md §2).

  set-version X.Y.Z          set the version everywhere (then commit and tag vX.Y.Z)
  check-version TAG          the tag (vX.Y.Z) matches every version in the repo
  build-config OUT           Tauri config overrides for release builds
  latest-json DIR TAG REPO   write DIR/latest.json for the updater
  extension-zip DIR          pack extension/dist into DIR, for the Chrome Web Store
  checksums DIR              write DIR/SHA256SUMS.txt

Standard library only, and Python 3.10+, since the Linux build runner is Ubuntu 22.04.
"""

import base64
import datetime
import hashlib
import json
import os
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TAURI_CONF = ROOT / "src-tauri" / "tauri.conf.json"


def fail(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    sys.exit(1)


CARGO_VERSION = re.compile(r'(\[workspace\.package\][^\[]*?\nversion = ")([^"]+)(")')


def versions() -> dict[str, str]:
    cargo = CARGO_VERSION.search((ROOT / "Cargo.toml").read_text())
    lock = json.loads((ROOT / "package-lock.json").read_text())
    return {
        "src-tauri/tauri.conf.json": json.loads(TAURI_CONF.read_text())["version"],
        "package.json": json.loads((ROOT / "package.json").read_text())["version"],
        "package-lock.json": lock["packages"][""]["version"],
        "Cargo.toml": cargo.group(2) if cargo else "?",
    }


def set_version(version: str) -> None:
    version_of(f"v{version}")
    for name in ("src-tauri/tauri.conf.json", "package.json"):
        path = ROOT / name
        data = json.loads(path.read_text())
        data["version"] = version
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    path = ROOT / "package-lock.json"
    lock = json.loads(path.read_text())
    lock["version"] = lock["packages"][""]["version"] = version
    path.write_text(json.dumps(lock, indent=2, ensure_ascii=False) + "\n")
    path = ROOT / "Cargo.toml"
    text, n = CARGO_VERSION.subn(lambda m: m.group(1) + version + m.group(3), path.read_text())
    if n != 1:
        fail("couldn't find the [workspace.package] version in Cargo.toml")
    path.write_text(text)
    print(f"set version {version}; now run `cargo check` to update Cargo.lock, then commit and tag v{version}")


def version_of(tag: str) -> str:
    m = re.fullmatch(r"v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)", tag)
    if not m:
        fail(f"tag {tag!r} is not vMAJOR.MINOR.PATCH")
    return m.group(1)


def check_version(tag: str) -> None:
    want = version_of(tag)
    wrong = {f: v for f, v in versions().items() if v != want}
    if wrong:
        fail(f"tag {tag} doesn't match: " + ", ".join(f"{f} has {v}" for f, v in wrong.items()))
    print(f"all versions are {want}")


def build_config(out: str) -> None:
    """Windows code signing when the WINDOWS_SIGN_COMMAND repository variable
    is set (a Tauri signCommand, with %1 for the file to sign). No updater
    artifacts: they need the update-signing key, which the build must not
    see. The `sign` job makes the .sig files, and the packages are the same."""
    config: dict = {}
    sign = os.environ.get("WINDOWS_SIGN_COMMAND", "").strip()
    if sign:
        if "%1" not in sign:
            fail("WINDOWS_SIGN_COMMAND must contain %1 (the file to sign)")
        config["bundle"] = {"windows": {"signCommand": sign}}
    Path(out).write_text(json.dumps(config))
    print(f"wrote {out} (Windows signing {'on' if sign else 'off'})")


def signed_version(sig_text: str) -> str | None:
    """The version recorded in a Tauri .sig file's trusted comment."""
    lines = base64.b64decode(sig_text).decode().splitlines()
    comment = next((l for l in lines if l.startswith("trusted comment: ")), "")
    for field in comment.removeprefix("trusted comment: ").split("\t"):
        if field.startswith("version:"):
            return field.removeprefix("version:")
    return None


# Updater platform keys and the package each one installs. .deb installs
# only announce updates (SPEC.md §2), so they get no entry of their own.
PACKAGES = {
    "linux-x86_64": "*.AppImage",
    "windows-x86_64": "*.msi",
}


def latest_json(directory: str, tag: str, repo: str) -> None:
    version = version_of(tag)
    d = Path(directory)
    platforms = {}
    for key, pattern in PACKAGES.items():
        found = sorted(d.glob(pattern))
        if len(found) != 1:
            fail(f"expected one {pattern} in {d}, found {[p.name for p in found]}")
        package = found[0]
        sig_path = package.with_name(package.name + ".sig")
        if not sig_path.exists():
            fail(f"{sig_path.name} is missing: did the sign job run?")
        sig = sig_path.read_text().strip()
        # The app requires this (requireSignedVersion); catch it here, not on users' machines.
        if signed_version(sig) != version:
            fail(f"{sig_path.name} is signed for {signed_version(sig)!r}, not {version}")
        platforms[key] = {
            "signature": sig,
            "url": f"https://github.com/{repo}/releases/download/{tag}/{package.name}",
        }
    notes_file = d / "NOTES.md"
    manifest = {
        "version": version,
        "notes": notes_file.read_text().strip() if notes_file.exists() else "",
        "pub_date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platforms": platforms,
    }
    (d / "latest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote latest.json for {version}: {', '.join(platforms)}")


def extension_zip(directory: str) -> None:
    """The same files always give the same zip, so anyone can build it from
    the tag and compare: fixed dates and order, and no compression."""
    dist = ROOT / "extension" / "dist"
    manifest = json.loads((dist / "manifest.json").read_text())
    if "key" in manifest:
        fail("this is a development build: run `npm run extension:build` first")
    out = Path(directory) / f"DeadBolt_{manifest['version']}_chrome-extension.zip"
    with zipfile.ZipFile(out, "w") as z:
        for f in sorted(dist.iterdir()):
            info = zipfile.ZipInfo(f.name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(info, f.read_bytes())
    print(f"wrote {out}")


def checksums(directory: str) -> None:
    d = Path(directory)
    lines = []
    for f in sorted(p for p in d.iterdir() if p.is_file() and p.name not in {"SHA256SUMS.txt", "NOTES.md"}):
        lines.append(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}")
    (d / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n")
    print(f"wrote SHA256SUMS.txt ({len(lines)} files)")


if __name__ == "__main__":
    commands = {"set-version": set_version, "check-version": check_version, "build-config": build_config,
                "latest-json": latest_json, "extension-zip": extension_zip, "checksums": checksums}
    if len(sys.argv) < 2 or sys.argv[1] not in commands:
        fail(__doc__)
    commands[sys.argv[1]](*sys.argv[2:])
