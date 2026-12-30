# DeadBolt

An offline password manager for Windows and Linux. Your logins, payment cards and identities live in one encrypted file on your computer: no account, no cloud, no telemetry. The only time DeadBolt goes online is an optional daily check for updates.

- Strong encryption: Argon2id and XChaCha20-Poly1305, with everything in the vault encrypted, titles and usernames included.
- Passwords and passphrases from a built-in generator.
- Copy without revealing: secrets go straight to the clipboard, which is cleared after 30 seconds.
- Locks itself when idle, when you lock your screen, and before the computer sleeps.
- Optional recovery key, quick unlock with Windows Hello or your Linux keyring, and encrypted backups.
- Fills logins in Chrome and Chromium, if you turn that on, through [an extension](https://chromewebstore.google.com/detail/deadbolt/edcafhaffeplgadmlajifmnlifmkaken) that only talks to DeadBolt on your computer.
- Imports Bitwarden exports (unencrypted JSON or CSV).

## Install

Download from the [latest release](https://github.com/HarleyJM07/DeadBolt-Password-Manager/releases/latest):

| System | File | Notes |
|---|---|---|
| Windows 10/11 (x64) | `DeadBolt_<version>_x64_en-US.msi` | Not code-signed: Windows SmartScreen will warn. Choose "More info" → "Run anyway" after verifying the checksum. Updates itself. |
| Debian, Ubuntu and derivatives (x64) | `DeadBolt_<version>_amd64.deb` | `sudo apt install ./DeadBolt_<version>_amd64.deb`. The package is called `dead-bolt`. DeadBolt tells you about new versions; install them the same way. |
| Other Linux (x64) | `DeadBolt_<version>_amd64.AppImage` | `chmod +x` it and run it. Updates itself. |

### Browser extension

To fill logins in Chrome or Chromium, install [DeadBolt from the Chrome Web Store](https://chromewebstore.google.com/detail/deadbolt/edcafhaffeplgadmlajifmnlifmkaken) and turn on "Fill logins in Chrome and Chromium" in DeadBolt's settings. Then click the extension's button on a login page and choose **Connect**. It needs the app, version 0.5.0 or later.

### Verify your download

Each release has a `SHA256SUMS.txt`. Check the file you downloaded against it:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing          # Linux
```
```powershell
Get-FileHash .\DeadBolt_<version>_x64_en-US.msi        # Windows: compare with the line in SHA256SUMS.txt
```

## Before you rely on it

- **Your master password can't be recovered.** There is no account and no reset. Create a recovery key when DeadBolt offers it, print it, and keep it somewhere safe.
- **Back up your vault file.** DeadBolt keeps the last 10 versions in a `backups` folder next to the vault, but that's on the same disk. Copy the `.vault` file (or use Settings → Backup) to another drive now and then. Syncing it with your own cloud folder is fine: the file is encrypted, and DeadBolt warns instead of overwriting if the file changed elsewhere.
- **After importing, delete the export file.** A Bitwarden export holds every password in plain text.
- **On Linux, check your clipboard manager.** DeadBolt marks copied passwords so that they aren't recorded, but not every clipboard manager honours that. If yours keeps them, turn its history off, or exclude DeadBolt.
- **Quick unlock on Linux** is protected by your login session, not by biometrics: any program running as you can use it. Leave it off if that worries you.

## Security

[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) explains what DeadBolt protects against and where its protection stops. The file format is documented in [`docs/FORMAT.md`](docs/FORMAT.md) and the design in [`SPEC.md`](SPEC.md). The [privacy policy](docs/PRIVACY.md) covers the app and its browser extension.

**Reporting a vulnerability:** please don't open a public issue. Use GitHub's private reporting instead: the repository's **Security** tab → **Report a vulnerability**.

## Building from source

You need Rust (stable), Node.js 26 (see `.nvmrc`), and on Linux the WebKitGTK development packages listed in [Tauri's prerequisites](https://v2.tauri.app/start/prerequisites/).

```sh
npm ci
npm run tauri dev        # run in development
npx tauri build          # build release packages into target/release/bundle
cargo test --workspace   # run the tests
```

`CLAUDE.md` has more commands and an overview of the code.

## License

GPL-3.0-or-later. See [`LICENSE.md`](LICENSE.md).
