# DeadBolt threat model

What DeadBolt protects, from whom, how, and where the protection stops. `SPEC.md` has the design; `docs/FORMAT.md` has the file format. This document describes the app as built, except where a section says it is planned. Report security problems privately (see the README), not in public issues.

## What is protected

| Asset | Where it lives |
|---|---|
| Vault contents: entries, folders, tags, Trash, titles and usernames included | Encrypted in the `.vault` file; decrypted only in the app's Rust process while unlocked |
| Master password | Typed into the window; never stored |
| Vault key (VK), 256-bit random | Wrapped (encrypted) in the vault header; in Rust memory while unlocked |
| Recovery key, if created | Shown once; on paper or wherever the user keeps it |
| Quick-unlock secret, if enabled | OS keystore (Secret Service on Linux, Windows Hello key on Windows) |

Everything in the vault is encrypted, not just passwords: someone with the file learns nothing about which sites you have accounts on.

## Who we defend against

In scope:

1. **Someone who has a copy of the vault file**: a stolen laptop or disk, a synced folder or cloud backup, a USB stick, the rolling backups next to the vault, or an exported backup.
2. **Other non-admin users on the same computer.**
3. **A malicious or compromised update server, or a network attacker** between DeadBolt and GitHub.
4. **Hostile input files**: a crafted `.vault` file or a crafted Bitwarden export opened in DeadBolt.

Out of scope (DeadBolt can't defend against these; nothing running on the same account can):

- **Malware running as your user.** It can log keystrokes, read the screen and clipboard, read process memory of the web renderer, and (see below) use quick unlock on Linux.
- **An administrator, root, or a compromised OS kernel.**
- **Someone using your computer while the vault is unlocked.** Auto-lock limits the window.
- **A weak master password combined with a stolen file.** Argon2 slows guessing; it can't make `password123` safe.
- **Forgetting the master password without a recovery key.** There is no backdoor, by design.

## 1. Someone with the vault file

**Protections**
- The payload is encrypted with XChaCha20-Poly1305 under the VK. The whole header (KDF settings, key wraps) is authenticated as associated data, so any change to the file is detected and rejected; nothing is decrypted from a tampered file.
- The VK is wrapped with a key derived from the master password by Argon2id. New vaults are tuned to take about a second to unlock on the machine that creates them, and never use less than 256 MiB, 3 passes and 4 lanes; Settings can raise the cost further. Every password guess costs that much memory and time, and the work can't be shared across vaults (per-vault random salt).
- The recovery-key wrap uses a 256-bit random key: not guessable.
- The plaintext is padded to a multiple of 4 KiB before encryption, hiding the exact size of the vault.
- Changing the master password, or replacing or removing the recovery key, re-encrypts the vault under a new VK. The old password or recovery key can't open any version saved after that, even together with an older copy of the file.
- New vault and backup passwords are rated with zxcvbn, and one that is easy to guess is only used if you insist.
- Quick-unlock data is never in the vault file, so a copied file can only be opened with the master password or recovery key.

- An older copy of the vault put in place of the current one, which undoes later changes and even a password change, is pointed out after unlocking, if this computer opened or saved both versions.

**What the file still reveals** (the header is plaintext): that it is a DeadBolt vault, a random vault ID, the Argon2 settings, the creation time, and the app version that wrote it. The file's size (to within 4 KiB) and modification time are visible as with any file.

**Residual risks**
- **Offline guessing.** The file can be copied and attacked on fast hardware with no limit on attempts. Only the master password's strength and Argon2's cost stand in the way. Use a long passphrase; the built-in generator makes good ones.
- **Old backups keep old passwords.** The rolling backups (`backups/` next to the vault) are copies of earlier versions of the file. After you change your master password, those backups still open with the *old* password (and the old recovery key). If you changed the password because the old one leaked, delete the backups too (Settings → Backup → Delete earlier versions). Copies someone already took can't be recalled: also change the passwords that were in them. In the same way, raising the unlock time doesn't strengthen existing backups: they keep the Argon2 settings they were written with.
- **Password changes made with version 0.3.1 or earlier** kept the VK, so someone with the old password and an old copy of the file can still open the vault. Changing the password (or replacing the recovery key) once more with a later version fixes that.
- **Vaults from version 0.1.0** use the minimum Argon2 settings above until you change the unlock time in Settings.
- **Older copies this computer never saw**, such as a version saved on another computer, are not recognised as old, and neither is anything after `history.json` is deleted. Before unlocking there is no hint either: if a password change was undone, the new password is simply wrong.
- **Exported backups** are protected only by the password chosen at export time, which may be weaker than the master password. The recovery key doesn't open them.

## 2. Other users on the same computer

**Protections**
- On Linux the vault, its backups, `config.json`, `quick-unlock.json`, `history.json`, `browsers.json` and `instance.lock` are readable only by you (0600, folders 0700). (Up to version 0.5.0, others could open the local data folder and `instance.lock` if your home folder let them in, and so keep DeadBolt from starting.) On Windows, all but the vault and its backups live under your profile, which other users can't read, and the vault, its backups and exports are readable only by you and administrators wherever they are on a local drive.
- Other users can't read the app's memory, your clipboard, or your Secret Service (Linux) or Windows Hello keys.
- In release builds on Linux the app process is marked non-dumpable: a crash writes no core file with decrypted secrets, and even processes running as *you* can't attach a debugger to it or read its memory through `/proc` (root still can).
- On Windows, your other programs can't open DeadBolt's process to read or change its memory, or lift that restriction. This raises the bar rather than closing the door: administrators can get around it, and so can malware running as you, for example by tampering with DeadBolt before it starts.

**Residual risks**
- On Windows, a vault on a network or removable drive is readable by whoever can read its folder, which makes it only as safe as case 1. So are a vault and backups written by version 0.3.1 or earlier outside your profile: the vault until it is next saved, old backups until they are replaced or deleted.
- `config.json` names the last vault's path; `quick-unlock.json` lists enrolled vault IDs and enrollment times; `history.json` holds fingerprints of vault files, which show how often a vault was saved here. None of them holds anything that unlocks a vault.

## 3. Update server and network

The update check is the only network connection DeadBolt makes. It can be turned off in Settings.

**Protections**
- Every update package must carry a valid signature from the DeadBolt update key; the app has the public key built in. A package that doesn't verify is never installed.
- The signature covers the version it was made for, and the app checks it against the version the server announces (`requireSignedVersion`). A tampered server can't present an older, genuinely signed release as a new one to roll users back to a known-vulnerable version. Only newer versions are offered.
- The check and install run in Rust; the web view has no access to the updater.
- The request goes to a fixed GitHub URL over HTTPS and carries no identifiers: no vault data, no app version, no device ID. GitHub sees your IP address.
- Releases are built by CI. The signing key is held in a GitHub environment that needs the maintainer's approval for each release and only allows version tags, and only a separate signing job can read it, not the build, which runs code from every dependency; release builds use no caches; CI actions are pinned to commit SHAs. Releases are created as drafts and only reach users when published.

**Residual risks**
- **Freeze.** The update manifest itself isn't signed, so an attacker who controls the response can hide updates from you. They can't make you install anything unsigned.
- **Compromise of the update key or the maintainer's GitHub account** would allow a malicious signed update. The environment approval narrows this to someone who can also approve releases.
- **A compromised build dependency** can't read the signing key, but could still tamper with the packages of a release before they are signed.
- **`.deb` installs** don't update themselves; they show that an update exists and leave installing to you.
- **Windows installers are not code-signed**, so Windows SmartScreen will warn, and you can't verify the publisher through Windows. Verify downloads with `SHA256SUMS.txt` from the release page.

## 4. Hostile files

**Protections**
- The vault parser bounds-checks everything before using it: Argon2 settings from a header are limited (64 MiB–1 GiB memory, 2–64 passes, at most 32 GiB of memory × passes, 1–16 lanes) and files over 256 MiB are refused, so a crafted file can use at most 1 GiB and about half a minute per attempt to open it. An attempt can't be cancelled. Unknown versions and header fields are rejected. The parser is fuzzed and covered by test vectors.
- Nothing in a header is trusted until the file decrypts with your key.
- Bitwarden imports are parsed in Rust with a 64 MiB limit, fuzzed, and staged: nothing is added until you confirm the preview. Parse errors give a line and column only, never the file's text. Exports with absurdly many or deeply nested folders are refused, and checking a vault's folders takes time proportional to their number.
- Imported text is shown as text; the UI never renders vault data as HTML.

## The app's internal boundary: the web view

The interface runs in a web view (WebKitGTK on Linux, WebView2 on Windows) that is treated as less trusted than the Rust core:
- It loads only DeadBolt's own bundled files, under a strict Content Security Policy (no remote content, no inline scripts). It can't load or send anything over the network by itself, go to another page or open windows, and it has no general file-system or shell access, only DeadBolt's own commands.
- Its form autofill is turned off, so it doesn't save usernames, addresses and other text you type into entries outside the vault. (Up to version 0.3.1 it was left on, and WebView2 on Windows may have kept some of that text in its own profile folder.)
- Lists and search results carry no secrets. A password, card number or similar reaches the web view only when you click to reveal it, and copying goes from Rust straight to the clipboard without passing through the web view.

**Residual risks**
- If the web view were compromised while the vault is unlocked (for example through a WebKit bug), it could call the same commands the UI does, including revealing every secret. The design keeps secrets out of the web view's *routine* data; it doesn't stop an attacker who controls the web view. Blocking network requests and navigation makes it harder to send secrets out, not impossible, since a bug in the web view may get around its restrictions. It can't choose files either: Rust shows the file dialogs, so files are only read and written where you say.
- The master password, revealed fields and fields you are editing pass through the web view's JavaScript, which runs in a separate renderer process. Its memory can't be wiped reliably (strings are garbage-collected), and that process isn't covered by these process protections.

## Memory, disk and clipboard

- Decrypted secrets in Rust are held in types that are wiped when dropped, and the whole decrypted vault is dropped on lock. Copies made by the OS or libraries outside DeadBolt's control (the web view, the clipboard, messages between the web view and Rust and their JSON encoding, the password strength estimator) can't be wiped.
- **Swap and hibernation**: the vault key and the keys that wrap it are locked into RAM, so the OS doesn't write them to swap (unless it refuses the lock, in which case DeadBolt carries on without). Decrypted entries, the master password while it is being checked, and the web view's memory are **not** locked and may reach swap. Hibernation writes all of RAM to disk, locked or not; DeadBolt locks the vault first, but can't wipe the web view's memory. Use full-disk encryption (BitLocker, LUKS) or encrypted swap.
- **Windows crash reports**: DeadBolt asks Windows to leave heap memory out of crash reports. An administrator can still set up full crash dumps, and then a crash while unlocked could write secrets to disk.
- **Clipboard**: anything copied can be read by other programs in your session until it is cleared (30 s by default, and on lock or exit, if it still holds what DeadBolt copied; not if DeadBolt crashes or is killed first). On Windows, copies are excluded from clipboard history and cloud clipboard sync. On Linux, copies are marked as passwords, which KDE's and some other clipboard managers follow by not recording them; others may keep them in their history. If yours does, turn its history off or exclude DeadBolt from it.

## Locking

- The vault locks after a period of inactivity (5 minutes by default), when the session or screen locks, and before the computer sleeps. On Linux, sleep is held off briefly until that is done; without systemd-logind, only the inactivity lock works. Locking drops the decrypted vault and clears the clipboard if it still holds a copied secret.
- After three wrong master passwords in a row, each further try waits longer (1 s, 2 s, 4 s, … up to 30 s). This is counted per vault file and starts again when DeadBolt restarts. It only slows guessing through the app; someone with a copy of the file isn't affected (see case 1).
- Creating, replacing or removing the recovery key, turning on quick unlock and exporting a backup ask for the master password, so brief access to an unlocked vault doesn't give lasting access. It still shows every password in it.
- Only one copy of DeadBolt runs at a time. Starting it again brings up the window of the first, over a channel that only your own programs can use. Unless the browser extension is turned on, all they can do with it is bring up the window.
- If you choose "Keep DeadBolt running in the tray" (off by default), closing the window doesn't quit or lock it: the vault stays unlocked until one of the above locks it, or you do from the tray icon.

## Quick unlock

Quick unlock trades some protection for convenience; it is off by default.
- The master password is always required the first time after the app starts, and again after 14 days (configurable, 1–90), and whenever the master password changes.
- **Linux**: the secret is stored in the Secret Service (GNOME Keyring / KWallet), which is protected by your login session, not by biometrics. Any program running as you can read that secret and, with `quick-unlock.json`, open the vault without the master password. The "password first after each start" rule is enforced by DeadBolt, not by cryptography, so it doesn't bind such a program. Don't enable quick unlock if you are worried about software running under your account.
- **Windows**: the secret comes from a Windows Hello signature, which requires you to confirm with your face, fingerprint or PIN.
- Neither the keystore secret nor `quick-unlock.json` is useful alone, and neither is ever part of the vault file or its backups.

## Browser extension

Since version 0.5.0; the design is in `SPEC.md` §12. It is off by default; with it off, nothing here applies.

**What it adds to protect:** a login leaves DeadBolt for the browser each time you fill it. From then on it is as safe as the browser and the page.

**Who it defends against**
- **Websites.** A page can't contact DeadBolt or the extension, or cause a fill. A login is only offered for the exact site it is saved for, so a lookalike address gets nothing. DeadBolt checks the site, not just the extension, and only the page you were looking at when you clicked is filled.
- **Embedded frames, sandboxed and changed pages.** Only the top document is filled, not if it was replaced in the meantime, and not if its site keeps it in a sandbox, as sites do with other people's pages. (Version 0.5.0 filled sandboxed pages.)
- **Other extensions.** Chrome only lets DeadBolt's own extension start the helper.
- **Other users on the computer.** Only your own programs can reach the local channel.
- **Hostile messages.** What arrives over the channel is limited to 64 KiB a message and parsed strictly. Fuzzing checks that no sequence of messages crashes DeadBolt or gets out more than you allowed.

**Residual risks**
- **The page sees what is filled.** A legitimate site that was hacked, or runs a hostile script, can read the password as if you had typed it. So can another extension that you allowed to read that site.
- **Programs running as you.** Any of them can start the helper and claim to be the extension, and the token that connects a browser is in Chrome's profile, where they can read it. They remain out of scope, but this gives them an easier way than before to passwords in an unlocked vault. DeadBolt therefore asks the first time each login is used, so a program can't quietly collect them all. It can still get a login you already approved since DeadBolt started, or trick you into approving one. Without approval, it can find out which sites you have logins for, with their titles and usernames, by asking about one site after another. It could also turn the setting on or connect itself by changing DeadBolt's own settings files, but the question for each login remains.
- **A malicious update of the extension**, for example through a stolen store account. It would get every login you fill, and could ask about sites in the same way, but not read the master password. It is published from an account with 2-step verification, and Chrome asks you again if an update wants more access to your browsing.
- **Copies in the browser's memory** can't be wiped.
