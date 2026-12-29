# DeadBolt — Specification (v1)

Status: draft · Last updated: 2026-12-11

## 1. Summary

An open-source, offline-first desktop password manager for **Windows and Linux**, built in **Rust with Tauri** and a **React + TypeScript** UI. It stores logins, payment cards and identities in a single encrypted local vault file. The app is meant for public release under **GPL-3.0**.

### Goals
- Strong, modern, auditable cryptography, with a small and documented file format.
- Decrypted secrets stay in Rust memory and reach the webview only when a user explicitly reveals them.
- Never lose or corrupt the vault: atomic writes plus rolling backups.
- Polished enough for non-technical users to install and use.

### Non-goals for v1
- Cloud sync, a sync server, or multi-device support. The vault is a local file; users may sync it themselves at their own risk.
- Filling by itself on page load, and global autotype. (A browser extension that fills logins on request is designed in §12, not built yet.)
- TOTP and secure-note entry types.
- Password health reports, password history, and HIBP breach checks.
- macOS, mobile, and sharing or multi-user vaults.
- KeePass import.

## 2. Platforms & Distribution

| Item | Decision |
|---|---|
| Platforms | Windows 10/11 (x64), Linux (x64) |
| Name | **DeadBolt**. App ID `io.github.harleyjm07.deadbolt`: it names the config and data folders and the quick-unlock keystore entries, so it must never change. The vault format keeps its internal `PWMVAULT` magic, `pwm/v1/…` labels and `.vault` extension. |
| Packages | Windows: MSI. Linux: AppImage + .deb (package `dead-bolt`, since Tauri kebab-cases the product name and can't override it). The MSI keeps a fixed WiX upgrade code so new versions replace old ones. |
| Code signing | Windows installers are not code-signed, so SmartScreen warns. The release workflow has an optional signing step (`WINDOWS_SIGN_COMMAND`), off unless that variable is set. |
| Releases | GitHub Releases, built by CI (`.github/workflows/release.yml`) from a `vX.Y.Z` tag. The build jobs use no caches and never see the update-signing key, because building runs code from every dependency. A separate `sign` job, which runs only the Tauri CLI, signs the finished packages in the `release` environment, which holds the key behind required-reviewer approval and a `v*` tag rule. Actions are pinned to commit SHAs. The workflow creates a **draft**; users get the update only once it is published. Assets: `.deb`, AppImage, MSI, their `.sig` files, `latest.json` and `SHA256SUMS.txt`. Linux packages are built on Ubuntu 22.04 for older-glibc compatibility. |
| Updates | Tauri updater plugin. The app checks on startup, at most once per 24 h (a manual "Check now" is always available), and the user can turn checks off in Settings. The update-signing key is a secret of the `release` environment (see Releases), separate from any code-signing key; its public key is in `tauri.conf.json`. Details below the table. |
| Network | The updater check is the **only** network call the app ever makes. |
| License | GPL-3.0-or-later |

Update details:
- The manifest is `latest.json` on the latest GitHub release. The request is a fixed URL with the plugin's own user agent (no app version, no identifiers); GitHub sees the IP address.
- The check, download and install run in Rust. The webview has no updater-plugin permissions, only the app's `update_status`, `check_for_updates` and `install_update` commands.
- Every package is verified against the update public key before install. `requireSignedVersion` is on: the signature's signed comment must name the version the manifest announces, so a tampered manifest can't pass off an older signed release as new. Only newer versions are offered (no downgrades).
- AppImage and MSI (passive mode) update in place: the vault locks and the app restarts, without passing on its open files (an inherited AppImage handle would keep the old image mounted). `.deb` installs only announce the update, because the package manager owns those files and the plugin's fallback would ask for the user's sudo password itself.
- `bundle.createUpdaterArtifacts` is off everywhere, so no build needs the signing key. The `.sig` files come from `tauri signer sign --app-version` on the finished packages.

## 3. Architecture

```
┌──────────────────────────── Tauri app ────────────────────────────┐
│  Webview (React + TS)                Rust core                    │
│  ─────────────────────               ─────────────────────────    │
│  Views, forms, search      ──IPC──▶  commands (thin layer)         │
│  Holds metadata only                 vault service (state, lock)   │
│                                      crypto  (KDF, AEAD, keys)     │
│                                      format  (read/write file)     │
│                                      platform (clipboard,          │
│                                        keychain/Hello, lock events)│
│                                      import / export               │
└────────────────────────────────────────────────────────────────────┘
```

### Proposed crate/workspace layout
- `crates/vault-core`: crypto, the file format, the vault model and import/export. It has **no Tauri dependency**, so it can be unit-tested and fuzzed on its own.
- `crates/platform`: OS integrations (lock and sleep events, keystore, locked memory, process hardening, private files, the local channel, the registry). The only crate allowed `unsafe`, for Win32 FFI and locked memory. Clipboard handling lives in `src-tauri` (`arboard`).
- `crates/browser-host`: the helper between a browser and DeadBolt (§12).
- `src-tauri`: the Tauri app, IPC commands, the app state machine and the updater.
- `ui/`: the React + TypeScript frontend (Vite).

### Trust boundary: minimal-trust webview
- The decrypted vault lives only in Rust, in types that use `zeroize` / `secrecy`.
- IPC list and search commands return **metadata only**: id, title, username, primary URL host, folder, tags, entry type and timestamps. They never return passwords, card numbers, CVVs or identity document numbers.
- Secret fields reach the UI only through an explicit `reveal_field(entry_id, field)` call, which the user triggers. The UI must drop the revealed value when it hides the field, navigates away, or the vault locks.
- **Copy happens in Rust.** `copy_field(entry_id, field)` writes to the clipboard from the backend, so the secret never passes through JS.
- Editing sends new secret values to Rust once, on save.
- The webview can only navigate to the app's own page (`navigation.rs`); the CSP doesn't cover navigation, which could otherwise carry data out in a URL. WebView2 may send the request before it hears that a navigation is refused, so on Windows it is also started without a way to find any host (`--host-resolver-rules`).
- File dialogs are opened by Rust (`files.rs`), which keeps the chosen path for the command it was chosen for. The webview only gets the path to show it; no command takes one from it.
- Tauri configuration: a strict CSP, no remote content, a minimal capability allowlist, no shell or fs plugins exposed to the webview, and devtools disabled in release builds.

## 4. Cryptography

### Primitives
- KDF: **Argon2id** (`argon2` crate).
- AEAD: **XChaCha20-Poly1305** (`chacha20poly1305` crate), with 192-bit random nonces.
- RNG: the OS CSPRNG (`getrandom` / `OsRng`).
- Secret memory: `zeroize`, through the `SecretString` and `SecretKey` types.
- Key memory: every `SecretKey` (the VK and KEKs) stays at one address and gets a page of its own, locked into RAM (`mlock`/`VirtualLock`) so it isn't written to swap. `vault-core` takes the memory through a hook (`set_key_memory`) that the app fills from `platform`. If the OS refuses to lock more, keys fall back to the heap. Decrypted entries and Argon2's working memory are not locked: they are too large for the limits the OS sets. See `docs/THREAT_MODEL.md` (swap).

### Key hierarchy
```
Master password ──Argon2id(salt, params)──▶ KEK_pw ─┐
Recovery key (optional) ──HKDF-SHA256──▶ KEK_rk ────┼──wraps──▶ Vault Key (VK, 256-bit random)
Quick-unlock secret (optional, OS keystore) ────────┘                    │
                                                         VK encrypts the vault payload
```
- **Rotation:** changing the master password, and replacing or removing the recovery key, generate a new VK and re-encrypt the payload under it. Re-wrapping the old VK would not revoke anything: whoever had the old password or recovery key can take the VK from any older copy of the file, such as a rolling backup.
  - A recovery key can't be carried over to a new VK, since only its holder can derive its KEK. So a password change on a vault that has one creates a new recovery key, shown once.
  - Changing only the unlock time, or adding the first recovery key, revokes nothing and keeps the VK.
- Each wrap is an XChaCha20-Poly1305 encryption of the VK with its own random nonce, using a per-kind AAD label (`pwm/v1/wrap/password`, `…/recovery`, `…/quick-unlock`) so a wrap made for one kind can't be used as another.
- The master password is **NFC-normalized** before Argon2id, so the same password typed on different keyboards or platforms derives the same key.
- KDF parameters read from a header are bounds-checked before use (m 64 MiB–1 GiB, t 2–64, m × t at most 32 GiB, p 1–16), so a crafted file can't exhaust memory or keep the CPU busy for more than about half a minute. DeadBolt itself never picks more than 512 MiB. (Up to 0.3.1 the limit was 2 GiB with any t.) Vault files over 256 MiB are neither read nor written.
- **Default Argon2id parameters:** m = 256 MiB, t = 3, p = 4. They are stored in the header, so they can change later without a format change, with a floor of m = 64 MiB and t = 2.
- **Calibration:** creating a vault measures the machine and picks parameters that take about 1 s to unlock.
  - It only raises the cost, never below the defaults, even where those take longer than the target: attackers don't use the user's machine, so a slow or busy one must not produce a weaker vault.
  - Memory goes up first, to at most 512 MiB so that machines with less memory can still open the vault, and then passes. Parallelism stays at 4.
  - Settings can re-key an existing vault for about 1, 2, 3 or 5 s ("Unlock time"). This needs the master password and turns quick unlock off, like a password change. Vaults created before this feature keep the defaults until then.
  - Changing the master password and exporting a backup keep the vault's parameters, raised to the defaults if lower.
- **Recovery key:** offered during onboarding and can be created, replaced or removed later in Settings; replacing and removing need the master password and turn quick unlock off, because the VK changes. It is 256 bits of randomness shown as 56 Base32 characters in 14 groups of 4 (`XXXX-XXXX-…`), including a 24-bit checksum that catches typos, and the app offers a printable recovery sheet. It is high-entropy, so it uses HKDF rather than Argon2; the KEK is bound to the vault ID. Exact encoding and derivation: `docs/FORMAT.md`.
  - It is the one secret the webview receives without a reveal: it has to be shown to the user, once, right after it is created. The UI drops it when the user confirms they saved it.
  - A password change doesn't affect it; replacing it invalidates the old one.

### Vault file format (`.vault`, version 1)
The full byte-level layout is in `docs/FORMAT.md`. In summary:
```
magic "PWMVAULT" (name TBD) ‖ version u16 LE ‖ header_len u32 LE ‖ header (CBOR)
  ‖ payload_nonce[24] ‖ XChaCha20-Poly1305(VK, nonce, padded CBOR(vault), AAD = everything before the nonce)
header = { vault_id[16], kdf: { alg: "argon2id", m, t, p, salt[16] },
           wraps: [ { kind: "password"|"recovery", nonce[24], ct[48] } ], created_at, writer }
```
- The whole header is authenticated as AAD, so any tampering with the KDF parameters or wraps is detected.
- A fresh payload nonce is used on every save. It sits outside the header, so a nonce never has to be chosen before encryption.
- The plaintext is `len u64 ‖ data ‖ zeros`, padded to a multiple of 4 KiB before encryption to hide the exact size.
- `vault_id` is a random per-vault ID, used to bind local quick-unlock data and backups to a vault.
- Unknown `version` values and unknown header keys are rejected with a clear error. Format migrations must be explicit and tested.
- The parser is covered by a fuzz target (`fuzz/`) and a checked-in test vector.

## 5. Unlock & Locking

### Unlock methods
1. **Master password.** Always available and always required on first unlock after the app starts.
2. **OS biometrics/keychain quick unlock.** Opt-in per device.
   - Windows: Windows Hello (`KeyCredentialManager`). A Hello-protected key signs a fixed challenge; the signature is fed through HKDF to make the quick-unlock KEK that wraps the VK. That wrap is stored locally (in the app data dir) and **not** in the vault file.
   - Linux: there is no standard biometric API, so this stores 32 random bytes in the Secret Service (GNOME Keyring / KWallet). The UI must say plainly that this is protected by the OS login session, not by biometrics.
     - It talks to the Secret Service directly over the zbus already used for logind, not through the `keyring` crate, which would add a second D-Bus stack (zbus 5) and a Diffie-Hellman/AES stack.
     - It uses the `plain` transfer algorithm. The Secret Service has no per-app access control, so any process of the user can read the item anyway; encrypting the transfer wouldn't keep it from them.
     - A service that doesn't start and answer within 10 seconds counts as unavailable; D-Bus alone would wait two minutes.
   - The secret only yields a KEK (HKDF, bound to the vault ID and the current password wrap; see `docs/FORMAT.md`). That KEK unwraps a copy of the VK kept in `quick-unlock.json` in local, non-roaming app data. Neither half works alone.
   - The master password is required for the first unlock after each app start; quick unlock then works for that vault until the app exits.
   - Quick unlock is invalidated when the master password changes (cryptographically, through the KEK binding), after **14 days** without a master-password unlock (configurable, 1–90), and if the user disables it. An invalid or expired record is deleted together with its keystore secret.
   - Windows Hello was checked by hand on Windows before v0.1.0 (from the CI-built MSI), along with locking on Win+L and sleep, and clipboard-history exclusion. There are no automated tests for these.
3. **Recovery key.** Available from the unlock screen through "Forgot password?". After a successful recovery unlock, the user must set a new master password (no current password asked) before anything else is shown. Rust enforces this: until then, every other command that uses the vault fails. A recovery unlock doesn't enable quick unlock.
- **Changing the master password** (Settings) asks for the current one, except right after a recovery unlock. It turns quick unlock off, since its wrap is bound to the old password, and replaces the recovery key if there is one (§4).
- **Lasting access needs the master password**, not just an unlocked vault: creating, replacing or removing the recovery key, turning on quick unlock, and exporting a backup all ask for it. The backend checks it.

### Wrong-password handling
- No lockout, because the file is local and an attacker would copy it anyway. The backend adds a growing wait before each master-password attempt after three wrong ones in a row (1 s, 2 s, 4 s, … capped at 30 s; reset by a success). Attempts run one at a time, so the webview can't skip the wait by sending several at once. Failures are counted per vault file until the app exits, and everywhere the master password is asked for, Settings included. It only slows guessing through the app.

### Auto-lock
- If the vault is locked while an unlock is still running, the unlock is discarded.
- After an idle timeout. The default is 5 minutes, configurable from 1 to 60 minutes or off. "Idle" means no keyboard or mouse activity in the app's window (reported to Rust at most every 20 s) and no IPC calls. Idle time is measured on both the monotonic and the wall clock, because on Linux the monotonic clock stops while suspended.
- When the OS locks the screen, suspends or hibernates.
  - Windows: a hidden top-level window gets `WM_WTSSESSION_CHANGE`/`WTS_SESSION_LOCK` (via `WTSRegisterSessionNotification`) and `WM_POWERBROADCAST`/`PBT_APMSUSPEND`. Modern Standby sends no suspend message; the session locks when the screen turns off, which the lock notification catches.
  - Linux: systemd-logind over the system D-Bus: `Manager.PrepareForSleep(true)`, the session's `Lock` signal, and the session's `LockedHint` turning true (GNOME/KDE screen lockers set this rather than sending `Lock`). Match rules require the sender to be `org.freedesktop.login1`, so other programs can't fake these. A logind delay inhibitor holds off sleep until the vault is locked (at most logind's own limit, 5 s by default). If the D-Bus connection fails, it is retried every 30 s. The session is the one the process belongs to, else the user's display session (looked up by UID).
  - If notifications are unavailable (no logind, for example), idle auto-lock still applies.
- Argon2's working memory and the vault decoder's buffer are zeroized after use too (`tests/wiped.rs` searches memory for what decoding leaves).
- Locking zeroizes the decrypted vault and the VK, clears the clipboard if the app put a secret there, and tells the UI to drop all cached data.

## 6. Data Model

Common fields on every entry: `id` (UUIDv4), `type`, `title`, `folder_id?`, `tags[]`, `favorite`, `notes` (secret), `custom_fields[]` (name, value, `is_secret`), `created_at`, `updated_at`.

| Type | Fields (★ = secret: never in list metadata, revealed or copied only on demand) |
|---|---|
| Login | username, password★, urls[] |
| Card | cardholder_name, brand, number★ (list shows last 4 only), exp_month, exp_year, cvv★, pin★ |
| Identity | title, first/middle/last name, email, phone, address (lines, city, region, postal code, country), date_of_birth★, document numbers★ (passport, license, national ID) |

Organization:
- **Folders** are hierarchical, and each entry is in at most one folder. Deleting a folder moves its entries and subfolders up to its parent; nothing is deleted.
- **Tags** are free-form strings, and an entry can have any number. They are trimmed and de-duplicated case-insensitively.
- **Search** covers title, subtitle (login username, identity name, card brand and last 4), URL hosts, tags and folder name, and runs in Rust. Every search term must match. It never matches against secret fields.
- Card numbers show their last 4 digits only when the number has at least 12 digits, so a short number is never shown in full.

Deleted entries go to **Trash** and are purged after 30 days or when the user empties it. Emptying it, or deleting one item from it, asks for confirmation in place.

## 7. Features

### Password generator
- Random mode: length 8–128 (default 20), with toggles for upper, lower, digits and symbols, an "exclude ambiguous characters" option, and a minimum of one character from each enabled class.
- Passphrase mode: the EFF large wordlist, 3–12 words (default 5), a chosen separator, and optional capitalization and an added number.
- Shows the entropy in bits. It is computed exactly for the distribution used, not estimated as length × log2(pool size).
- Generation happens in Rust using the CSPRNG, with rejection sampling so every choice is unbiased.
- Symbols are ASCII punctuation minus `"` `'` `\` and backtick, which some sites and shells mishandle. "Exclude ambiguous" removes `0 O o 1 l I |`.
- "At least one of each enabled type" uses rejection sampling (redraw the whole password until every type appears), so the output stays uniform over all valid passwords.
- The wordlist is embedded unmodified, with its CC BY 3.0 US attribution in `crates/vault-core/src/generator/WORDLIST_NOTICE.md`, and its checksum is verified by a test.

### Clipboard
- Copying happens in Rust (`arboard`). The clipboard is auto-cleared after **30 s** by default (configurable 10–300 s or off), but only if it still holds the value the app copied.
- The clipboard is also cleared when the vault locks and when the app exits, including for an update, under the same "still ours" rule. If the app is killed or crashes, it isn't.
- If another program is using the clipboard when it should be cleared, clearing is retried for about 10 s, and again at the next lock.
- Copy works without revealing: the secret goes from Rust to the clipboard and never reaches the webview.
- On Windows, set the clipboard formats that exclude the entry from clipboard history and cloud sync (`ExcludeClipboardContentFromMonitorProcessing` / `CanIncludeInClipboardHistory = 0`).
- On Linux, clearing overwrites the clipboard with an empty string and keeps ownership, rather than releasing it. Releasing lets a clipboard manager, or the WSLg bridge to the Windows clipboard, keep serving its copy of the secret. Copies carry the `x-kde-passwordManagerHint` hint, which KDE's and some other clipboard managers follow by not recording them. One that ignores it may still keep the secret in its history: that's outside the app's control, and should be documented for users.

### Import
- **Bitwarden** unencrypted JSON export and CSV export. Map logins, cards and identities, turn folders into folders, and turn custom fields into custom fields. Skip unsupported item types (e.g. secure notes, SSH keys) and list them in a summary.
  - Nested Bitwarden folders (`Work/Servers`) become nested folders; folders with the same name and parent as existing ones are reused. An export with more than 2,000 folders, nesting deeper than 32 levels, or a folder name over 4,096 bytes is refused: absurd nesting could otherwise make a small file take minutes to process.
  - TOTP seeds become a hidden custom field named "TOTP" (no TOTP support yet). Identity fields without a counterpart (company, username, third address line) become custom fields; SSN maps to national ID.
  - Items in Bitwarden's trash are skipped. Passkeys, password history and "linked" custom fields can't be carried over; the preview says how many.
  - CSV loses the custom-field type, so CSV custom fields are imported as hidden.
  - Encrypted and password-protected exports are refused with instructions to export unencrypted.
  - Importing the same file twice creates duplicates; there is no de-duplication in v1.
- Rust reads and parses the file (64 MiB limit). Parse errors give a line and column only, never the input text. Buffers holding the plaintext are zeroized; the CSV reader allocates each field once at its final size.
- Import shows a preview of the counts and any skipped items before it commits anything. The parsed import stays in Rust until confirmed, is dropped on lock, and is applied all-or-nothing.
- The UI warns the user to securely delete the plaintext export file afterwards.

### Export
- **Encrypted backup export:** writes a copy of the vault in the same `.vault` format, protected by a new password the user chooses (a fresh VK and salt), which can be opened with "Open vault".
  - The copy also gets a fresh vault ID and no recovery wrap: the recovery key doesn't open backups, and the UI says so. Everything is copied, Trash included.
  - The file is read back and decrypted with the backup password before the export reports success.
  - Exporting over the vault that is open is refused (paths compared after canonicalizing). Replacing another existing file is allowed, since the save dialog already asked; exports get no rolling backups.
- v1 has no plaintext export.

### Vault file safety
- **Atomic writes:** write to a newly created `<name>.tmp` (anything already there is removed, never written through), fsync, rename over the original, then fsync the directory (Linux).
- **Private files:** the vault, its backups and exports are created for this user only: mode 0600 on Unix; on a local Windows drive, an access list of its own (this user, administrators, SYSTEM) instead of the folder's. Every save creates a new file, so this also applies to older vaults from their next save. Network and removable drives keep the folder's access list, because the user can have another ID there and would be locked out.
- **Rolling backups:** keep the last **N = 10** previous versions as `.vault.bak.<timestamp>` in a `backups/` folder next to the vault (N is configurable). Backups are encrypted, because they are copies of the file. Settings can delete them all, for when an old password or recovery key may be known to someone else.
- Single instance: a lock file (`instance.lock` in local app data, held with `File::try_lock`) lets only one copy of the app run per user. A second copy hides its window, brings up the first one's over the local channel (§12), and exits. If the first doesn't answer within 3 seconds, it says that DeadBolt is already running. The changed-on-disk check below still guards the vault itself, for example against another machine through a synced folder.
- The app's own files (`config.json`, `quick-unlock.json`, `history.json`, `browsers.json`) are written atomically, readable only by the user (0600 in a 0700 folder on Unix). So is `instance.lock`, since read access is enough to take the lock. A local data folder and lock file that an earlier version left open are closed at the next start.
- If the file on disk changed since it was loaded (e.g. through user-managed sync), warn the user and refuse to overwrite it silently.
- **Older versions:** `history.json` in local app data keeps the fingerprints (SHA-256) of the last 500 versions of each vault file that this computer opened or saved. If an unlocked file matches one that isn't the latest, the main screen warns until the user chooses "Use this version". This was preferred to a revision number inside the vault, which would also catch old versions this computer never saw, but needs a new vault version that earlier apps can't open.

## 8. UX Flows

1. **First run:** Create a new vault or open an existing one, choose the file location, and set a master password with a zxcvbn strength meter (at least 8 characters, and minimum score 3 unless the user explicitly accepts a weak password). The same rules apply to changing the password and to backup passwords, and Rust enforces them. Next, offer a recovery key with a printable sheet, then offer quick unlock.
2. **Main window:** a sidebar with All, Favorites, type filters, folders, tags and Trash; an entry list; and an entry detail pane with reveal and copy buttons. The list is one Tab stop: arrow keys move through it and Enter opens an entry. In a small window, or with large system text, the list and the open entry take turns, with a Back button; below 480 CSS pixels everything is one column.
3. **Settings:** auto-lock, clipboard timeout, keep running in the tray, generator defaults, quick unlock, recovery key, change master password, unlock time (KDF parameters), backup count, update checks, and theme (light, dark or system).
4. **Locked screen:** password field, a quick-unlock button if it is enabled, "Forgot password?" (recovery key), and "Open a different vault".

## 9. Security Requirements (checklist)
- [x] No secret ever appears in logs, panics, error messages, or IPC metadata responses. (The app has no logging; import and recovery-key errors are tested not to quote input.)
- [x] All secret types implement `Zeroize` and do not implement `Debug` or `Display`, or redact in them.
- [x] Core dumps are disabled on Linux (`prctl(PR_SET_DUMPABLE, 0)`) in release builds. This also stops other processes of the same user from attaching with `ptrace` or reading the app's memory through `/proc`.
- [x] On Windows, the process's access list lets the user's other programs see, wait for and end DeadBolt, but not read or change its memory, duplicate its handles, or rewrite the list. Windows Error Reporting is asked to leave heap memory out of crash reports. If started as administrator, DeadBolt also gives up `SeDebugPrivilege`, so the web view processes don't inherit it. Debug builds do all this too, so the end-to-end tests cover it.
- [x] The web view's form autofill is off (`generalAutofillEnabled`), since WebView2 would store what is typed into entries unencrypted in its own profile. Entry, folder and search inputs also set `autocomplete="off"`.
- [x] Release builds have devtools off (Tauri's `devtools` feature is not enabled), a strict CSP, and only the minimal Tauri capabilities.
- [x] Update packages are verified against the update-signing key before install, and the signed version must match the announced one. The manifest itself is not signed, so a malicious server can still withhold updates (freeze), but can't install anything not signed with our key.
- [x] Dependencies are audited in CI with `cargo audit` and `npm audit`, on every change and weekly (`audit.yml`) (`cargo deny` not adopted).
- [x] A threat model document is in `docs/THREAT_MODEL.md`. In scope: an attacker who has the vault file, other non-admin local users, and a malicious update server. Out of scope: malware running as the user, and kernel or admin compromise.

## 10. Testing & Quality
- Unit tests for crypto round-trips, wrong keys, tampered header or payload, and nonce uniqueness.
- Known-answer test vectors for the file format, checked into `tests/vectors/`.
- Fuzz targets for the vault parser and the Bitwarden importers.
- Property tests for the generator (length, character classes, distribution sanity).
- Integration tests for the full flow: create, add, lock, unlock, back up and restore.
- Frontend: component tests (Vitest + Testing Library, `ui/src/**/*.test.tsx`), with the Rust side mocked at the IPC boundary. One test checks that the UI, the command handler, `build.rs` and the capability file agree on the list of commands, and that the webview is granted nothing else.
- End-to-end smoke tests (`e2e/`) drive a debug build through WebDriver on Windows and Linux CI: open a vault (a copy of a test vector, since creating one takes a native dialog), delete, add, reveal, search, try to send data out of the webview or name a file from it, lock and unlock, trash and restore, change the unlock time, recover with the recovery key, restart, put back an older vault file. Not covered: native file dialogs and what needs one (creating a vault, choosing one, export, import), the clipboard, quick unlock, and OS lock and sleep events.
- AppImage update test (`e2e/update.test.ts`, Linux CI): two release builds that differ only in version, signed with a throwaway key the way the release workflow does it and served from localhost. The old one must refuse a tampered package, install the good one and restart as the new version, with no helper process or mount left from the old one; the vault must still open. Not covered: the real endpoint and signing key, MSI updates, and updates from versions already released.
- CI runs `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, the frontend type check and tests, the end-to-end and update tests, and builds the packages on both OSes.

## 11. Open Questions
- Flathub and winget packaging after v1.
- Accessibility targets (keyboard-only navigation, screen-reader labels), proposed as WCAG 2.1 AA.
- Localization: English only for v1?

## 12. Browser Extension

Status: built for 0.5.0. What is still open is under "Order of work". Statements about Chrome come from its documentation; what a prototype showed is marked as such.

### Scope
A Chrome extension that fills a login from the open vault into the page the user is looking at, when they ask for it.

| In the first version | Not in the first version |
|---|---|
| Filling username and password | Saving or changing logins from the browser |
| Chrome and Chromium on Windows and Linux | Cards, identities, custom fields |
| "Keep running in the tray", optional | Filling on page load, or submitting the form |
| | Logins inside embedded frames, and HTTP authentication dialogs |
| | Firefox; browsers installed as Flatpak or Snap (their sandbox gets in the way) |

Edge reads Chrome's helper registration when it has none of its own, so it may work without extra effort, but it isn't promised until tested. The vault format doesn't change, and the browser never writes to the vault. The updater stays the only network connection.

### Parts

```
 Web page        Chrome extension          Helper                DeadBolt (running)
 ────────        ────────────────          ──────                ──────────────────
 login form ◀──  popup + service   ◀────▶  deadbolt-browser ◀──▶ checks, matching,
           fill  worker           native   passes bytes  local   approval, vault
                                  messaging              channel
```

- **Extension** (`extension/`): Manifest V3 (Chrome 126 or later), plain TypeScript without a UI framework or runtime dependencies, to keep it easy to review. Permissions: `activeTab`, `scripting`, `nativeMessaging`, `storage`. No host permissions and no content script on every page: it can only touch a tab after the user clicks its button or presses its shortcut there.
- **Helper** (`crates/browser-host`, binary `deadbolt-browser`, built and packaged with the app from `src-tauri/src/bin`): started by Chrome through native messaging. It passes messages between Chrome and DeadBolt and wipes its buffers. It holds no keys, doesn't depend on `vault-core`, doesn't open the vault, and doesn't start DeadBolt. It answers `notRunning` itself if DeadBolt isn't there, and exits when either side goes away.
- **DeadBolt** (`src-tauri/src/browser.rs`): listens on the local channel and makes every decision. Site matching is in `vault-core`, so it can be tested and fuzzed on its own.

### Local channel
Implemented in `crates/platform/src/channel.rs`; the requests are in `src-tauri/src/browser.rs`. There is no TCP port, since any website or local user could try to connect to one. Only the copy of DeadBolt that holds the instance lock listens.
- **Linux:** a Unix socket, `channel.sock`, mode 0600, in the local data folder. It is next to the instance lock, not in `$XDG_RUNTIME_DIR`, so that it always belongs to the copy that holds the lock. The other side's user ID must be the same.
- **Windows:** a named pipe that only this user may open, that refuses remote clients, and that must be the first of its name. The name contains the user's ID, since all users share the names. Whoever connects checks that the pipe belongs to the same user before sending anything, in case another user created one with that name.
- Messages are length-prefixed JSON of at most 64 KiB, checked before anything is allocated (Chrome allows 1 MB towards the browser and 64 MiB from it). Unknown messages and fields are refused. The helper's first message (`hello`) names the protocol version, since the extension and the app update separately.
- At most 16 connections at a time.

### Messages
Requests from the extension. Each is a JSON object with one member, such as `{"show":{}}`, and so is each answer: Chrome's one-shot messages must be objects. There is deliberately no way to list, search, reveal by ID alone or change anything.

| Request | Answer |
|---|---|
| `hello` (`version`, `token` or null), always first | `ready`, `notConnected`, `locked`, `turnedOff`, or `otherVersion` with DeadBolt's own. Must keep its shape |
| `connect` (`browser`: the name to show) | `connected` with a `token`, once the user agrees in DeadBolt |
| `show` | `done`: brings DeadBolt's window up, to unlock it. Also sent by a second copy, without `hello`, so its meaning must never change |
| `match` (`page`: its address) | `logins`: ID, title and username of at most 40 for that site, and whether there are `more` |
| `fill` (`page`, `login`: the ID, `username` and `password`: whether the page has that field) | `filled` with those fields only, after matching again |

Any of them can also get `turnedOff`, `notConnected` or `locked`; `match` and `fill` also `unsafePage`; `fill` also `noSuchLogin`. A question to the user can end in `denied`, `expired` or `busy` (only one is open at a time). Anything else gets `badRequest` and is disconnected. The helper answers `notRunning`.

DeadBolt answers `match` and `fill` through `AppState::peek`, which is `with_session` without counting as activity, so they also fail while a new master password has to be set after a recovery.

### Which logins match a page
Implemented in `crates/vault-core/src/site.rs`. Both addresses are parsed with the `url` crate, the way browsers do it. (`url_host` in `summary.rs` is lenient and only for display and search: it must not be used here.)
- The page must be `https`, or `http` on this computer (`localhost`, `127.0.0.1`, `[::1]`).
- Host and port must be equal. An address in the vault without a scheme counts as `https`, or as `http` for a page on this computer. One saved as `http` also matches the `https` page (port 80 becoming 443), never the other way round.
- The only exception is a leading `www.`: `example.com` and `www.example.com` count as the same.
- Other subdomains don't match: `login.example.com` needs its own address on the entry (entries can have several). Matching all of a domain's subdomains needs the public suffix list to be safe (`alice.github.io` and `bob.github.io` belong to different people), and is left for later. If nothing matches, the popup says which address to add.
- Addresses with a user name, a backslash or control characters never match, since they can look like another site (`https://bank.example@evil.example`).
- Entries in the Trash never match.

### Filling
1. The user clicks the extension's button or presses its shortcut. Only that gives it access to the tab.
2. A script in the extension's isolated world (`extension/src/page.ts`) reports the page's origin (`self.origin`, which is `null` for a page that its site keeps in a sandbox, so DeadBolt refuses it), its `documentId`, and whether the top document has a visible username and password field. It also leaves a random mark in that world. With several password fields, only one marked as `current-password` counts: otherwise the form is for signing up or changing the password. Without a password field, a username field must be recognizable as one; of several, one named after logging in is preferred, then one outside shadow roots. Fields inside shadow roots, open or closed, count too (`chrome.dom.openOrClosedShadowRoot`), and what is slotted into a component counts where it is shown. Without a form of its own, a field belongs to the form that its component names (`form="id"`) or is shown inside of.
3. The popup shows the matches; the user picks one, even if there is only one.
4. DeadBolt matches again, asks for approval if needed, and returns only the fields the page has, so a page that first asks for a username gets no password.
5. The values are put into that exact document. If the page has changed since, nothing is filled. `documentIds` alone doesn't ensure that: Chrome 159 refuses after a reload or on another site, but after a move within the same site it ran the script in the new page. The script therefore only fills where it finds the mark from step 2, which is gone with its document. A form that would submit to an `http` address, its own or that of one of its buttons (`formaction`), isn't filled either. The form is never submitted.

The popup only shows text through `textContent`. Passwords are never put in extension storage, the popup or the clipboard, and are dropped after filling. Storage only holds the token, and is closed to code in web pages (`setAccessLevel`). If something fails after the popup closed, a mark on the extension's button says so.

### Consent
Implemented in `src-tauri/src/questions.rs` (asking), `src-tauri/src/connected.rs` (browsers and allowed logins) and `ui/src/components/BrowserQuestion.tsx`.
- **Off by default.** "Browser extension" in Settings turns it on and asks for the master password, like quick unlock, because it opens a lasting way to the passwords.
- **Connecting a browser:** the extension asks once, DeadBolt shows "Connect this browser?", and the extension gets a random 256-bit token. DeadBolt stores only its SHA-256. It is in `browsers.json` in the local data folder. The vault must be open to connect. Settings lists connected browsers and can disconnect them; turning the setting off disconnects all.
- **First use of each login:** DeadBolt asks "Fill *GitHub* on github.com?" the first time a login is requested since the app started. This is what stops another program from quietly collecting every password (see the threat model). It remembers only entry IDs, only in memory, and forgets them when a browser is disconnected.
- **The question** brings DeadBolt's window up, and hides or minimizes it again afterwards if it was. It can appear while the user is clicking or typing elsewhere, so "Don't allow" has the focus and the other button only works after 0.8 seconds. The question goes away if the vault locks or the browser disconnects, and an answer only counts for the question it was given to.
- **While locked**, nothing matches. The master password is only ever typed in DeadBolt.
- Requests from the browser don't count as activity, so they can't keep the vault from locking.

A Chrome popup closes when DeadBolt's window takes the focus. The service worker therefore carries the request, so that the fill goes on after approval. A prototype confirmed this in Chrome 159 on Linux: with the popup closed, a fill still worked after a 50-second wait, also when the user had looked at another tab meanwhile. It was refused after the page was reloaded or went to another site. (Moving within the site was only tried later: see Filling.) The open connection to the helper is what keeps the worker alive: without one, Chrome stopped it before the 50 seconds were over. So the connection must stay open while DeadBolt asks, and a question nobody answers expires after 45 seconds.

### Keep running in the tray
- Implemented in `src-tauri/src/tray.rs`. A setting, off by default: closing the window hides it instead of quitting. The first time, DeadBolt says so. The tray menu has Open, Lock and Quit.
- On Linux the icon uses D-Bus directly (`linux-ksni`), because the usual library crashes the app on systems without it. The packaging tool still lists that library as a dependency of the `.deb`.
- Locking works as before: after inactivity, with the session, and before sleep. Quitting clears the clipboard as now; closing to the tray leaves the usual timer running.
- Some Linux desktops, GNOME among them, show no tray icons by default. Starting DeadBolt again therefore brings up the running window. The second copy sends `show` over the local channel, which accepts nothing else while the browser setting is off. If the channel can't be set up, closing the window quits as usual, since it might not come back.
- Starting with the computer is left for later.

### Installing the helper
Implemented in `src-tauri/src/helper.rs`. Turning the setting on registers the helper for this user only; turning it off removes the registration. Both are repeated at every start, since an update can change the helper or its place.
- **Windows:** the MSI installs the helper next to the app. DeadBolt writes the host manifest to local app data and its path to `HKCU\Software\Google\Chrome\NativeMessagingHosts\io.github.harleyjm07.deadbolt`, and the same under `HKCU\Software\Chromium`.
- **Linux:** the host manifest goes to `~/.config/google-chrome/NativeMessagingHosts/` and `~/.config/chromium/NativeMessagingHosts/`, if the browser has a folder there. Its path must be absolute.
- **AppImage:** its contents are mounted somewhere new at every start, so DeadBolt copies the helper to its local data folder and refreshes the copy after an update.
- The manifest allows only the ID that the Chrome Web Store assigned (`edcafhaffeplgadmlajifmnlifmkaken`). Debug builds allow instead the ID that belongs to `extension/dev-key.pub`; the private half of that key was thrown away, and unpacked extensions don't need it.
- An update must be able to replace the helper while Chrome is running, so nothing may keep it running. The extension disconnects as soon as it is done, and the helper then exits (the prototype's did at once). The channel also closes when DeadBolt ends to install an update, and the helper exits within half a second of that. The `msi-update` CI job installs an MSI in exactly that situation.

### Publishing
- The Chrome Web Store, from an account with 2-step verification, which it requires. It needs a single stated purpose, a privacy policy and a Limited Use statement, and all code in the package.
- The extension ID is reserved by uploading a draft first; the public `key` in the manifest then gives test builds the same ID.
- Uploading is done by hand from a CI-built zip whose hash is in the release. No CI job gets store credentials. The zip is reproducible: the same source gives the same file.
- `docs/store/LISTING.md` has the answers for the store and the steps. The popup itself says what the extension handles before the user connects it, which the store requires besides the policy.
- The app is released first, since the extension is useless without it.

### Tests
- Unit tests and a fuzz target for matching: lookalike and punycode names, user names and backslashes in addresses, ports, IP addresses, trailing dots.
- A fuzz target for the channel (`browser_messages`): any bytes go through the real framing, parser and decisions, with a vault open behind them. The rules it checks are in `src-tauri/src/browser/fuzzing.rs`, such as that no password comes out unless the user allowed that login on its own site. Its seeds also run with the normal tests. Tests that a wrong token, another user, an oversized message and an outdated version are refused.
- Tests that `match` and `fill` give nothing while locked, for a trashed entry, or for an ID from another site.
- End to end in Chrome with the unpacked extension (`e2e/extension.test.ts`), against local pages: a normal login, a two-step login, a page that navigates away while the user is choosing, hidden and extra password fields, fields in shadow roots and slots, an embedded frame, a sandboxed page, and forms and buttons that submit to `http`.

### Order of work
1. ~~Prototype: does a fill survive the popup closing?~~ Yes, see Consent.
2. ~~Matching in `vault-core`, with its fuzz target.~~ Done.
3. ~~The tray setting, the local channel and `show`.~~ Done.
4. ~~The helper and its installation on Windows, `.deb` and AppImage, with a test in CI that an MSI update replaces a helper in use.~~ Done.
5. ~~Settings, connecting and approval.~~ Done.
6. ~~The extension, then the end-to-end tests.~~ Done.
7. The privacy policy and the store listing are written (`docs/PRIVACY.md`, `docs/store/`). The ID is reserved and in `helper.rs`. 0.5.0 is released, and the extension is submitted. Still open: its review, and then a link to it in the README.
