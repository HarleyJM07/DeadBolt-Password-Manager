# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

DeadBolt, a desktop password manager (Rust + Tauri, React/TS UI) for Windows and Linux. The app ID `io.github.harleyjm07.deadbolt` names the data folders and keystore entries: never change it. `SPEC.md` is the source of truth for scope, crypto design, and file format — read the relevant section before changing behavior, and update it when a decision changes.

## Commands

```sh
cargo fmt --all --check                 # formatting (CI enforces)
cargo clippy --workspace --all-targets  # lints; CI runs with -D warnings
cargo test --workspace                  # all tests
cargo test -p vault-core <test_name>    # single test in one crate
cd fuzz && cargo +nightly fuzz run parse_vault   # fuzz the vault parser (needs nightly + cargo-fuzz); also: import_bitwarden, match_site
# the browser channel against the app and an open vault; builds the app, so minutes, and needs `npm run build` first (from fuzz/)
mkdir -p corpus/browser_messages && cargo +nightly fuzz run --features app browser_messages corpus/browser_messages seeds/browser_messages -- -dict=browser_messages.dict

npm run tauri dev                       # run the app (Vite dev server + Rust), from the repo root
npm run build                           # typecheck (tsc) + production frontend build into ui/dist
npm test                                # UI component tests (Vitest, ui/src/**/*.test.tsx)
npm run typecheck                       # UI and e2e types
npx tauri build --debug --no-bundle && npm run e2e   # drive the real app (needs tauri-driver and WebKitWebDriver)
npm run e2e:update:build && npm run e2e:update   # update a real AppImage from a local server (Linux; two release builds, so minutes; also needs fuse3)
npm run extension:build -- --dev         # the browser extension in extension/dist, to load unpacked (without --dev: for the store)
npm run e2e:extension                   # the extension in a real Chrome against the debug app (CHROME=path if it isn't in the usual place)
npx tauri build --debug --no-bundle     # debug app binary with the frontend embedded
npx tauri build                         # release .deb + AppImage (MSI on Windows); updater artifacts are off locally, CI signs them

# release: bump, commit, then push an annotated tag (its message becomes the release notes)
python3 .github/scripts/release.py set-version 0.2.0 && cargo check   # updates every version + Cargo.lock
git tag -a v0.2.0 -m "What changed" && git push origin main v0.2.0      # approve in the `release` environment, then publish the draft
cargo run --release -p vault-core --example kdf_timing [m_kib t p]   # time Argon2 settings

# quick-unlock keystore against a real, throwaway Secret Service (needs gnome-keyring);
# a private bus keeps it away from the user's own keyring
dbus-run-session -- sh -c 'printf pw | XDG_DATA_HOME=$(mktemp -d) gnome-keyring-daemon --unlock --components=secrets --daemonize >/dev/null && cargo test -p platform -- --ignored keystore'
```

Node comes from nvm (`. ~/.nvm/nvm.sh` in non-interactive shells). Linux needs the WebKitGTK dev packages from Tauri's prerequisites.

Tests use `KdfParams::insecure_for_tests()` (cfg(test) only) to keep Argon2 fast. `format` tests need parseable params, so they share one 64 MiB derivation via a `OnceLock` fixture; follow that pattern rather than adding more real KDF runs.

UI component tests fake the Rust side with `mockBackend` (`ui/src/test/backend.ts`); a command without a mock is rejected. `ui/src/commands.test.ts` checks that `api.ts`, `lib.rs`, `build.rs` and the capability file list the same commands. The e2e suite (`e2e/`, Node's test runner plus a small WebDriver client) uses a throwaway profile and D-Bus session; keep it off the clipboard, which is the developer's real one. On Windows the profile can't be redirected, so it only runs in CI.

## Architecture

Cargo workspace: `crates/vault-core` (crypto, file format, data model, storage), `crates/platform` (OS lock/sleep notifications: logind over D-Bus on Linux, a hidden Win32 window on Windows; keystore; locked memory; process hardening; the local channel to other programs of the user), `crates/browser-host` (the helper that Chrome starts; its binary is `src-tauri/src/bin/deadbolt-browser.rs`, so that Tauri packages it), and `src-tauri` (IPC commands, app state, clipboard). `extension/` is the Chrome extension (plain TypeScript, compiled file by file, no runtime dependencies): `worker.ts` decides, `popup.ts` draws, `page.ts` holds the one function that runs in web pages, and `deadbolt.ts` mirrors the messages of `src-tauri/src/browser.rs` by hand. `ui/` is the React + TypeScript frontend; `package.json`, `vite.config.ts` and `tsconfig.json` sit at the repo root with Vite's root set to `ui/`.

`src-tauri` layers: `commands.rs` (thin IPC handlers) → `state.rs` (`AppState`: config + optional `UnlockedVault`; `mutate()` edits then saves) → `dto.rs` (everything that crosses IPC). Requests from the browser extension don't use IPC: they arrive over the local channel in `browser.rs` and wait in `questions.rs` for the user. Adding a command means updating **three** places: `generate_handler!` in `lib.rs`, `COMMANDS` in `build.rs`, and `capabilities/default.json` (`allow-<command-with-hyphens>`). Then add the wrapper in `ui/src/api.ts` and types in `ui/src/types.ts`, which mirror `dto.rs` by hand.

`vault-core` is layered; each module only uses the ones above it:
- `crypto`: keys, Argon2id/HKDF, AEAD, key wrapping.
- `format`: file bytes ↔ header + encrypted payload (`docs/FORMAT.md`).
- `secret` / `model`: `SecretString` and the decrypted `Vault` (entries, folders, tags, Trash, search). `EntrySummary` is the only entry type meant for the webview.
- `site`: which logins belong to a browser page. Strict on purpose; never use the model's lenient `url_host` for this.
- `generator`: random passwords and EFF-wordlist passphrases, with exact entropy. Use `random_below` (rejection sampling) for any new random choice, never `% n`.
- `store`: atomic writes, rolling backups, outside-change detection via `Fingerprint`.
- `session::UnlockedVault`: create/open/save/change password. This is the entry point for the app layer.

Model methods take `now: u64` instead of reading the clock, so tests stay deterministic.

- `vault-core` must not depend on Tauri, UI, or OS-integration crates.
- `unsafe_code` is forbidden workspace-wide. Only `platform` overrides it (Win32 FFI, locked memory), with `clippy::undocumented_unsafe_blocks` on: every `unsafe` block needs a `// SAFETY:` comment. Check Windows-only code from Linux with `cargo clippy -p platform --all-targets --target x86_64-pc-windows-msvc` (needs `rustup target add x86_64-pc-windows-msvc`). The app crate can't be cross-checked (its TLS stack needs a Windows C toolchain), so `platform` asserts at compile time that the futures the app awaits are `Send`, which Tauri commands require; keep that check in sync with the public async API.

## Security invariants

- Decrypted secrets live only in Rust. IPC list/search responses carry metadata only; secret fields go to the webview only via an explicit reveal command, and copy-to-clipboard happens in Rust. The other exceptions are a newly created recovery key, shown once, and `fill` in `src-tauri/src/browser.rs`, which hands one login to a connected browser after the user allowed it.
- Outbound DTOs (`EntryView`, `EntrySummary`) carry `has*` flags, never secret values. Inbound secret fields are `Option<SecretString>`: `None` keeps the stored value, so the UI can edit an entry without loading its secrets.
- Secret values use `SecretString` / `SecretKey` (zeroized, redacted `Debug`, no `Display`). Never add a secret field to `EntrySummary`, and never search secret fields.
- Model enums must stay externally tagged (serde default): internally tagged enums buffer fields through serde's `Content` and leave unwiped copies of secrets. Never log, panic with, or format secret values into errors.
- Anything that revokes a credential (password change, recovery key replaced or removed) must rotate the vault key: `UnlockedVault::rotate_vault_key`. Re-wrapping the old one revokes nothing.
- The update-signing key belongs only in the `sign` job of `release.yml`, never in a job that builds or runs dependencies.
- Keep key material in `SecretKey`, not a plain array: the app backs it with RAM-locked pages (`src-tauri/src/key_memory.rs`). Each key uses a whole page, so it is for keys only.
- Vault file writes are atomic (temp file + fsync + rename) with rolling backups.
- Any change to the on-disk format requires a version bump, a migration, updated `docs/FORMAT.md`, and a new test vector. Never regenerate `crates/vault-core/tests/vectors/*.vault` to make a test pass.
- `format::SealedVault::header()` is unauthenticated until `open()` succeeds; don't make trust decisions from it.
- `docs/PRIVACY.md` and `docs/store/LISTING.md` promise what the extension and the app do with data. The Chrome Web Store holds us to them: update them with any change to what is read, stored or sent.
- `docs/THREAT_MODEL.md` states what is and isn't protected; update it with any change that affects it, including new residual risks.
