# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Desktop password manager (Rust + Tauri, React/TS UI) for Windows and Linux. `SPEC.md` is the source of truth for scope, crypto design, and file format — read the relevant section before changing behavior, and update it when a decision changes.

## Commands

```sh
cargo fmt --all --check                 # formatting (CI enforces)
cargo clippy --workspace --all-targets  # lints; CI runs with -D warnings
cargo test --workspace                  # all tests
cargo test -p vault-core <test_name>    # single test in one crate
cd fuzz && cargo +nightly fuzz run parse_vault   # fuzz the vault parser (needs nightly + cargo-fuzz)
```

Tests use `KdfParams::insecure_for_tests()` (cfg(test) only) to keep Argon2 fast. `format` tests need parseable params, so they share one 64 MiB derivation via a `OnceLock` fixture; follow that pattern rather than adding more real KDF runs.

## Architecture

Cargo workspace. Planned layout (SPEC.md §3): `crates/vault-core` (crypto, file format, data model, import/export; currently the only member), `crates/platform` (OS keystore, lock/sleep events, clipboard), `src-tauri` (IPC commands, app state), `ui/` (React).

`vault-core` is layered; each module only uses the ones above it:
- `crypto`: keys, Argon2id/HKDF, AEAD, key wrapping.
- `format`: file bytes ↔ header + encrypted payload (`docs/FORMAT.md`).
- `secret` / `model`: `SecretString` and the decrypted `Vault` (entries, folders, tags, Trash, search). `EntrySummary` is the only entry type meant for the webview.
- `generator`: random passwords and EFF-wordlist passphrases, with exact entropy. Use `random_below` (rejection sampling) for any new random choice, never `% n`.
- `store`: atomic writes, rolling backups, outside-change detection via `Fingerprint`.
- `session::UnlockedVault`: create/open/save/change password. This is the entry point for the app layer.

Model methods take `now: u64` instead of reading the clock, so tests stay deterministic.

- `vault-core` must not depend on Tauri, UI, or OS-integration crates.
- `unsafe_code` is forbidden workspace-wide; a crate that genuinely needs FFI must override this in its own `[lints]` with justification.

## Security invariants

- Decrypted secrets live only in Rust. IPC list/search responses carry metadata only; secret fields go to the webview only via an explicit reveal command, and copy-to-clipboard happens in Rust.
- Secret values use `SecretString` / `SecretKey` (zeroized, redacted `Debug`, no `Display`). Never add a secret field to `EntrySummary`, and never search secret fields.
- Model enums must stay externally tagged (serde default): internally tagged enums buffer fields through serde's `Content` and leave unwiped copies of secrets. Never log, panic with, or format secret values into errors.
- Vault file writes are atomic (temp file + fsync + rename) with rolling backups.
- Any change to the on-disk format requires a version bump, a migration, updated `docs/FORMAT.md`, and a new test vector. Never regenerate `crates/vault-core/tests/vectors/*.vault` to make a test pass.
- `format::SealedVault::header()` is unauthenticated until `open()` succeeds; don't make trust decisions from it.
