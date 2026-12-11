//! Core vault logic: key derivation, encryption, the on-disk file format,
//! and the entry data model.
//!
//! This crate must stay free of Tauri, UI, and OS-integration dependencies so
//! it can be unit-tested and fuzzed in isolation. See `SPEC.md` §3–§6.

#[cfg(test)]
mod tests {
    #[test]
    fn crate_builds() {}
}
