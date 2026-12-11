#![no_main]

use libfuzzer_sys::fuzz_target;

// The parser must reject arbitrary bytes without panicking or allocating
// based on unchecked lengths.
fuzz_target!(|data: &[u8]| {
    let _ = vault_core::format::parse(data);
});
