#![no_main]

use libfuzzer_sys::fuzz_target;

// One connection of a browser to the app, with a vault open behind it. The
// rules it checks are in src-tauri/src/browser/fuzzing.rs.
fuzz_target!(|data: &[u8]| {
    app_lib::fuzzing::converse(data);
});
