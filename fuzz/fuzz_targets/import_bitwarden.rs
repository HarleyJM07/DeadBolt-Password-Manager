#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::import::parse_bitwarden;
use vault_core::model::Vault;

// Any input must be rejected or imported without panicking, and whatever
// parses must apply cleanly to a vault.
fuzz_target!(|data: &[u8]| {
    if let Ok(plan) = parse_bitwarden(data) {
        let mut vault = Vault::new();
        let _ = plan.summary(&vault);
        plan.apply(&mut vault, 0)
            .expect("a parsed import must apply");
    }
});
