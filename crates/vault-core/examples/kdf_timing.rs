//! Times password-key derivation at the default (or given) Argon2 settings.
//! Without arguments, also shows what calibration picks for this machine.
//! `cargo run --release -p vault-core --example kdf_timing [m_kib t p]`
#![allow(clippy::print_stdout)]

use std::time::{Duration, Instant};

use vault_core::crypto::{KdfParams, Salt, derive_password_kek};

fn main() {
    let args: Vec<u32> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    let params = match args[..] {
        [m, t, p] => KdfParams::new(m, t, p).expect("invalid parameters"),
        _ => KdfParams::default(),
    };
    if args.is_empty() {
        for secs in [1, 2, 3, 5] {
            let picked = KdfParams::calibrate(Duration::from_secs(secs)).expect("kdf");
            time(&picked, &format!("calibrated for {secs} s: "));
        }
    }
    time(&params, "");
}

fn time(params: &KdfParams, label: &str) {
    let salt = Salt::generate().expect("rng");
    derive_password_kek("warm-up", &salt, params).expect("kdf"); // first-touch page faults
    let runs = 3;
    let start = Instant::now();
    for _ in 0..runs {
        derive_password_kek("correct horse battery staple", &salt, params).expect("kdf");
    }
    println!(
        "{label}m={} MiB t={} p={}: {:.0} ms per derivation",
        params.m_cost_kib() / 1024,
        params.t_cost(),
        params.p_cost(),
        start.elapsed().as_secs_f64() * 1000.0 / f64::from(runs)
    );
}
