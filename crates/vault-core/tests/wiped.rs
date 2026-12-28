//! Searches this process's own memory for a secret after the vault that held
//! it is gone. In a file of its own, so no other test runs alongside.
#![cfg(target_os = "linux")]

use std::fs::File;
use std::os::unix::fs::FileExt;

use vault_core::generator::{PasswordOptions, password};
use vault_core::model::{EntryContent, EntryKind, Login, Vault};
use vault_core::secret::SecretString;
use zeroize::Zeroize;

/// How often the text that `masked` stands for (every bit flipped, so that
/// looking for it doesn't create a copy) is in readable memory.
fn copies_in_memory(masked: &[u8]) -> usize {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mem = File::open("/proc/self/mem").unwrap();
    let mut buffer = vec![0u8; 1 << 20];
    let own = buffer.as_ptr() as u64;
    let own_end = own + buffer.len() as u64;
    let mut found = 0;
    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let (range, access) = (parts.next().unwrap(), parts.next().unwrap());
        if !access.starts_with("rw") {
            continue;
        }
        let (start, end) = range.split_once('-').unwrap();
        let mut at = u64::from_str_radix(start, 16).unwrap();
        let end = u64::from_str_radix(end, 16).unwrap();
        while at < end {
            // Reading the buffer into itself would find everything twice.
            if (own..own_end).contains(&at) {
                at = own_end;
                continue;
            }
            let stop = if at < own { end.min(own) } else { end };
            let len = buffer.len().min((stop - at) as usize);
            let Ok(n) = mem.read_at(&mut buffer[..len], at) else {
                break;
            };
            if n == 0 {
                break;
            }
            found += buffer[..n]
                .windows(masked.len())
                .filter(|w| w.iter().zip(masked).all(|(a, b)| *a == !b))
                .count();
            // Overlap, for a match across two reads.
            at += if n == len && at + (n as u64) < stop {
                (n - masked.len()) as u64
            } else {
                n as u64
            };
        }
    }
    buffer.zeroize();
    found
}

/// Decodes far down the stack, where nothing that runs later in the test
/// overwrites what is left behind.
#[inline(never)]
fn decode_deep_down(bytes: &[u8]) -> Vault {
    let padding = std::hint::black_box([0u8; 256 * 1024]);
    let vault = Vault::from_bytes(bytes).unwrap();
    std::hint::black_box(&padding);
    vault
}

#[test]
fn a_dropped_vault_leaves_no_secrets_in_memory() {
    let options = PasswordOptions {
        length: 40,
        ..PasswordOptions::default()
    };
    // One short, and one that spans many of the decoder's default 4 KiB reads.
    let short = password(&options).unwrap().value;
    let long = SecretString::new(short.expose().repeat(500));
    let masked: Vec<u8> = short.expose().bytes().map(|b| !b).collect();
    let mut vault = Vault::new();
    let content = EntryContent {
        title: "Example".into(),
        favorite: false,
        notes: long,
        custom_fields: Vec::new(),
        kind: EntryKind::Login(Login {
            username: "user".into(),
            password: short,
            urls: Vec::new(),
        }),
    };
    vault.add_entry(content, None, Vec::new(), 0).unwrap();
    let bytes = vault.to_bytes().unwrap();
    drop(vault);

    let reopened = decode_deep_down(&bytes);
    drop(bytes);
    assert!(copies_in_memory(&masked) > 0, "the search works");
    drop(reopened);
    assert_eq!(copies_in_memory(&masked), 0);
}
