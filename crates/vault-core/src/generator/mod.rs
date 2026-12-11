//! Password and passphrase generation (SPEC.md §7).
//!
//! All randomness comes from the OS CSPRNG, and every choice is unbiased
//! (rejection sampling, never `random % n`). The entropy reported is exact
//! for the distribution actually used, not a rough `length × log2(pool)`.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::secret::SecretString;

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
/// ASCII punctuation minus quotes, backslash and backtick, which some sites
/// and shells mishandle.
const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
/// Characters easily confused with one another in many fonts.
const AMBIGUOUS: &str = "0Oo1lI|";

pub const MIN_LENGTH: usize = 8;
pub const MAX_LENGTH: usize = 128;
pub const MIN_WORDS: usize = 3;
pub const MAX_WORDS: usize = 12;
pub const MAX_SEPARATOR_LEN: usize = 8;

const WORDLIST_FILE: &str = include_str!("eff_large_wordlist.txt");
const WORDLIST_LEN: usize = 7776;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GeneratorError {
    #[error("length must be between {MIN_LENGTH} and {MAX_LENGTH}")]
    InvalidLength,
    #[error("choose at least one character type")]
    NoCharacterClasses,
    #[error("word count must be between {MIN_WORDS} and {MAX_WORDS}")]
    InvalidWordCount,
    #[error("separator must be at most {MAX_SEPARATOR_LEN} characters")]
    InvalidSeparator,
    #[error("the operating system's random number generator failed")]
    Rng,
}

/// A generated secret and its strength.
#[derive(Debug)]
pub struct Generated {
    pub value: SecretString,
    /// log2 of the number of equally likely outputs.
    pub entropy_bits: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    /// Append one random digit to one randomly chosen word.
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 5,
            separator: "-".into(),
            capitalize: false,
            include_number: false,
        }
    }
}

/// Generate a random password. Every enabled character type appears at
/// least once; the result is uniform over all such passwords.
pub fn password(options: &PasswordOptions) -> Result<Generated, GeneratorError> {
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&options.length) {
        return Err(GeneratorError::InvalidLength);
    }
    let classes: Vec<Vec<char>> = [
        (options.uppercase, UPPER),
        (options.lowercase, LOWER),
        (options.digits, DIGITS),
        (options.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter(|(enabled, _)| *enabled)
    .map(|(_, chars)| {
        chars
            .chars()
            .filter(|c| !(options.exclude_ambiguous && AMBIGUOUS.contains(*c)))
            .collect()
    })
    .collect();
    if classes.is_empty() {
        return Err(GeneratorError::NoCharacterClasses);
    }
    let pool: Vec<char> = classes.concat();

    // Rejection sampling: draw uniformly from the whole pool and retry until
    // every class is present. Unlike "one of each, then shuffle", this keeps
    // the output uniform over all valid passwords. Even at the minimum
    // length, most draws succeed.
    loop {
        // ASCII only, so `length` bytes is the exact final size: no
        // reallocation leaves an unwiped copy behind.
        let mut candidate = Zeroizing::new(String::with_capacity(options.length));
        for _ in 0..options.length {
            candidate.push(pool[random_below(pool.len())?]);
        }
        if classes
            .iter()
            .all(|class| candidate.chars().any(|c| class.contains(&c)))
        {
            let entropy_bits = password_entropy(&classes, options.length);
            let value = SecretString::new(std::mem::take(&mut *candidate));
            return Ok(Generated {
                value,
                entropy_bits,
            });
        }
    }
}

/// Generate a diceware-style passphrase from the EFF large wordlist.
pub fn passphrase(options: &PassphraseOptions) -> Result<Generated, GeneratorError> {
    if !(MIN_WORDS..=MAX_WORDS).contains(&options.words) {
        return Err(GeneratorError::InvalidWordCount);
    }
    if options.separator.chars().count() > MAX_SEPARATOR_LEN {
        return Err(GeneratorError::InvalidSeparator);
    }
    let list = wordlist();
    let words = (0..options.words)
        .map(|_| random_below(WORDLIST_LEN).map(|i| list[i]))
        .collect::<Result<Vec<&str>, _>>()?;
    let number = if options.include_number {
        Some((random_below(options.words)?, random_below(10)?))
    } else {
        None
    };

    let capacity = words.iter().map(|w| w.len()).sum::<usize>()
        + options.separator.len() * (options.words - 1)
        + usize::from(number.is_some());
    let mut out = String::with_capacity(capacity);
    for (i, word) in words.iter().enumerate() {
        if i > 0 {
            out.push_str(&options.separator);
        }
        let mut chars = word.chars();
        if options.capitalize {
            if let Some(first) = chars.next() {
                out.push(first.to_ascii_uppercase());
            }
        }
        out.push_str(chars.as_str());
        if let Some((_, digit)) = number.filter(|(at, _)| *at == i) {
            out.push(char::from(b'0' + digit as u8));
        }
    }

    // Words are chosen uniformly. The list is prefix-free, and no word
    // contains a space, so with an empty, space or "-" separator every output
    // is distinct and the entropy is exact. (The only hyphenated words whose
    // halves are words, drop-down and t-shirt, have halves "drop"/"t" that
    // aren't.) A separator made of letters could, rarely, make two
    // passphrases identical; the overstatement is a tiny fraction of a bit.
    // The digit adds 10 values in one of `words` positions. Capitalization is
    // fixed, so it adds nothing.
    let mut entropy_bits = options.words as f64 * (WORDLIST_LEN as f64).log2();
    if number.is_some() {
        entropy_bits += (10.0 * options.words as f64).log2();
    }
    Ok(Generated {
        value: SecretString::new(out),
        entropy_bits,
    })
}

/// Exact entropy of a uniform password of `length` over the union of
/// `classes` that contains at least one character of every class.
///
/// Counts valid strings by inclusion–exclusion over the set of missing
/// classes, in log space so long passwords don't overflow:
/// `N = Σ_S (-1)^|S| (pool − |∪S|)^L`, so
/// `log2 N = L·log2(pool) + log2 Σ_S (-1)^|S| (1 − |∪S|/pool)^L`.
fn password_entropy(classes: &[Vec<char>], length: usize) -> f64 {
    let pool: usize = classes.iter().map(Vec::len).sum();
    let mut fraction = 0.0;
    for missing in 0u32..(1 << classes.len()) {
        let excluded: usize = (0..classes.len())
            .filter(|i| missing & (1 << i) != 0)
            .map(|i| classes[i].len())
            .sum();
        let term = (1.0 - excluded as f64 / pool as f64).powi(length as i32);
        fraction += if missing.count_ones() % 2 == 0 {
            term
        } else {
            -term
        };
    }
    length as f64 * (pool as f64).log2() + fraction.log2()
}

/// The 7776 EFF words, parsed once from the embedded file.
fn wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        WORDLIST_FILE
            .lines()
            .filter_map(|line| line.split_once('\t').map(|(_, word)| word))
            .collect()
    })
}

/// Uniform integer in `0..n` from the OS CSPRNG, by rejection sampling.
fn random_below(n: usize) -> Result<usize, GeneratorError> {
    assert!(
        n > 0 && n <= u32::MAX as usize,
        "random_below: n out of range"
    );
    let n = n as u64;
    // Largest multiple of n that fits in 2^32; values at or above it would
    // make some results more likely than others.
    let zone = (1u64 << 32) - (1u64 << 32) % n;
    loop {
        let x = u64::from(getrandom::u32().map_err(|_| GeneratorError::Rng)?);
        if x < zone {
            return Ok((x % n) as usize);
        }
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    #[test]
    fn wordlist_is_the_official_file() {
        let digest = Sha256::digest(WORDLIST_FILE.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
        );
        let words = wordlist();
        assert_eq!(words.len(), WORDLIST_LEN);
        assert_eq!((words[0], words[WORDLIST_LEN - 1]), ("abacus", "zoom"));
        // Prefix-free, so passphrases decode uniquely even with no separator.
        // In sorted order, any word with prefix `a` would come right after `a`.
        let mut sorted = words.to_vec();
        sorted.sort_unstable();
        for pair in sorted.windows(2) {
            assert!(
                !pair[1].starts_with(pair[0]),
                "{} is a prefix of {}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn hyphenated_words_cannot_make_dashed_passphrases_ambiguous() {
        let words = wordlist();
        let hyphenated: Vec<&str> = words.iter().copied().filter(|w| w.contains('-')).collect();
        assert_eq!(hyphenated, ["drop-down", "felt-tip", "t-shirt", "yo-yo"]);
        for w in hyphenated {
            let (left, right) = w.split_once('-').unwrap();
            assert!(!(words.contains(&left) && words.contains(&right)), "{w}");
            assert!(
                !words.contains(&left),
                "{w}: a word followed by '-' could be read as {left}"
            );
        }
    }

    #[test]
    fn password_respects_options() {
        for _ in 0..200 {
            let opts = PasswordOptions {
                length: 8,
                ..PasswordOptions::default()
            };
            let pw = password(&opts).unwrap().value;
            let pw = pw.expose();
            assert_eq!(pw.len(), 8);
            assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
            assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
            assert!(pw.chars().any(|c| c.is_ascii_digit()));
            assert!(pw.chars().any(|c| SYMBOLS.contains(c)));
        }
        let opts = PasswordOptions {
            length: 128,
            symbols: false,
            exclude_ambiguous: true,
            ..PasswordOptions::default()
        };
        for _ in 0..50 {
            let pw = password(&opts).unwrap().value;
            assert_eq!(pw.expose().len(), 128);
            assert!(
                pw.expose()
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() && !AMBIGUOUS.contains(c))
            );
        }
    }

    #[test]
    fn password_rejects_bad_options() {
        let bad_len = |length| {
            password(&PasswordOptions {
                length,
                ..PasswordOptions::default()
            })
        };
        assert_eq!(
            bad_len(MIN_LENGTH - 1).unwrap_err(),
            GeneratorError::InvalidLength
        );
        assert_eq!(
            bad_len(MAX_LENGTH + 1).unwrap_err(),
            GeneratorError::InvalidLength
        );
        let none = PasswordOptions {
            uppercase: false,
            lowercase: false,
            digits: false,
            symbols: false,
            ..PasswordOptions::default()
        };
        assert_eq!(
            password(&none).unwrap_err(),
            GeneratorError::NoCharacterClasses
        );
    }

    #[test]
    fn password_entropy_is_exact() {
        // One class: plain L·log2(pool).
        let digits_only = vec![DIGITS.chars().collect::<Vec<_>>()];
        assert!((password_entropy(&digits_only, 10) - 10.0 * 10f64.log2()).abs() < 1e-9);

        // Brute force a tiny case: classes {a,b} and {1}, length 3.
        // Strings over {a,b,1} with at least one letter and one '1': 27 - 8 - 1 = 18.
        let classes = vec![vec!['a', 'b'], vec!['1']];
        assert!((password_entropy(&classes, 3) - 18f64.log2()).abs() < 1e-9);

        // Requiring every class costs a little entropy at short lengths.
        let opts = PasswordOptions {
            length: 8,
            ..PasswordOptions::default()
        };
        let bits = password(&opts).unwrap().entropy_bits;
        let naive = 8.0 * 90f64.log2();
        assert!(bits < naive && bits > naive - 2.0, "{bits} vs {naive}");
    }

    #[test]
    fn password_characters_are_roughly_uniform() {
        // Coarse sanity check, not a statistical test suite: with 20 000
        // digits each one should appear about 2 000 times.
        let opts = PasswordOptions {
            length: 100,
            uppercase: false,
            lowercase: false,
            symbols: false,
            ..PasswordOptions::default()
        };
        let mut counts = [0u32; 10];
        for _ in 0..200 {
            for c in password(&opts).unwrap().value.expose().chars() {
                counts[c.to_digit(10).unwrap() as usize] += 1;
            }
        }
        assert!(
            counts.iter().all(|&n| (1700..2300).contains(&n)),
            "{counts:?}"
        );
    }

    #[test]
    fn passphrase_respects_options() {
        // Split on a space: four EFF words contain '-' (e.g. "t-shirt"), so
        // the default separator can't be used to split a passphrase back up.
        let spaced = PassphraseOptions {
            separator: " ".into(),
            ..PassphraseOptions::default()
        };
        let generated = passphrase(&spaced).unwrap();
        let words: Vec<&str> = generated.value.expose().split(' ').collect();
        assert_eq!(words.len(), 5);
        assert!(words.iter().all(|w| wordlist().contains(w)));
        assert!((generated.entropy_bits - 5.0 * 7776f64.log2()).abs() < 1e-9);

        let opts = PassphraseOptions {
            words: 4,
            separator: " ".into(),
            capitalize: true,
            include_number: true,
        };
        for _ in 0..100 {
            let generated = passphrase(&opts).unwrap();
            let phrase = generated.value.expose();
            let words: Vec<&str> = phrase.split(' ').collect();
            assert_eq!(words.len(), 4);
            assert!(
                words
                    .iter()
                    .all(|w| w.starts_with(|c: char| c.is_ascii_uppercase()))
            );
            assert_eq!(phrase.chars().filter(char::is_ascii_digit).count(), 1);
            let expected = 4.0 * 7776f64.log2() + 40f64.log2();
            assert!((generated.entropy_bits - expected).abs() < 1e-9);
        }
    }

    #[test]
    fn passphrase_rejects_bad_options() {
        let words = |words| {
            passphrase(&PassphraseOptions {
                words,
                ..PassphraseOptions::default()
            })
        };
        assert_eq!(
            words(MIN_WORDS - 1).unwrap_err(),
            GeneratorError::InvalidWordCount
        );
        assert_eq!(
            words(MAX_WORDS + 1).unwrap_err(),
            GeneratorError::InvalidWordCount
        );
        let long_sep = PassphraseOptions {
            separator: "x".repeat(9),
            ..PassphraseOptions::default()
        };
        assert_eq!(
            passphrase(&long_sep).unwrap_err(),
            GeneratorError::InvalidSeparator
        );
        let empty_sep = PassphraseOptions {
            separator: String::new(),
            ..PassphraseOptions::default()
        };
        assert!(passphrase(&empty_sep).is_ok());
    }

    #[test]
    fn random_below_covers_range() {
        let mut seen = [false; 7];
        for _ in 0..1000 {
            seen[random_below(7).unwrap()] = true;
        }
        assert!(seen.iter().all(|&s| s));
        assert_eq!(random_below(1).unwrap(), 0);
    }
}
