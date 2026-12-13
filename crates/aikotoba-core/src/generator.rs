//! Random password generation.
//!
//! Characters are drawn from the operating system's random source with rejection sampling,
//! so every character in the alphabet is exactly equally likely. When several character
//! classes are enabled, passwords missing a class are thrown away and drawn again, which keeps
//! the result uniform over all passwords that satisfy the rules.

use zeroize::Zeroizing;

use crate::error::{Error, Result};

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
/// Symbols most sites accept. Leaves out quotes, backslash, backtick and space, which often
/// break forms and shells.
const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
/// Characters that are easy to misread.
const AMBIGUOUS: &str = "Il1O0o";

pub const MIN_LENGTH: usize = 8;
pub const MAX_LENGTH: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneratorOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

impl GeneratorOptions {
    fn classes(&self) -> Vec<Vec<char>> {
        [
            (self.lowercase, LOWER),
            (self.uppercase, UPPER),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .map(|(_, set)| {
            set.chars()
                .filter(|c| !(self.avoid_ambiguous && AMBIGUOUS.contains(*c)))
                .collect()
        })
        .collect()
    }

    fn validate(&self) -> Result<Vec<Vec<char>>> {
        let classes = self.classes();
        if classes.is_empty() {
            return Err(Error::Generator(
                "enable at least one character class".into(),
            ));
        }
        if !(MIN_LENGTH..=MAX_LENGTH).contains(&self.length) {
            return Err(Error::Generator(format!(
                "length must be between {MIN_LENGTH} and {MAX_LENGTH}"
            )));
        }
        Ok(classes)
    }

    /// Number of characters to choose from.
    pub fn alphabet_size(&self) -> usize {
        self.classes().iter().map(Vec::len).sum()
    }

    /// Strength in bits: length × log2(alphabet size). The class rule removes a negligible
    /// sliver of that for normal lengths.
    pub fn entropy_bits(&self) -> f64 {
        let n = self.alphabet_size();
        if n == 0 {
            return 0.0;
        }
        self.length as f64 * (n as f64).log2()
    }
}

/// A uniformly random index in `0..n`, without modulo bias.
pub(crate) fn uniform_index(n: usize) -> Result<usize> {
    debug_assert!(n > 0 && n <= u32::MAX as usize);
    let n = n as u64;
    let limit = (1u64 << 32) / n * n;
    loop {
        let r = getrandom::u32().map_err(|e| Error::Random(e.to_string()))? as u64;
        if r < limit {
            return Ok((r % n) as usize);
        }
    }
}

/// Generate a password that uses every enabled character class at least once.
pub fn generate_password(opts: &GeneratorOptions) -> Result<Zeroizing<String>> {
    let classes = opts.validate()?;
    if opts.length < classes.len() {
        return Err(Error::Generator(
            "length is shorter than the number of character classes".into(),
        ));
    }
    let alphabet: Vec<char> = classes.iter().flatten().copied().collect();
    loop {
        let mut out = Zeroizing::new(String::with_capacity(opts.length));
        for _ in 0..opts.length {
            out.push(alphabet[uniform_index(alphabet.len())?]);
        }
        if classes
            .iter()
            .all(|class| out.chars().any(|c| class.contains(&c)))
        {
            return Ok(out);
        }
    }
}


/// Options for a passphrase made of random words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    /// Capitalize the first letter of each word.
    pub capitalize: bool,
    /// Append one random digit to one random word.
    pub add_digit: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self { words: 6, separator: "-".into(), capitalize: false, add_digit: false }
    }
}

/// Words come from the BIP39 English list: 2048 common words, 11 bits each.
const WORD_BITS: f64 = 11.0;

impl PassphraseOptions {
    pub fn entropy_bits(&self) -> f64 {
        let digit = if self.add_digit {
            (10.0 * self.words as f64).log2()
        } else {
            0.0
        };
        self.words as f64 * WORD_BITS + digit
    }
}

/// Generate a passphrase such as `motor-garden-nearly-ocean-tired-salad` (66 bits).
pub fn generate_passphrase(opts: &PassphraseOptions) -> Result<Zeroizing<String>> {
    if !(3..=20).contains(&opts.words) {
        return Err(Error::Generator("use between 3 and 20 words".into()));
    }
    let list = bip39::Language::English.word_list();
    let mut words: Vec<Zeroizing<String>> = Vec::with_capacity(opts.words);
    for _ in 0..opts.words {
        let mut w = Zeroizing::new(list[uniform_index(list.len())?].to_string());
        if opts.capitalize {
            let first = w[..1].to_ascii_uppercase();
            w.replace_range(..1, &first);
        }
        words.push(w);
    }
    if opts.add_digit {
        let i = uniform_index(words.len())?;
        let d = uniform_index(10)?;
        words[i].push(char::from(b'0' + d as u8));
    }
    let mut out = Zeroizing::new(String::new());
    for (i, w) in words.iter().enumerate() {
        if i > 0 {
            out.push_str(&opts.separator);
        }
        out.push_str(w);
    }
    Ok(out)
}

/// Generate a numeric PIN of `length` digits (4 to 32).
pub fn generate_pin(length: usize) -> Result<Zeroizing<String>> {
    if !(4..=32).contains(&length) {
        return Err(Error::Generator("PINs must be 4 to 32 digits".into()));
    }
    let mut out = Zeroizing::new(String::with_capacity(length));
    for _ in 0..length {
        out.push(char::from(b'0' + uniform_index(10)? as u8));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_password_has_all_classes() {
        for _ in 0..200 {
            let p = generate_password(&GeneratorOptions::default()).unwrap();
            assert_eq!(p.chars().count(), 20);
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_digit()));
            assert!(p.chars().any(|c| SYMBOLS.contains(c)));
        }
    }

    #[test]
    fn respects_class_switches_and_ambiguity() {
        let opts = GeneratorOptions {
            length: 64,
            symbols: false,
            avoid_ambiguous: true,
            ..Default::default()
        };
        for _ in 0..100 {
            let p = generate_password(&opts).unwrap();
            assert!(p.chars().all(|c| c.is_ascii_alphanumeric()));
            assert!(!p.chars().any(|c| AMBIGUOUS.contains(c)));
        }
    }

    #[test]
    fn rejects_bad_options() {
        let none = GeneratorOptions {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..Default::default()
        };
        assert!(generate_password(&none).is_err());
        let short = GeneratorOptions {
            length: 4,
            ..Default::default()
        };
        assert!(generate_password(&short).is_err());
    }

    #[test]
    fn entropy_of_default_is_about_130_bits() {
        let bits = GeneratorOptions::default().entropy_bits();
        assert!((125.0..135.0).contains(&bits), "{bits}");
    }

    #[test]
    fn index_distribution_is_roughly_uniform() {
        let mut counts = [0usize; 7];
        for _ in 0..70_000 {
            counts[uniform_index(7).unwrap()] += 1;
        }
        for c in counts {
            assert!((9_000..11_000).contains(&c), "{counts:?}");
        }
    }

    #[test]
    fn passphrases_and_pins() {
        let p = generate_passphrase(&PassphraseOptions::default()).unwrap();
        let words: Vec<&str> = p.split('-').collect();
        assert_eq!(words.len(), 6);
        let list = bip39::Language::English.word_list();
        assert!(words.iter().all(|w| list.contains(w)));
        assert_eq!(PassphraseOptions::default().entropy_bits(), 66.0);
        let fancy = PassphraseOptions { words: 4, separator: " ".into(), capitalize: true, add_digit: true };
        let p = generate_passphrase(&fancy).unwrap();
        assert_eq!(p.split(' ').count(), 4);
        assert!(p.split(' ').all(|w| w.chars().next().unwrap().is_ascii_uppercase()));
        assert_eq!(p.chars().filter(|c| c.is_ascii_digit()).count(), 1);
        assert!(generate_passphrase(&PassphraseOptions { words: 2, ..Default::default() }).is_err());
        let pin = generate_pin(6).unwrap();
        assert!(pin.len() == 6 && pin.chars().all(|c| c.is_ascii_digit()));
        assert!(generate_pin(3).is_err());
    }
}
