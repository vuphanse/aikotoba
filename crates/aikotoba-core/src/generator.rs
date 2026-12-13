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
fn uniform_index(n: usize) -> Result<usize> {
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
}
