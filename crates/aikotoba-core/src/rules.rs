//! Site password rules, in the `passwordrules` syntax that Apple proposed and Safari uses.
//!
//! A rule string looks like
//! `minlength: 8; maxlength: 16; required: lower; required: upper, digit; allowed: [-_.]; max-consecutive: 2;`
//! and comes either from a form field's `passwordrules` attribute or from the bundled
//! quirks list (`data/password-rules.json`, from Apple's password-manager-resources project,
//! MIT licensed).

use std::collections::HashMap;
use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::generator::uniform_index;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGIT: &str = "0123456789";
/// The `special` class from the spec, minus the space character, which forms often trim.
const SPECIAL: &str = "-~!@#$%^&*_+=`|(){}[:;\"'<>,.?]/\\";

/// Length used when the rules allow it.
pub const PREFERRED_LENGTH: usize = 20;

/// Parsed rules. Character sets are kept sorted and without duplicates.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PasswordRules {
    /// Each set must contribute at least one character.
    pub required: Vec<Vec<char>>,
    /// Extra characters that may appear.
    pub allowed: Vec<char>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub max_consecutive: Option<usize>,
}

fn class_chars(name: &str) -> Option<&'static str> {
    match name {
        "lower" => Some(LOWER),
        "upper" => Some(UPPER),
        "digit" => Some(DIGIT),
        "special" => Some(SPECIAL),
        // Printable ASCII without space.
        "ascii-printable" => Some(concat!(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            "-~!@#$%^&*_+=`|(){}[:;\"'<>,.?]/\\"
        )),
        // We never generate non-ASCII; treat "unicode" like printable ASCII.
        "unicode" => class_chars("ascii-printable"),
        _ => None,
    }
}

/// Parse a comma-separated list of classes and `[custom]` sets into one sorted set.
fn parse_set(value: &str) -> Result<Vec<char>> {
    let mut out = Vec::new();
    let mut rest = value.trim();
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('[') {
            let close = set_end(after)
                .ok_or_else(|| Error::Generator(format!("unclosed [ in rule \"{value}\"")))?;
            let (set, tail) = after.split_at(close);
            out.extend(set.chars().filter(|c| c.is_ascii_graphic()));
            rest = tail[1..].trim_start_matches([',', ' ']).trim();
        } else {
            let end = rest.find(',').unwrap_or(rest.len());
            let name = rest[..end].trim().to_ascii_lowercase();
            if !name.is_empty() {
                let chars = class_chars(&name).ok_or_else(|| {
                    Error::Generator(format!("unknown character class \"{name}\""))
                })?;
                out.extend(chars.chars());
            }
            rest = rest[end..].trim_start_matches(',').trim();
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Where a `[...]` set that starts just before `after` ends: the first `]` followed only by
/// spaces and then `;`, `,` or the end. This keeps `]` and `;` usable inside sets, as the
/// published rules write them ("[...]]", "[-!;?]").
fn set_end(after: &str) -> Option<usize> {
    after.char_indices().find_map(|(i, c)| {
        let rest = after[i + c.len_utf8()..].trim_start_matches(' ');
        (c == ']' && (rest.is_empty() || rest.starts_with([';', ',']))).then_some(i)
    })
}

/// Split on `;`, but not inside a `[...]` character set.
fn split_properties(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < text.len() {
        let c = text[i..].chars().next().unwrap_or(' ');
        if c == '[' {
            if let Some(end) = set_end(&text[i + 1..]) {
                i += 1 + end + 1;
                continue;
            }
        } else if c == ';' {
            parts.push(&text[start..i]);
            start = i + 1;
        }
        i += c.len_utf8();
    }
    parts.push(&text[start..]);
    parts
}

impl PasswordRules {
    /// Parse a `passwordrules` string. Unknown properties are ignored, as the spec asks.
    pub fn parse(text: &str) -> Result<Self> {
        let mut rules = PasswordRules::default();
        for part in split_properties(text) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let Some((name, value)) = part.split_once(':') else {
                continue;
            };
            let value = value.trim();
            let number = || {
                value
                    .parse::<usize>()
                    .map_err(|_| Error::Generator(format!("\"{part}\" needs a number")))
            };
            match name.trim().to_ascii_lowercase().as_str() {
                "required" => {
                    let set = parse_set(value)?;
                    if !set.is_empty() {
                        rules.required.push(set);
                    }
                }
                "allowed" => rules.allowed.extend(parse_set(value)?),
                "minlength" => rules.min_length = Some(number()?),
                "maxlength" => rules.max_length = Some(number()?),
                "max-consecutive" => rules.max_consecutive = Some(number()?),
                _ => {}
            }
        }
        rules.allowed.sort_unstable();
        rules.allowed.dedup();
        Ok(rules)
    }

    /// Every character the password may use.
    pub fn alphabet(&self) -> Vec<char> {
        let mut all: Vec<char> = self.required.iter().flatten().copied().collect();
        all.extend(&self.allowed);
        if all.is_empty() {
            all.extend(class_chars("ascii-printable").unwrap().chars());
        }
        all.sort_unstable();
        all.dedup();
        all
    }

    /// The length to generate: 20 when allowed, otherwise as close as the limits permit.
    pub fn length(&self) -> usize {
        let mut len = PREFERRED_LENGTH;
        if let Some(max) = self.max_length {
            len = len.min(max);
        }
        if let Some(min) = self.min_length {
            len = len.max(min);
        }
        len.max(self.required.len()).max(1)
    }

    fn accepts(&self, pw: &[char]) -> bool {
        if !self.required.iter().all(|set| pw.iter().any(|c| set.binary_search(c).is_ok())) {
            return false;
        }
        if let Some(max) = self.max_consecutive {
            if max > 0 {
                let mut run = 1;
                for w in pw.windows(2) {
                    run = if w[0] == w[1] { run + 1 } else { 1 };
                    if run > max {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Generate a password that satisfies these rules, uniformly among those that do.
    pub fn generate(&self) -> Result<Zeroizing<String>> {
        if let (Some(min), Some(max)) = (self.min_length, self.max_length) {
            if min > max {
                return Err(Error::Generator("minlength is larger than maxlength".into()));
            }
        }
        let alphabet = self.alphabet();
        let len = self.length();
        for _ in 0..100_000 {
            let mut pw = Zeroizing::new(Vec::with_capacity(len));
            for _ in 0..len {
                pw.push(alphabet[uniform_index(alphabet.len())?]);
            }
            if self.accepts(&pw) {
                return Ok(Zeroizing::new(pw.iter().collect()));
            }
        }
        Err(Error::Generator("these rules could not be satisfied".into()))
    }

    /// Rough strength of passwords from these rules, in bits.
    pub fn entropy_bits(&self) -> f64 {
        self.length() as f64 * (self.alphabet().len() as f64).log2()
    }
}

fn quirks() -> &'static HashMap<String, String> {
    static QUIRKS: OnceLock<HashMap<String, String>> = OnceLock::new();
    QUIRKS.get_or_init(|| {
        #[derive(serde::Deserialize)]
        struct Item {
            #[serde(rename = "password-rules")]
            rules: String,
        }
        let raw: HashMap<String, Item> =
            serde_json::from_str(include_str!("../data/password-rules.json")).unwrap_or_default();
        raw.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v.rules)).collect()
    })
}

/// Known rules for a site, trying the host and then each parent domain.
pub fn rules_for_host(host: &str) -> Option<&'static str> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let mut candidate = host.as_str();
    loop {
        if let Some(r) = quirks().get(candidate) {
            return Some(r.as_str());
        }
        match candidate.split_once('.') {
            Some((_, parent)) if parent.contains('.') => candidate = parent,
            _ => return None,
        }
    }
}

/// Number of sites in the bundled quirks list.
pub fn known_sites() -> usize {
    quirks().len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_spec_example() {
        let r = PasswordRules::parse(
            "minlength: 8; maxlength: 16; required: lower, upper; required: digit; allowed: [-_./\\@$*&!#]; max-consecutive: 2",
        )
        .unwrap();
        assert_eq!(r.min_length, Some(8));
        assert_eq!(r.max_length, Some(16));
        assert_eq!(r.required.len(), 2);
        assert_eq!(r.required[0].len(), 52);
        assert!(r.allowed.contains(&'\\') && r.allowed.contains(&'@'));
        assert_eq!(r.length(), 16);
    }

    #[test]
    fn custom_sets_with_brackets_and_dashes() {
        let r = PasswordRules::parse("required: []]; allowed: [-]").unwrap();
        assert_eq!(r.required, vec![vec![']']]);
        assert_eq!(r.allowed, vec!['-']);
    }

    #[test]
    fn generated_passwords_follow_the_rules() {
        let r = PasswordRules::parse(
            "minlength: 6; maxlength: 10; required: digit; required: [!?]; allowed: lower; max-consecutive: 1",
        )
        .unwrap();
        for _ in 0..300 {
            let p = r.generate().unwrap();
            let c: Vec<char> = p.chars().collect();
            assert_eq!(c.len(), 10);
            assert!(c.iter().any(|c| c.is_ascii_digit()));
            assert!(c.iter().any(|c| *c == '!' || *c == '?'));
            assert!(c.iter().all(|c| c.is_ascii_digit() || c.is_ascii_lowercase() || *c == '!' || *c == '?'));
            assert!(c.windows(2).all(|w| w[0] != w[1]));
        }
    }

    #[test]
    fn short_minimum_still_gets_twenty() {
        let r = PasswordRules::parse("minlength: 6;").unwrap();
        assert_eq!(r.length(), 20);
        assert_eq!(r.generate().unwrap().chars().count(), 20);
    }

    #[test]
    fn semicolons_inside_sets() {
        let r = PasswordRules::parse("minlength: 8; required: [ &',;\"]; maxlength: 15").unwrap();
        assert_eq!(r.max_length, Some(15));
        assert!(r.required[0].contains(&';'));
    }

    #[test]
    fn impossible_rules_are_reported() {
        assert!(PasswordRules::parse("minlength: 10; maxlength: 5").unwrap().generate().is_err());
        assert!(PasswordRules::parse("required: sparkles").is_err());
        assert!(PasswordRules::parse("minlength: lots").is_err());
    }

    #[test]
    fn bundled_quirks_load_and_match_parent_domains() {
        assert!(known_sites() > 100);
        let direct = rules_for_host("163.com").unwrap();
        assert!(direct.contains("maxlength: 16"));
        assert_eq!(rules_for_host("mail.163.com"), Some(direct));
        assert_eq!(rules_for_host("example.invalid"), None);
        for rules in quirks().values() {
            let r = PasswordRules::parse(rules).unwrap();
            let p = r.generate().unwrap();
            assert!(r.accepts(&p.chars().collect::<Vec<_>>()), "{rules}");
        }
    }
}
