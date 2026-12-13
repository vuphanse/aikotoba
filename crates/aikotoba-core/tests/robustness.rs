//! Random-input tests: every parser that reads untrusted bytes (a vault file, a Google CSV,
//! site rules, a page address) returns an error instead of panicking. The fuzz/ directory
//! has libFuzzer targets for the same functions, for longer runs on nightly Rust.

use aikotoba_core::import::parse_google_csv;
use aikotoba_core::{format, PasswordRules, Site};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, ..ProptestConfig::default() })]

    #[test]
    fn vault_file_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = format::parse(&bytes);
    }

    #[test]
    fn vault_file_parser_with_valid_signature_never_panics(tail in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut bytes = b"AIKOTOBA".to_vec();
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&tail);
        let _ = format::parse(&bytes);
    }

    #[test]
    fn google_csv_parser_never_panics(text in "(?s).{0,400}") {
        let _ = parse_google_csv(text.as_bytes());
    }

    #[test]
    fn google_csv_with_header_never_panics(rows in "(?s)[a-z0-9,\"\\n:/. -]{0,400}") {
        let csv = format!("name,url,username,password,note\n{rows}");
        let _ = parse_google_csv(csv.as_bytes());
    }

    #[test]
    fn rules_parser_never_panics(text in "(?s).{0,200}") {
        if let Ok(rules) = PasswordRules::parse(&text) {
            // Whatever parses can be generated from, or is refused cleanly.
            let _ = rules.generate();
        }
    }

    #[test]
    fn rules_parser_on_rule_like_text_never_panics(text in "((minlength|maxlength|required|allowed|max-consecutive): ?[a-z0-9\\[\\]!-]{0,12}; ?){0,6}") {
        if let Ok(rules) = PasswordRules::parse(&text) {
            let _ = rules.generate();
        }
    }

    #[test]
    fn site_parser_never_panics(text in "(?s).{0,200}") {
        if let Some(a) = Site::parse(&text) {
            let _ = a.matches(&a);
        }
    }
}
