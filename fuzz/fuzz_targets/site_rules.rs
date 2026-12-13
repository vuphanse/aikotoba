#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    if let Ok(rules) = aikotoba_core::PasswordRules::parse(text) {
        let _ = rules.generate();
    }
    if let Some(site) = aikotoba_core::Site::parse(text) {
        let _ = site.matches(&site);
    }
});
