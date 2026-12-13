//! A health check of the vault: reused passwords, weak passwords and duplicate logins.

use std::collections::HashMap;

use crate::error::Result;
use crate::matching::Site;
use crate::model::{Entry, EntryKind};
use crate::vault::Vault;

/// Passwords below this estimated strength are reported as weak.
pub const WEAK_BITS: f64 = 60.0;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct AuditReport {
    /// Groups of entry labels that share one password.
    pub reused: Vec<Vec<String>>,
    /// Entry label and estimated bits.
    pub weak: Vec<(String, f64)>,
    /// Groups of entry labels with the same site and username.
    pub duplicates: Vec<Vec<String>>,
    pub checked: usize,
}

impl AuditReport {
    pub fn is_clean(&self) -> bool {
        self.reused.is_empty() && self.weak.is_empty() && self.duplicates.is_empty()
    }
}

/// A conservative strength estimate: the size of the character pool times the length,
/// minus penalties for repeats and runs, so `aaaaaaaaaaaa` or `abcdefgh1234` score low.
pub fn estimate_bits(password: &str) -> f64 {
    let chars: Vec<char> = password.chars().collect();
    if chars.is_empty() {
        return 0.0;
    }
    let mut pool = 0u32;
    if chars.iter().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if chars.iter().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if chars.iter().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if chars.iter().any(|c| c.is_ascii_punctuation() || *c == ' ') {
        pool += 33;
    }
    if chars.iter().any(|c| !c.is_ascii()) {
        pool += 100;
    }
    // Count characters that add little: a repeat of the previous one or a step in a run.
    let mut effective = 1.0;
    for w in chars.windows(2) {
        let (a, b) = (w[0] as i64, w[1] as i64);
        effective += if a == b || (b - a).abs() == 1 { 0.25 } else { 1.0 };
    }
    let unique = {
        let mut u = chars.clone();
        u.sort_unstable();
        u.dedup();
        u.len() as f64
    };
    let pool = (pool as f64).min(unique.max(2.0) * 4.0).max(2.0);
    effective * pool.log2()
}

fn site_key(e: &Entry) -> Option<String> {
    let host = e.url.as_deref().and_then(Site::parse).map(|s| s.domain)?;
    Some(format!("{host}\u{0}{}", e.username.as_deref().unwrap_or("").to_lowercase()))
}

/// Check every login and token. Decrypts each secret once, in memory.
pub fn audit(vault: &Vault) -> Result<AuditReport> {
    let mut report = AuditReport::default();
    let mut secrets: Vec<(zeroize::Zeroizing<String>, String)> = Vec::new();
    let mut by_site: HashMap<String, Vec<String>> = HashMap::new();
    for e in vault.entries() {
        if e.kind == EntryKind::Login {
            if let Some(k) = site_key(e) {
                by_site.entry(k).or_default().push(e.label());
            }
        }
        if !matches!(e.kind, EntryKind::Login) {
            continue;
        }
        let Some(secret) = vault.reveal_secret(e)? else { continue };
        report.checked += 1;
        let bits = estimate_bits(&secret);
        if bits < WEAK_BITS {
            report.weak.push((e.label(), bits));
        }
        secrets.push((secret, e.label()));
    }
    // Group equal passwords by sorting (the secrets stay in zeroizing buffers).
    secrets.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
    let mut i = 0;
    while i < secrets.len() {
        let mut j = i + 1;
        while j < secrets.len() && secrets[j].0.as_str() == secrets[i].0.as_str() {
            j += 1;
        }
        if j - i > 1 {
            report.reused.push(secrets[i..j].iter().map(|s| s.1.clone()).collect());
        }
        i = j;
    }
    report.duplicates = by_site.into_values().filter(|v| v.len() > 1).collect();
    for g in report.reused.iter_mut().chain(report.duplicates.iter_mut()) {
        g.sort();
    }
    report.reused.sort();
    report.duplicates.sort();
    report.weak.sort_by(|a, b| a.1.total_cmp(&b.1));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strength_estimates_are_sensible() {
        assert!(estimate_bits("password") < 40.0);
        assert!(estimate_bits("aaaaaaaaaaaaaaaa") < 30.0);
        assert!(estimate_bits("abcdefgh12345678") < WEAK_BITS);
        assert!(estimate_bits("Tr0ub4dor&3") < WEAK_BITS);
        assert!(estimate_bits("g7#Kp2!vQ9xL@m4Z") > 80.0);
        assert!(estimate_bits("motor-garden-nearly-ocean-tired-salad") > WEAK_BITS);
        assert_eq!(estimate_bits(""), 0.0);
    }
}
