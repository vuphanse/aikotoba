//! Export to a KeePass (KDBX 4) file, so the vault can be opened in KeePassXC or another
//! KeePass app. The file is encrypted with its own password and Argon2id.
//!
//! Logins, tokens, notes and SSH keys each get a group. Passwords, notes and TOTP secrets
//! are written as protected fields, attachments as protected binaries. An SSH key's private
//! key is stored as an attachment named after the entry, with its public key in a field.

use std::io::Write;

use keepass::config::{DatabaseConfig, KdfConfig};
use keepass::db::Value;
use keepass::{Database, DatabaseKey};

use crate::crypto::KdfParams;
use crate::error::{Error, Result};
use crate::model::EntryKind;
use crate::vault::Vault;

/// What was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportReport {
    pub entries: usize,
    pub attachments: usize,
}

/// Writes every entry of `vault` to `out` as a KDBX 4 file encrypted with `password`, using
/// Argon2id with `kdf` (memory in KiB, as for the vault itself).
pub fn export_kdbx(vault: &Vault, out: &mut dyn Write, password: &str, kdf: KdfParams) -> Result<ExportReport> {
    if password.is_empty() {
        return Err(Error::Invalid("the export needs a password".into()));
    }
    let mut config = DatabaseConfig::default();
    let version = match &config.kdf_config {
        KdfConfig::Argon2 { version, .. } | KdfConfig::Argon2id { version, .. } => *version,
        _ => return Err(Error::Invalid("KeePass library has no Argon2 default".into())),
    };
    config.kdf_config = KdfConfig::Argon2id {
        iterations: u64::from(kdf.iterations),
        memory: u64::from(kdf.memory_kib) * 1024,
        parallelism: kdf.parallelism,
        version,
    };
    let mut db = Database::with_config(config);
    db.meta.database_name = Some("aikotoba".into());

    let mut report = ExportReport { entries: 0, attachments: 0 };
    let group_names = [
        (EntryKind::Login, "Logins"),
        (EntryKind::Token, "Tokens"),
        (EntryKind::Note, "Notes"),
        (EntryKind::SshKey, "SSH keys"),
    ];
    for (kind, group_name) in group_names {
        let entries: Vec<_> = vault.entries().iter().filter(|e| e.kind == kind).collect();
        if entries.is_empty() {
            continue;
        }
        let mut root = db.root_mut();
        let mut group = root.add_group();
        group.name = group_name.to_string();
        for entry in entries {
            let secret = vault.reveal_secret(entry)?;
            let notes = vault.reveal_notes(entry)?;
            let totp = vault.reveal_totp(entry)?;
            let mut files = Vec::new();
            for a in &entry.attachments {
                files.push((a.name.clone(), vault.read_attachment(entry, a)?));
            }

            let mut e = group.add_entry();
            e.set_unprotected("Title", entry.title.clone());
            if let Some(u) = &entry.username {
                e.set_unprotected("UserName", u.clone());
            }
            if let Some(url) = &entry.url {
                e.set_unprotected("URL", url.clone());
            }
            if let Some(n) = &notes {
                e.set_protected("Notes", n.as_str());
            }
            if let Some(t) = &totp {
                e.set_protected("otp", otpauth_uri(&entry.title, t));
            }
            e.tags.push("aikotoba".into());
            match kind {
                EntryKind::SshKey => {
                    if let Some(k) = &secret {
                        e.add_attachment(format!("{}.key", file_safe(&entry.title)), Value::protected(k.as_bytes().to_vec()));
                        report.attachments += 1;
                    }
                    if let Some(p) = &entry.public_key {
                        e.set_unprotected("PublicKey", p.clone());
                    }
                }
                _ => {
                    if let Some(s) = &secret {
                        e.set_protected("Password", s.as_str());
                    }
                }
            }
            for (name, bytes) in files {
                e.add_attachment(name, Value::protected(bytes.to_vec()));
                report.attachments += 1;
            }
            report.entries += 1;
        }
    }

    db.save(out, DatabaseKey::new().with_password(password))
        .map_err(|e| Error::Invalid(format!("could not write the KeePass file: {e}")))?;
    Ok(report)
}

/// KeePassXC reads TOTP from an `otpauth://` URI in the "otp" field.
fn otpauth_uri(title: &str, stored: &str) -> String {
    let s = stored.trim();
    if s.starts_with("otpauth://") {
        return s.to_string();
    }
    let secret: String = s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_uppercase();
    let label: String = url::form_urlencoded::byte_serialize(title.as_bytes()).collect();
    format!("otpauth://totp/{label}?secret={secret}&period=30&digits=6&issuer={label}")
}

fn file_safe(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' })
        .collect();
    if out.is_empty() { "key".into() } else { out }
}
