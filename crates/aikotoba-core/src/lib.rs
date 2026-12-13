//! Core library for aikotoba, a local password vault.
//!
//! - [`vault::Vault`]: create, unlock, edit and save an encrypted vault file.
//! - [`crypto`]: Argon2id key derivation and XChaCha20-Poly1305 sealing.
//! - [`generator`]: unbiased random passwords, passphrases and PINs; [`rules`] for site rules.
//! - [`import`]: Google Password Manager CSV import. [`audit`]: reused and weak passwords.
//! - [`export`]: KeePass (KDBX 4) export.
//! - [`matching`]: phishing-safe matching of a page URL to saved logins.
//!
//! The library has no network code and no UI.

pub mod audit;
pub mod crypto;
pub mod error;
pub mod export;
pub mod format;
pub mod generator;
pub mod import;
pub mod matching;
pub mod model;
pub mod rules;
mod store;
pub mod vault;

pub use crypto::KdfParams;
pub use error::{Error, Result};
pub use generator::{GeneratorOptions, PassphraseOptions};
pub use import::{ConflictPolicy, ImportReport, ImportedLogin};
pub use matching::{Match, Site};
pub use rules::PasswordRules;
pub use model::{Attachment, BrowserClient, Entry, EntryKind, EntryUpdate, NewEntry};
pub use vault::{RecoveryPhrase, Vault};
