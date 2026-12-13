//! Core library for aikotoba, a local password vault.
//!
//! - [`vault::Vault`]: create, unlock, edit and save an encrypted vault file.
//! - [`crypto`]: Argon2id key derivation and XChaCha20-Poly1305 sealing.
//! - [`generator`]: unbiased random password generation.
//!
//! The library has no network code and no UI.

pub mod crypto;
pub mod error;
pub mod format;
pub mod generator;
pub mod model;
mod store;
pub mod vault;

pub use crypto::KdfParams;
pub use error::{Error, Result};
pub use generator::GeneratorOptions;
pub use model::{Entry, EntryKind, EntryUpdate, NewEntry};
pub use vault::{RecoveryPhrase, Vault};
