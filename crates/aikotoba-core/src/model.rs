//! Entries stored in the vault.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::Sealed;

/// Current payload schema.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// A website or app login.
    #[default]
    Login,
    /// An API token, key or other single secret.
    Token,
    /// A free-text secure note (stored in the notes field).
    Note,
    /// An SSH private key in OpenSSH format (the secret), served by the SSH agent.
    SshKey,
}

impl EntryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EntryKind::Login => "login",
            EntryKind::Token => "token",
            EntryKind::Note => "note",
            EntryKind::SshKey => "ssh",
        }
    }
}

/// One vault entry. Titles, URLs and usernames are readable once the vault is unlocked, for
/// search; the secret and the notes stay sealed until asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// 16 random hex characters.
    pub id: String,
    pub kind: EntryKind,
    pub title: String,
    pub url: Option<String>,
    pub username: Option<String>,
    /// The password or token, sealed with the vault key.
    pub secret: Option<Sealed>,
    /// Notes, sealed with the vault key.
    pub notes: Option<Sealed>,
    /// Unix seconds.
    pub created: u64,
    /// Unix seconds.
    pub updated: u64,
    /// A TOTP secret as an `otpauth://` URI or base32 key, sealed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<Sealed>,
    /// Small files, each sealed on its own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    /// For SSH keys: the public key in OpenSSH format, so the agent can list keys without
    /// decrypting them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

/// A small file stored with an entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    /// 16 random hex characters.
    pub id: String,
    pub name: String,
    pub size: u64,
    pub data: Sealed,
}

impl Entry {
    /// "id-prefix  title (username)" for listings and error messages.
    pub fn label(&self) -> String {
        match &self.username {
            Some(u) => format!("{}  {} ({})", &self.id[..8], self.title, u),
            None => format!("{}  {}", &self.id[..8], self.title),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Payload {
    pub schema: u32,
    pub entries: Vec<Entry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub browsers: Vec<BrowserClient>,
}

/// A browser extension the user paired with this vault. Only a hash of its token is kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserClient {
    /// Random id the extension chose.
    pub id: String,
    /// A name for the user, such as "Chrome on vpmac".
    pub name: String,
    /// SHA-256 of the extension's token, hex.
    pub token_sha256: String,
    /// Unix seconds.
    pub added: u64,
}

/// Fields for a new entry.
#[derive(Default)]
pub struct NewEntry {
    pub kind: EntryKind,
    pub title: String,
    pub url: Option<String>,
    pub username: Option<String>,
    pub secret: Option<Zeroizing<String>>,
    pub notes: Option<Zeroizing<String>>,
    pub totp: Option<Zeroizing<String>>,
    pub public_key: Option<String>,
}

/// Changes to an entry. `None` leaves a field as it is; `Some(None)` clears an optional field.
#[derive(Default)]
pub struct EntryUpdate {
    pub title: Option<String>,
    pub url: Option<Option<String>>,
    pub username: Option<Option<String>>,
    pub secret: Option<Option<Zeroizing<String>>>,
    pub notes: Option<Option<Zeroizing<String>>>,
    pub totp: Option<Option<Zeroizing<String>>>,
    pub public_key: Option<Option<String>>,
}
