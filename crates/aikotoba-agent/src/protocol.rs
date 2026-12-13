//! Messages between the agent and its clients: the `aiko` CLI, the menu-bar app and the
//! browser's native host. One JSON object per line in each direction.

use std::fmt;
use std::ops::Deref;

use aikotoba_core::generator::{self, PassphraseOptions};
use aikotoba_core::{rules, GeneratorOptions, PasswordRules, Site};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

/// Bumped when a message changes in a way older clients can't read.
pub const PROTOCOL_VERSION: u32 = 1;

/// Longest line either side accepts (attachments travel base64-encoded).
pub const MAX_LINE: usize = 16 << 20;

/// A string that is wiped from memory when dropped and never printed by `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Secret(Zeroizing::new(s.into()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn into_zeroizing(self) -> Zeroizing<String> {
        self.0
    }
}

impl From<Zeroizing<String>> for Secret {
    fn from(z: Zeroizing<String>) -> Self {
        Secret(z)
    }
}

impl Deref for Secret {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Secret(Zeroizing::new(String::deserialize(d)?)))
    }
}

// ---------- requests ----------

/// A request from the CLI or the menu-bar app (full access), or a [`BrowserRequest`]
/// wrapped in [`Request::Browser`] from the native host (limited access).
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Status,
    Unlock { password: Secret },
    UnlockWithTouchId,
    Lock,
    List {
        #[serde(default)]
        query: String,
    },
    Get { query: String },
    Add { entry: EntryInput },
    Edit { id: String, changes: EditInput },
    Remove { id: String },
    Generate { spec: GenSpec },
    Copy { query: String, field: Field },
    Import {
        logins: Vec<LoginInput>,
        #[serde(default)]
        policy: Policy,
        /// Report what would happen without changing the vault.
        #[serde(default)]
        dry_run: bool,
    },
    Audit,
    ChangePassword { current_password: Secret, new_password: Secret },
    /// Write every entry to a new KeePass (KDBX 4) file at `path` (absolute; must not exist),
    /// encrypted with `export_password`. Needs the master password again.
    ExportKdbx { path: String, master_password: Secret, export_password: Secret },
    Totp { query: String },
    AttachAdd { id: String, name: String, data_base64: String },
    AttachGet { id: String, attachment: String },
    AttachRemove { id: String, attachment: String },
    TouchIdEnable,
    TouchIdDisable,
    Pairings,
    PairApprove { code: String },
    PairDeny { code: String },
    PairRemove { id: String },
    GetSettings,
    SetSettings { settings: Settings },
    /// SSH public keys the agent can sign with (also served over the SSH agent socket).
    SshKeys,
    Browser {
        client_id: String,
        #[serde(default)]
        token: Option<Secret>,
        request: BrowserRequest,
    },
    Shutdown,
}

/// What a paired browser extension may ask. Every request except `Hello`, `Pair` and
/// `PairStatus` needs the extension's token.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BrowserRequest {
    Hello,
    Pair { name: String },
    PairStatus,
    /// Logins that may be filled on this page.
    Matches { url: String },
    /// The username, password and current TOTP code of one login, only if it matches `url`.
    Fill { id: String, url: String },
    /// A new password for a signup form, following the site's known password rules.
    Generate { url: String },
    /// Save a login typed into a page, or update its password.
    Save {
        url: String,
        #[serde(default)]
        username: Option<String>,
        password: Secret,
        #[serde(default)]
        title: Option<String>,
    },
    /// Ask the agent to unlock with Touch ID (or bring up the menu-bar app's unlock window).
    Unlock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    Password,
    Username,
    Url,
    Notes,
    Totp,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Login,
    Token,
    Note,
    Ssh,
}

impl From<Kind> for aikotoba_core::EntryKind {
    fn from(k: Kind) -> Self {
        match k {
            Kind::Login => Self::Login,
            Kind::Token => Self::Token,
            Kind::Note => Self::Note,
            Kind::Ssh => Self::SshKey,
        }
    }
}

impl From<aikotoba_core::EntryKind> for Kind {
    fn from(k: aikotoba_core::EntryKind) -> Self {
        match k {
            aikotoba_core::EntryKind::Login => Self::Login,
            aikotoba_core::EntryKind::Token => Self::Token,
            aikotoba_core::EntryKind::Note => Self::Note,
            aikotoba_core::EntryKind::SshKey => Self::Ssh,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct EntryInput {
    #[serde(default)]
    pub kind: Kind,
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub secret: Option<Secret>,
    #[serde(default)]
    pub notes: Option<Secret>,
    #[serde(default)]
    pub totp: Option<Secret>,
}

/// Changes to an entry. A field left out is unchanged; an empty string clears it.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct EditInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<Secret>,
}

impl EditInput {
    pub fn is_empty(&self) -> bool {
        self.title.is_none()
            && self.url.is_none()
            && self.username.is_none()
            && self.secret.is_none()
            && self.notes.is_none()
            && self.totp.is_none()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LoginInput {
    pub title: String,
    pub url: Option<String>,
    pub username: Option<String>,
    pub password: Secret,
    pub notes: Option<Secret>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Policy {
    #[default]
    KeepBoth,
    Skip,
    Replace,
}

impl From<Policy> for aikotoba_core::ConflictPolicy {
    fn from(p: Policy) -> Self {
        match p {
            Policy::KeepBoth => Self::KeepBoth,
            Policy::Skip => Self::Skip,
            Policy::Replace => Self::Replace,
        }
    }
}

/// How to make a password. Shared by the CLI, the app and the browser.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum GenSpec {
    Random {
        length: usize,
        #[serde(default = "yes")]
        lowercase: bool,
        #[serde(default = "yes")]
        uppercase: bool,
        #[serde(default = "yes")]
        digits: bool,
        #[serde(default = "yes")]
        symbols: bool,
        #[serde(default)]
        avoid_ambiguous: bool,
    },
    Passphrase {
        words: usize,
        separator: String,
        #[serde(default)]
        capitalize: bool,
        #[serde(default)]
        add_digit: bool,
    },
    Pin { length: usize },
    /// Apple `passwordrules` syntax, such as "minlength: 8; required: digit".
    Rules { rules: String },
    /// Use the bundled rules for this site if it has any, else a 20-character password.
    Site { site: String },
}

fn yes() -> bool {
    true
}

impl Default for GenSpec {
    fn default() -> Self {
        let d = GeneratorOptions::default();
        GenSpec::Random {
            length: d.length,
            lowercase: d.lowercase,
            uppercase: d.uppercase,
            digits: d.digits,
            symbols: d.symbols,
            avoid_ambiguous: d.avoid_ambiguous,
        }
    }
}

impl GenSpec {
    /// Make a password and estimate its entropy in bits.
    pub fn generate(&self) -> aikotoba_core::Result<(Zeroizing<String>, f64)> {
        match self {
            GenSpec::Random { length, lowercase, uppercase, digits, symbols, avoid_ambiguous } => {
                let o = GeneratorOptions {
                    length: *length,
                    lowercase: *lowercase,
                    uppercase: *uppercase,
                    digits: *digits,
                    symbols: *symbols,
                    avoid_ambiguous: *avoid_ambiguous,
                };
                Ok((generator::generate_password(&o)?, o.entropy_bits()))
            }
            GenSpec::Passphrase { words, separator, capitalize, add_digit } => {
                let o = PassphraseOptions {
                    words: *words,
                    separator: separator.clone(),
                    capitalize: *capitalize,
                    add_digit: *add_digit,
                };
                Ok((generator::generate_passphrase(&o)?, o.entropy_bits()))
            }
            GenSpec::Pin { length } => {
                Ok((generator::generate_pin(*length)?, *length as f64 * 10f64.log2()))
            }
            GenSpec::Rules { rules } => {
                let r = PasswordRules::parse(rules)?;
                Ok((r.generate()?, r.entropy_bits()))
            }
            GenSpec::Site { site } => {
                let host = Site::parse(site).map(|s| s.host).unwrap_or_else(|| site.to_lowercase());
                match rules::rules_for_host(&host) {
                    Some(text) => GenSpec::Rules { rules: text.to_owned() }.generate(),
                    None => GenSpec::default().generate(),
                }
            }
        }
    }
}

/// Settings kept next to the vault (not secret).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Lock after this many minutes without use; 0 never locks on its own.
    pub auto_lock_minutes: u32,
    /// Clear a copied secret from the clipboard after this many seconds; 0 leaves it.
    pub clipboard_clear_seconds: u32,
    /// Global shortcut that opens quick search in the menu-bar app.
    pub hotkey: String,
    /// Lock when the Mac sleeps or the screen locks (menu-bar app).
    pub lock_on_sleep: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            auto_lock_minutes: 10,
            clipboard_clear_seconds: 30,
            hotkey: "CommandOrControl+Shift+Space".into(),
            lock_on_sleep: true,
        }
    }
}

// ---------- replies ----------

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Reply {
    Ok,
    Status(StatusInfo),
    Entries { entries: Vec<EntrySummary> },
    Entry { entry: EntryDetail },
    Added { id: String },
    Generated { password: Secret, bits: f64 },
    Copied { what: String, clear_after_seconds: u32 },
    Imported { added: usize, duplicates: usize, replaced: usize, empty: usize, conflicts: Vec<String> },
    Audit(AuditInfo),
    Exported { entries: usize, attachments: usize },
    Totp { code: Secret, remaining_seconds: u64 },
    Attachment { name: String, data_base64: Secret },
    Pairings { paired: Vec<PairedInfo>, pending: Vec<PendingInfo> },
    Settings { settings: Settings },
    SshKeys { keys: Vec<SshKeyInfo> },
    // Browser replies.
    Hello { locked: bool, paired: bool, touch_id: bool, version: String },
    PairCode { code: String },
    PairStatus { status: PairState, token: Option<Secret> },
    Matches { logins: Vec<MatchInfo> },
    Fill { username: Option<String>, password: Secret, totp: Option<Secret> },
    Saved { outcome: SaveOutcome, id: String },
    Error { code: ErrorCode, message: String },
}

impl Reply {
    pub fn error(code: ErrorCode, message: impl Into<String>) -> Reply {
        Reply::Error { code, message: message.into() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Locked,
    WrongPassword,
    NotFound,
    Ambiguous,
    NotPaired,
    Forbidden,
    Invalid,
    InUse,
    Unavailable,
    Internal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusInfo {
    pub version: String,
    pub protocol: u32,
    pub vault: String,
    pub vault_exists: bool,
    pub locked: bool,
    pub entries: usize,
    pub touch_id_available: bool,
    pub touch_id_enabled: bool,
    /// Touch ID can be used for the next unlock (enabled, and the password was used recently).
    pub touch_id_ready: bool,
    pub seconds_until_lock: Option<u64>,
    pub pending_pairings: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentInfo {
    pub id: String,
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntrySummary {
    pub id: String,
    pub kind: Kind,
    pub title: String,
    pub username: Option<String>,
    pub url: Option<String>,
    pub has_secret: bool,
    pub has_totp: bool,
    pub attachments: Vec<AttachmentInfo>,
    pub updated: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryDetail {
    #[serde(flatten)]
    pub summary: EntrySummary,
    pub secret: Option<Secret>,
    pub notes: Option<Secret>,
    pub totp_code: Option<Secret>,
    pub public_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditInfo {
    pub checked: usize,
    pub reused: Vec<Vec<String>>,
    pub weak: Vec<(String, f64)>,
    pub duplicates: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedInfo {
    pub id: String,
    pub name: String,
    pub added: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingInfo {
    pub code: String,
    pub name: String,
    pub seconds_left: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairState {
    None,
    Pending,
    Approved,
    Denied,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchInfo {
    pub id: String,
    pub title: String,
    pub username: Option<String>,
    /// "same_host" or "same_site".
    pub matched: String,
    pub has_totp: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveOutcome {
    Added,
    Updated,
    Unchanged,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshKeyInfo {
    pub id: String,
    pub title: String,
    pub public_key: String,
    pub fingerprint: String,
}
