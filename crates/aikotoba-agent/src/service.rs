//! The agent's state and request handling. Transport-free: the socket server, the menu-bar
//! app and the CLI (when no agent is running) all call [`Service::handle`].

// Errors are replies sent straight back to the client, so they are as large as a reply.
#![allow(clippy::result_large_err)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aikotoba_core::{
    audit, crypto, rules, BrowserClient, Entry, EntryKind, EntryUpdate, Error as CoreError,
    ImportedLogin, Match, NewEntry, PasswordRules, Site, Vault,
};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::clipboard::Clipboard;
use crate::device::DeviceKeys;
use crate::paths;
use crate::protocol::*;

/// Touch ID needs the master password again after this long.
pub const TOUCH_ID_MAX_AGE: Duration = Duration::from_secs(14 * 24 * 3600);
/// A browser pairing code is good for this long.
pub const PAIRING_TTL: Duration = Duration::from_secs(5 * 60);

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Facts kept between runs that are not secret and not settings.
#[derive(Default, Serialize, Deserialize)]
struct State {
    /// Unix seconds of the last unlock with the master password.
    #[serde(default)]
    last_password_unlock: u64,
}

struct PendingPair {
    client_id: String,
    name: String,
    code: String,
    token: Zeroizing<String>,
    created: Instant,
    decision: Option<bool>,
}

struct CopiedSecret {
    value: Zeroizing<String>,
    at: Instant,
}

/// Options for building a [`Service`].
pub struct ServiceOptions {
    pub clipboard: Box<dyn Clipboard>,
    pub device: Box<dyn DeviceKeys>,
    /// Whether a client may stop the agent with [`Request::Shutdown`] (not the menu-bar app).
    pub allow_shutdown: bool,
}

impl Default for ServiceOptions {
    fn default() -> Self {
        ServiceOptions {
            clipboard: crate::clipboard::system(),
            device: crate::device::system(),
            allow_shutdown: true,
        }
    }
}

pub struct Service {
    vault_path: PathBuf,
    vault: Option<Vault>,
    settings: Settings,
    state: State,
    last_activity: Instant,
    password_used_this_run: bool,
    clipboard: Box<dyn Clipboard>,
    copied: Option<CopiedSecret>,
    device: Box<dyn DeviceKeys>,
    pending: Vec<PendingPair>,
    allow_shutdown: bool,
    shutdown: bool,
}

fn read_json<T: Default + for<'de> Deserialize<'de>>(path: &Path) -> T {
    fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("json.tmp");
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&tmp)?;
    f.write_all(&serde_json::to_vec_pretty(value)?)?;
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, path)
}

fn core_error(e: CoreError) -> Reply {
    let code = match &e {
        CoreError::WrongPassword | CoreError::InvalidRecoveryPhrase(_) => ErrorCode::WrongPassword,
        CoreError::NoMatch(_) | CoreError::UnknownId(_) | CoreError::VaultNotFound(_) => {
            ErrorCode::NotFound
        }
        CoreError::Ambiguous { .. } => ErrorCode::Ambiguous,
        CoreError::InUse => ErrorCode::InUse,
        CoreError::Invalid(_) | CoreError::Generator(_) => ErrorCode::Invalid,
        _ => ErrorCode::Internal,
    };
    Reply::error(code, e.to_string())
}

fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Compare without stopping at the first difference.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn random_hex(bytes: usize) -> Result<String, Reply> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|e| Reply::error(ErrorCode::Internal, e.to_string()))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn random_code() -> Result<String, Reply> {
    loop {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).map_err(|e| Reply::error(ErrorCode::Internal, e.to_string()))?;
        let n = u32::from_le_bytes(b);
        // Reject the top of the range so every code is equally likely.
        if n < u32::MAX - (u32::MAX % 1_000_000) {
            return Ok(format!("{:06}", n % 1_000_000));
        }
    }
}

fn empty_to_none(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn secret_to_opt(s: Secret) -> Option<Zeroizing<String>> {
    if s.is_empty() {
        None
    } else {
        Some(s.into_zeroizing())
    }
}

fn summary(e: &Entry) -> EntrySummary {
    EntrySummary {
        id: e.id.clone(),
        kind: e.kind.into(),
        title: e.title.clone(),
        username: e.username.clone(),
        url: e.url.clone(),
        has_secret: e.secret.is_some(),
        has_totp: e.totp.is_some(),
        attachments: e
            .attachments
            .iter()
            .map(|a| AttachmentInfo { id: a.id.clone(), name: a.name.clone(), size: a.size })
            .collect(),
        updated: e.updated,
    }
}

impl Service {
    pub fn new(vault_path: impl Into<PathBuf>, options: ServiceOptions) -> Service {
        let vault_path = vault_path.into();
        Service {
            settings: read_json(&paths::settings_for(&vault_path)),
            state: read_json(&paths::state_for(&vault_path)),
            vault_path,
            vault: None,
            last_activity: Instant::now(),
            password_used_this_run: false,
            clipboard: options.clipboard,
            copied: None,
            device: options.device,
            pending: Vec::new(),
            allow_shutdown: options.allow_shutdown,
            shutdown: false,
        }
    }

    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }

    pub fn is_locked(&self) -> bool {
        self.vault.is_none()
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Set after a [`Request::Shutdown`] the service accepted.
    pub fn shutdown_requested(&self) -> bool {
        self.shutdown
    }

    /// The open vault, for in-process users such as the SSH agent.
    pub fn vault(&self) -> Option<&Vault> {
        self.vault.as_ref()
    }

    /// For tests: pretend the last use was `secs` seconds ago.
    #[doc(hidden)]
    pub fn backdate_activity(&mut self, secs: u64) {
        if let Some(t) = Instant::now().checked_sub(Duration::from_secs(secs)) {
            self.last_activity = t;
        }
        if let Some(c) = self.copied.as_mut() {
            if let Some(t) = c.at.checked_sub(Duration::from_secs(secs)) {
                c.at = t;
            }
        }
    }

    /// For tests: pretend the master password was last typed `days` days ago.
    #[doc(hidden)]
    pub fn backdate_password_unlock(&mut self, days: u64) {
        self.state.last_password_unlock = now().saturating_sub(days * 24 * 3600);
    }

    /// Note use, so auto-lock waits.
    pub fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    /// Lock now and clear a secret we put on the clipboard.
    pub fn lock(&mut self) {
        self.vault = None;
        self.clear_clipboard_if_ours();
    }

    fn clear_clipboard_if_ours(&mut self) {
        if let Some(c) = self.copied.take() {
            if self.clipboard.get().is_some_and(|now| same(&now, &c.value)) {
                let _ = self.clipboard.clear();
            }
        }
    }

    /// Run timers: auto-lock and clipboard clearing. Call about once a second.
    pub fn tick(&mut self) {
        let clear = self.settings.clipboard_clear_seconds;
        if clear > 0 && self.copied.as_ref().is_some_and(|c| c.at.elapsed().as_secs() >= clear as u64) {
            self.clear_clipboard_if_ours();
        }
        if let Some(left) = self.seconds_until_lock() {
            if left == 0 {
                self.lock();
            }
        }
    }

    fn seconds_until_lock(&self) -> Option<u64> {
        if self.vault.is_none() || self.settings.auto_lock_minutes == 0 {
            return None;
        }
        let limit = self.settings.auto_lock_minutes as u64 * 60;
        Some(limit.saturating_sub(self.last_activity.elapsed().as_secs()))
    }

    fn device_slot(&self) -> Option<String> {
        match &self.vault {
            Some(v) => v.device_slot_ids().into_iter().next(),
            None => Vault::device_slots_in(&self.vault_path).ok()?.into_iter().next(),
        }
    }

    fn touch_id_ready(&self) -> bool {
        self.device.available()
            && self.password_used_this_run
            && now().saturating_sub(self.state.last_password_unlock) < TOUCH_ID_MAX_AGE.as_secs()
            && self.device_slot().is_some()
    }

    pub fn status(&self) -> StatusInfo {
        StatusInfo {
            version: env!("CARGO_PKG_VERSION").into(),
            protocol: PROTOCOL_VERSION,
            vault: self.vault_path.display().to_string(),
            vault_exists: self.vault_path.exists(),
            locked: self.vault.is_none(),
            entries: self.vault.as_ref().map(|v| v.entries().len()).unwrap_or(0),
            touch_id_available: self.device.available(),
            touch_id_enabled: self.device_slot().is_some(),
            touch_id_ready: self.touch_id_ready(),
            seconds_until_lock: self.seconds_until_lock(),
            pending_pairings: self.pending.iter().filter(|p| p.decision.is_none()).count(),
        }
    }

    fn vault_mut(&mut self) -> Result<&mut Vault, Reply> {
        self.vault.as_mut().ok_or_else(|| Reply::error(ErrorCode::Locked, "the vault is locked"))
    }

    fn vault_ref(&self) -> Result<&Vault, Reply> {
        self.vault.as_ref().ok_or_else(|| Reply::error(ErrorCode::Locked, "the vault is locked"))
    }

    fn save(&mut self) -> Result<(), Reply> {
        self.vault_mut()?.save().map_err(core_error)
    }

    /// Handle one request. Never panics on bad input.
    pub fn handle(&mut self, request: Request) -> Reply {
        if !matches!(request, Request::Status | Request::Browser { .. } | Request::Pairings) {
            self.touch();
        }
        match self.dispatch(request) {
            Ok(r) | Err(r) => r,
        }
    }

    fn dispatch(&mut self, request: Request) -> Result<Reply, Reply> {
        match request {
            Request::Status => Ok(Reply::Status(self.status())),
            Request::Unlock { password } => self.unlock(&password),
            Request::UnlockWithTouchId => self.unlock_touch_id(),
            Request::Lock => {
                self.lock();
                Ok(Reply::Ok)
            }
            Request::List { query } => {
                let v = self.vault_ref()?;
                Ok(Reply::Entries { entries: v.search(&query).into_iter().map(summary).collect() })
            }
            Request::Get { query } => {
                let v = self.vault_ref()?;
                let e = v.find(&query).map_err(core_error)?;
                let totp_code = match v.reveal_totp(e).map_err(core_error)? {
                    Some(s) => crate::totp::current_code(&s).ok().map(|(c, _)| Secret::from(c)),
                    None => None,
                };
                Ok(Reply::Entry {
                    entry: EntryDetail {
                        summary: summary(e),
                        secret: v.reveal_secret(e).map_err(core_error)?.map(Secret::from),
                        notes: v.reveal_notes(e).map_err(core_error)?.map(Secret::from),
                        totp_code,
                        public_key: e.public_key.clone(),
                    },
                })
            }
            Request::Add { entry } => self.add(entry),
            Request::Edit { id, changes } => self.edit(&id, changes),
            Request::Remove { id } => {
                let v = self.vault_mut()?;
                v.remove(&id).map_err(core_error)?;
                self.save()?;
                Ok(Reply::Ok)
            }
            Request::Generate { spec } => {
                let (pw, bits) = spec.generate().map_err(core_error)?;
                Ok(Reply::Generated { password: pw.into(), bits })
            }
            Request::Copy { query, field } => self.copy(&query, field),
            Request::Import { logins, policy, dry_run } => {
                let logins = logins
                    .into_iter()
                    .map(|l| ImportedLogin {
                        title: l.title,
                        url: l.url,
                        username: l.username,
                        password: l.password.into_zeroizing(),
                        notes: l.notes.map(Secret::into_zeroizing),
                    })
                    .collect::<Vec<_>>();
                let r = if dry_run {
                    self.vault_ref()?.preview_import(&logins, policy.into()).map_err(core_error)?
                } else {
                    let v = self.vault_mut()?;
                    let r = v.import(logins, policy.into()).map_err(core_error)?;
                    self.save()?;
                    r
                };
                Ok(Reply::Imported {
                    added: r.added,
                    duplicates: r.duplicates,
                    replaced: r.replaced,
                    empty: r.empty,
                    conflicts: r.conflicts,
                })
            }
            Request::Audit => {
                let r = audit::audit(self.vault_ref()?).map_err(core_error)?;
                Ok(Reply::Audit(AuditInfo {
                    checked: r.checked,
                    reused: r.reused,
                    weak: r.weak,
                    duplicates: r.duplicates,
                }))
            }
            Request::ChangePassword { current_password, new_password } => {
                let v = self.vault_mut()?;
                v.check_password(&current_password).map_err(core_error)?;
                if new_password.chars().count() < 12 {
                    return Err(Reply::error(ErrorCode::Invalid, "the new master password needs at least 12 characters"));
                }
                let kdf = v.password_kdf().unwrap_or_default();
                v.change_password(&new_password, kdf).map_err(core_error)?;
                Ok(Reply::Ok)
            }
            Request::ExportKdbx { path, master_password, export_password } => {
                let v = self.vault_ref()?;
                v.check_password(&master_password).map_err(core_error)?;
                if export_password.chars().count() < 12 {
                    return Err(Reply::error(ErrorCode::Invalid, "the export password needs at least 12 characters"));
                }
                let path = std::path::PathBuf::from(path);
                if !path.is_absolute() {
                    return Err(Reply::error(ErrorCode::Invalid, "the export path must be absolute"));
                }
                let kdf = v.password_kdf().unwrap_or_default();
                let mut bytes = zeroize::Zeroizing::new(Vec::new());
                let r = aikotoba_core::export::export_kdbx(v, &mut *bytes, &export_password, kdf).map_err(core_error)?;
                write_new_private_file(&path, &bytes)
                    .map_err(|e| Reply::error(ErrorCode::Invalid, format!("cannot write {}: {e}", path.display())))?;
                Ok(Reply::Exported { entries: r.entries, attachments: r.attachments })
            }
            Request::Totp { query } => {
                let v = self.vault_ref()?;
                let e = v.find(&query).map_err(core_error)?;
                let secret = v
                    .reveal_totp(e)
                    .map_err(core_error)?
                    .ok_or_else(|| Reply::error(ErrorCode::NotFound, format!("\"{}\" has no TOTP secret", e.title)))?;
                let (code, left) = crate::totp::current_code(&secret)
                    .map_err(|m| Reply::error(ErrorCode::Invalid, m))?;
                Ok(Reply::Totp { code: code.into(), remaining_seconds: left })
            }
            Request::AttachAdd { id, name, data_base64 } => {
                let data = Zeroizing::new(
                    B64.decode(data_base64.as_bytes())
                        .map_err(|_| Reply::error(ErrorCode::Invalid, "attachment is not valid base64"))?,
                );
                let v = self.vault_mut()?;
                let eid = v.find(&id).map_err(core_error)?.id.clone();
                let att = v.add_attachment(&eid, &name, &data).map_err(core_error)?;
                self.save()?;
                Ok(Reply::Added { id: att })
            }
            Request::AttachGet { id, attachment } => {
                let v = self.vault_ref()?;
                let e = v.find(&id).map_err(core_error)?;
                let a = v.find_attachment(e, &attachment).map_err(core_error)?;
                let data = v.read_attachment(e, a).map_err(core_error)?;
                Ok(Reply::Attachment { name: a.name.clone(), data_base64: Secret::new(B64.encode(&*data)) })
            }
            Request::AttachRemove { id, attachment } => {
                let v = self.vault_mut()?;
                let (eid, aid) = {
                    let e = v.find(&id).map_err(core_error)?;
                    (e.id.clone(), v.find_attachment(e, &attachment).map_err(core_error)?.id.clone())
                };
                v.remove_attachment(&eid, &aid).map_err(core_error)?;
                self.save()?;
                Ok(Reply::Ok)
            }
            Request::TouchIdEnable => self.touch_id_enable(),
            Request::TouchIdDisable => {
                let v = self.vault_mut()?;
                let ids = v.device_slot_ids();
                v.remove_device_slots(None).map_err(core_error)?;
                for id in ids {
                    self.device.delete(&id);
                }
                Ok(Reply::Ok)
            }
            Request::Pairings => self.pairings(),
            Request::PairApprove { code } => self.decide_pairing(&code, true),
            Request::PairDeny { code } => self.decide_pairing(&code, false),
            Request::PairRemove { id } => {
                let v = self.vault_mut()?;
                if !v.remove_browser_client(&id) {
                    return Err(Reply::error(ErrorCode::NotFound, "no paired browser with that id"));
                }
                self.save()?;
                Ok(Reply::Ok)
            }
            Request::GetSettings => Ok(Reply::Settings { settings: self.settings.clone() }),
            Request::SetSettings { settings } => {
                if settings.hotkey.trim().is_empty() {
                    return Err(Reply::error(ErrorCode::Invalid, "the shortcut cannot be empty"));
                }
                write_json(&paths::settings_for(&self.vault_path), &settings)
                    .map_err(|e| Reply::error(ErrorCode::Internal, format!("cannot save settings: {e}")))?;
                self.settings = settings;
                Ok(Reply::Settings { settings: self.settings.clone() })
            }
            Request::SshKeys => {
                let v = self.vault_ref()?;
                Ok(Reply::SshKeys { keys: crate::ssh::list_keys(v) })
            }
            Request::Browser { client_id, token, request } => self.browser(&client_id, token, request),
            Request::Shutdown => {
                if !self.allow_shutdown {
                    return Err(Reply::error(ErrorCode::Forbidden, "the menu-bar app owns the vault; quit it from its menu"));
                }
                self.lock();
                self.shutdown = true;
                Ok(Reply::Ok)
            }
        }
    }

    fn unlock(&mut self, password: &str) -> Result<Reply, Reply> {
        if self.vault.is_none() {
            let v = Vault::unlock(&self.vault_path, password).map_err(core_error)?;
            self.vault = Some(v);
        } else {
            self.vault_ref()?.check_password(password).map_err(core_error)?;
        }
        self.password_used_this_run = true;
        self.state.last_password_unlock = now();
        let _ = write_json(&paths::state_for(&self.vault_path), &self.state);
        // Each password unlock replaces the Touch ID key, so a copy of the
        // Keychain item taken earlier stops opening the vault.
        if self.device.available() && self.device_slot().is_some() {
            let _ = self.rotate_device_key();
        }
        self.touch();
        Ok(Reply::Status(self.status()))
    }

    /// Put a fresh random device key in a new device slot and the Keychain,
    /// removing the old ones. If storing fails, Touch ID is left off.
    fn rotate_device_key(&mut self) -> Result<(), Reply> {
        let key = Zeroizing::new(crypto::random_array::<32>().map_err(core_error)?);
        let v = self.vault_mut()?;
        let old = v.device_slot_ids();
        v.remove_device_slots(None).map_err(core_error)?;
        let id = v.add_device_slot(&key).map_err(core_error)?;
        for o in old {
            self.device.delete(&o);
        }
        if let Err(m) = self.device.store(&id, &key) {
            let _ = self.vault_mut()?.remove_device_slots(Some(&id));
            return Err(Reply::error(ErrorCode::Unavailable, m));
        }
        Ok(())
    }

    fn unlock_touch_id(&mut self) -> Result<Reply, Reply> {
        if self.vault.is_some() {
            return Ok(Reply::Status(self.status()));
        }
        if !self.touch_id_ready() {
            let why = if !self.device.available() {
                "Touch ID is not available on this computer"
            } else if self.device_slot().is_none() {
                "Touch ID is not turned on for this vault"
            } else {
                // Past the 14 days the Keychain copy of the key is removed, so it
                // cannot be used outside aikotoba either. The next password
                // unlock puts a fresh one back.
                if now().saturating_sub(self.state.last_password_unlock) >= TOUCH_ID_MAX_AGE.as_secs() {
                    if let Some(id) = self.device_slot() {
                        self.device.delete(&id);
                    }
                }
                "type the master password this time (needed after a restart and every 14 days)"
            };
            return Err(Reply::error(ErrorCode::Unavailable, why));
        }
        let slot = self.device_slot().ok_or_else(|| Reply::error(ErrorCode::Unavailable, "no Touch ID slot"))?;
        let key = self
            .device
            .load(&slot, "unlock your aikotoba vault")
            .map_err(|m| Reply::error(ErrorCode::WrongPassword, m))?;
        let v = Vault::unlock_with_device_key(&self.vault_path, &slot, &key).map_err(core_error)?;
        self.vault = Some(v);
        self.touch();
        Ok(Reply::Status(self.status()))
    }

    fn touch_id_enable(&mut self) -> Result<Reply, Reply> {
        if !self.device.available() {
            return Err(Reply::error(ErrorCode::Unavailable, "Touch ID is not available on this computer"));
        }
        self.rotate_device_key()?;
        Ok(Reply::Status(self.status()))
    }

    fn add(&mut self, entry: EntryInput) -> Result<Reply, Reply> {
        if entry.title.trim().is_empty() {
            return Err(Reply::error(ErrorCode::Invalid, "an entry needs a title"));
        }
        let kind: EntryKind = entry.kind.into();
        let secret = entry.secret.and_then(secret_to_opt);
        let public_key = if kind == EntryKind::SshKey {
            let s = secret.as_ref().ok_or_else(|| Reply::error(ErrorCode::Invalid, "an SSH entry needs its private key"))?;
            Some(crate::ssh::public_key_of(s).map_err(|m| Reply::error(ErrorCode::Invalid, m))?)
        } else {
            None
        };
        if let Some(t) = &entry.totp {
            if !t.is_empty() {
                crate::totp::current_code(t).map_err(|m| Reply::error(ErrorCode::Invalid, m))?;
            }
        }
        let v = self.vault_mut()?;
        let id = v
            .add(NewEntry {
                kind,
                title: entry.title,
                url: entry.url.and_then(empty_to_none),
                username: entry.username.and_then(empty_to_none),
                secret,
                notes: entry.notes.and_then(secret_to_opt),
                totp: entry.totp.and_then(secret_to_opt),
                public_key,
            })
            .map_err(core_error)?;
        self.save()?;
        Ok(Reply::Added { id })
    }

    fn edit(&mut self, query: &str, changes: EditInput) -> Result<Reply, Reply> {
        if changes.is_empty() {
            return Err(Reply::error(ErrorCode::Invalid, "nothing to change"));
        }
        if let Some(t) = &changes.totp {
            if !t.is_empty() {
                crate::totp::current_code(t).map_err(|m| Reply::error(ErrorCode::Invalid, m))?;
            }
        }
        let v = self.vault_mut()?;
        let (id, kind) = {
            let e = v.find(query).map_err(core_error)?;
            (e.id.clone(), e.kind)
        };
        let public_key = match (&changes.secret, kind) {
            (Some(s), EntryKind::SshKey) => Some(Some(
                crate::ssh::public_key_of(s).map_err(|m| Reply::error(ErrorCode::Invalid, m))?,
            )),
            _ => None,
        };
        v.update(
            &id,
            EntryUpdate {
                title: changes.title.filter(|t| !t.trim().is_empty()),
                url: changes.url.map(empty_to_none),
                username: changes.username.map(empty_to_none),
                secret: changes.secret.map(secret_to_opt),
                notes: changes.notes.map(secret_to_opt),
                totp: changes.totp.map(secret_to_opt),
                public_key,
            },
        )
        .map_err(core_error)?;
        self.save()?;
        Ok(Reply::Ok)
    }

    fn copy(&mut self, query: &str, field: Field) -> Result<Reply, Reply> {
        let v = self.vault_ref()?;
        let e = v.find(query).map_err(core_error)?;
        let missing = |what: &str| Reply::error(ErrorCode::NotFound, format!("\"{}\" has no {what}", e.title));
        let (value, what) = match field {
            Field::Password => (v.reveal_secret(e).map_err(core_error)?.ok_or_else(|| missing("password"))?, "password"),
            Field::Username => (Zeroizing::new(e.username.clone().ok_or_else(|| missing("username"))?), "username"),
            Field::Url => (Zeroizing::new(e.url.clone().ok_or_else(|| missing("URL"))?), "URL"),
            Field::Notes => (v.reveal_notes(e).map_err(core_error)?.ok_or_else(|| missing("notes"))?, "notes"),
            Field::Totp => {
                let s = v.reveal_totp(e).map_err(core_error)?.ok_or_else(|| missing("TOTP secret"))?;
                (crate::totp::current_code(&s).map_err(|m| Reply::error(ErrorCode::Invalid, m))?.0, "TOTP code")
            }
        };
        let what = format!("{what} for \"{}\"", e.title);
        self.clipboard.set(&value).map_err(|m| Reply::error(ErrorCode::Unavailable, format!("cannot use the clipboard: {m}")))?;
        self.copied = Some(CopiedSecret { value, at: Instant::now() });
        Ok(Reply::Copied { what, clear_after_seconds: self.settings.clipboard_clear_seconds })
    }

    /// Put text the user generated or chose (a new password, a public key) on the clipboard,
    /// to be cleared like a copied secret. Returns the seconds until it is cleared.
    pub fn copy_text(&mut self, text: &str) -> std::result::Result<u32, String> {
        self.clipboard.set(text)?;
        self.copied = Some(CopiedSecret { value: Zeroizing::new(text.to_owned()), at: Instant::now() });
        Ok(self.settings.clipboard_clear_seconds)
    }

    // ----- browser pairing -----

    fn expire_pairings(&mut self) {
        self.pending.retain(|p| p.created.elapsed() < PAIRING_TTL * 2);
    }

    fn pairings(&mut self) -> Result<Reply, Reply> {
        self.expire_pairings();
        let pending = self
            .pending
            .iter()
            .filter(|p| p.decision.is_none() && p.created.elapsed() < PAIRING_TTL)
            .map(|p| PendingInfo {
                code: p.code.clone(),
                name: p.name.clone(),
                seconds_left: (PAIRING_TTL - p.created.elapsed()).as_secs(),
            })
            .collect();
        let paired = match &self.vault {
            Some(v) => v
                .browser_clients()
                .iter()
                .map(|c| PairedInfo { id: c.id.clone(), name: c.name.clone(), added: c.added })
                .collect(),
            None => Vec::new(),
        };
        Ok(Reply::Pairings { paired, pending })
    }

    fn decide_pairing(&mut self, code: &str, approve: bool) -> Result<Reply, Reply> {
        let code = code.trim().replace([' ', '-'], "");
        let idx = self
            .pending
            .iter()
            .position(|p| p.decision.is_none() && p.created.elapsed() < PAIRING_TTL && same(&p.code, &code))
            .ok_or_else(|| Reply::error(ErrorCode::NotFound, "no browser is waiting with that code"))?;
        if approve {
            let (client, token_hash) = {
                let p = &self.pending[idx];
                (p.client_id.clone(), sha256_hex(&p.token))
            };
            let name = self.pending[idx].name.clone();
            let v = self.vault_mut()?;
            v.add_browser_client(BrowserClient { id: client, name, token_sha256: token_hash, added: now() });
            self.save()?;
        }
        self.pending[idx].decision = Some(approve);
        Ok(Reply::Ok)
    }

    fn browser_paired(&self, client_id: &str, token: Option<&Secret>) -> bool {
        let (Some(v), Some(t)) = (&self.vault, token) else { return false };
        let h = sha256_hex(t);
        v.browser_clients().iter().any(|c| c.id == client_id && same(&c.token_sha256, &h))
    }

    fn browser(&mut self, client_id: &str, token: Option<Secret>, request: BrowserRequest) -> Result<Reply, Reply> {
        if client_id.len() < 16 || client_id.len() > 128 || !client_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(Reply::error(ErrorCode::Invalid, "bad client id"));
        }
        match request {
            BrowserRequest::Hello => Ok(Reply::Hello {
                locked: self.vault.is_none(),
                paired: self.browser_paired(client_id, token.as_ref()),
                touch_id: self.touch_id_ready(),
                version: env!("CARGO_PKG_VERSION").into(),
            }),
            BrowserRequest::Pair { name } => {
                self.expire_pairings();
                let name: String = name.chars().filter(|c| !c.is_control()).take(60).collect();
                let name = if name.trim().is_empty() { "Browser".to_owned() } else { name };
                if self.pending.iter().filter(|p| p.decision.is_none()).count() >= 5 {
                    return Err(Reply::error(ErrorCode::Forbidden, "too many pairing requests; try again in a few minutes"));
                }
                self.pending.retain(|p| p.client_id != client_id);
                let code = random_code()?;
                self.pending.push(PendingPair {
                    client_id: client_id.to_owned(),
                    name,
                    code: code.clone(),
                    token: Zeroizing::new(random_hex(32)?),
                    created: Instant::now(),
                    decision: None,
                });
                Ok(Reply::PairCode { code })
            }
            BrowserRequest::PairStatus => {
                if let Some(i) = self.pending.iter().position(|p| p.client_id == client_id) {
                    let p = &self.pending[i];
                    let (status, give_token) = match p.decision {
                        Some(true) => (PairState::Approved, true),
                        Some(false) => (PairState::Denied, false),
                        None if p.created.elapsed() >= PAIRING_TTL => (PairState::Expired, false),
                        None => (PairState::Pending, false),
                    };
                    let token = give_token.then(|| Secret::new(p.token.as_str()));
                    if status != PairState::Pending {
                        self.pending.remove(i);
                    }
                    return Ok(Reply::PairStatus { status, token });
                }
                let status = if self.browser_paired(client_id, token.as_ref()) { PairState::Approved } else { PairState::None };
                Ok(Reply::PairStatus { status, token: None })
            }
            BrowserRequest::Unlock => {
                if self.vault.is_some() {
                    return Ok(Reply::Ok);
                }
                self.unlock_touch_id().map(|_| Reply::Ok)
            }
            other => {
                if self.vault.is_none() {
                    return Err(Reply::error(ErrorCode::Locked, "aikotoba is locked"));
                }
                if !self.browser_paired(client_id, token.as_ref()) {
                    return Err(Reply::error(ErrorCode::NotPaired, "this browser is not paired with aikotoba"));
                }
                self.touch();
                self.browser_paired_request(other)
            }
        }
    }

    fn browser_paired_request(&mut self, request: BrowserRequest) -> Result<Reply, Reply> {
        match request {
            BrowserRequest::Matches { url } => {
                let v = self.vault_ref()?;
                let logins = v
                    .logins_for_url(&url)
                    .into_iter()
                    .map(|(e, m)| MatchInfo {
                        id: e.id.clone(),
                        title: e.title.clone(),
                        username: e.username.clone(),
                        matched: match m {
                            Match::SameHost => "same_host",
                            Match::SameSite => "same_site",
                        }
                        .into(),
                        has_totp: e.totp.is_some(),
                    })
                    .collect();
                Ok(Reply::Matches { logins })
            }
            BrowserRequest::Fill { id, url } => {
                let v = self.vault_ref()?;
                let (e, _) = v
                    .logins_for_url(&url)
                    .into_iter()
                    .find(|(e, _)| e.id == id)
                    .ok_or_else(|| Reply::error(ErrorCode::Forbidden, "that login is not for this site"))?;
                let password = v
                    .reveal_secret(e)
                    .map_err(core_error)?
                    .ok_or_else(|| Reply::error(ErrorCode::NotFound, "that login has no password"))?;
                let totp = match v.reveal_totp(e).map_err(core_error)? {
                    Some(s) => crate::totp::current_code(&s).ok().map(|(c, _)| Secret::from(c)),
                    None => None,
                };
                Ok(Reply::Fill { username: e.username.clone(), password: password.into(), totp })
            }
            BrowserRequest::Generate { url } => {
                let site = Site::parse(&url).ok_or_else(|| Reply::error(ErrorCode::Invalid, "not a web page"))?;
                let (pw, bits) = match rules::rules_for_host(&site.host) {
                    Some(text) => {
                        let r = PasswordRules::parse(text).map_err(core_error)?;
                        (r.generate().map_err(core_error)?, r.entropy_bits())
                    }
                    None => GenSpec::default().generate().map_err(core_error)?,
                };
                Ok(Reply::Generated { password: pw.into(), bits })
            }
            BrowserRequest::Save { url, username, password, title } => self.browser_save(&url, username, password, title),
            BrowserRequest::Hello | BrowserRequest::Pair { .. } | BrowserRequest::PairStatus | BrowserRequest::Unlock => {
                Err(Reply::error(ErrorCode::Invalid, "unexpected request"))
            }
        }
    }

    fn browser_save(&mut self, url: &str, username: Option<String>, password: Secret, title: Option<String>) -> Result<Reply, Reply> {
        let site = Site::parse(url).ok_or_else(|| Reply::error(ErrorCode::Invalid, "logins can only be saved for http and https pages"))?;
        if password.is_empty() {
            return Err(Reply::error(ErrorCode::Invalid, "the password is empty"));
        }
        let username = username.map(|u| u.trim().to_owned()).filter(|u| !u.is_empty());
        let v = self.vault_mut()?;
        let existing = v
            .logins_for_url(url)
            .into_iter()
            .filter(|(_, m)| *m == Match::SameHost)
            .find(|(e, _)| {
                e.username.as_deref().map(str::to_lowercase) == username.as_deref().map(str::to_lowercase)
            })
            .map(|(e, _)| e.id.clone());
        if let Some(id) = existing {
            let unchanged = {
                let e = v.entries().iter().find(|e| e.id == id).expect("found above");
                v.reveal_secret(e).map_err(core_error)?.is_some_and(|s| same(&s, &password))
            };
            if unchanged {
                return Ok(Reply::Saved { outcome: SaveOutcome::Unchanged, id });
            }
            v.update(&id, EntryUpdate { secret: Some(Some(password.into_zeroizing())), ..Default::default() })
                .map_err(core_error)?;
            self.save()?;
            return Ok(Reply::Saved { outcome: SaveOutcome::Updated, id });
        }
        let origin = match site.port {
            Some(p) => format!("{}://{}:{p}/", site.scheme, site.host),
            None => format!("{}://{}/", site.scheme, site.host),
        };
        let title: String = title
            .map(|t| t.chars().filter(|c| !c.is_control()).take(100).collect::<String>())
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| site.host.trim_start_matches("www.").to_owned());
        let id = v
            .add(NewEntry {
                kind: EntryKind::Login,
                title,
                url: Some(origin),
                username,
                secret: Some(password.into_zeroizing()),
                ..Default::default()
            })
            .map_err(core_error)?;
        self.save()?;
        Ok(Reply::Saved { outcome: SaveOutcome::Added, id })
    }
}

/// Creates `path` (failing if it exists) readable only by this user, and writes `bytes`.
fn write_new_private_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}
