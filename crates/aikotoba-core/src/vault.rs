//! An unlocked vault: key slots, entries, and saving back to disk.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bip39::Mnemonic;
use zeroize::Zeroizing;

use crate::crypto::{self, KdfParams, Key, Sealed, KEY_LEN};
use crate::error::{Error, Result};
use crate::format::{self, device_slot_aad, Header, KeySlot, SLOT_PASSWORD_AAD, SLOT_RECOVERY_AAD};
use crate::import::{ConflictPolicy, ImportReport, ImportedLogin};
use crate::matching::{Match, Site};
use crate::model::{Attachment, BrowserClient, Entry, EntryKind, EntryUpdate, NewEntry, Payload, SCHEMA_VERSION};
use crate::store::{self, VaultLock};

/// How many previous versions of the vault file to keep in `backups/`.
pub const BACKUPS_TO_KEEP: usize = 20;

/// Largest single attachment.
pub const MAX_ATTACHMENT_BYTES: usize = 1 << 20;
/// Largest total of all attachments in a vault, so the vault stays quick to open.
pub const MAX_TOTAL_ATTACHMENT_BYTES: u64 = 32 << 20;

/// The 24-word recovery phrase shown once when a vault is created.
pub struct RecoveryPhrase(Zeroizing<String>);

impl RecoveryPhrase {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn words(&self) -> impl Iterator<Item = &str> {
        self.0.split_whitespace()
    }
}

/// An open, decrypted vault. Holds the vault key and an exclusive lock on the file until
/// dropped; the key is wiped from memory on drop.
pub struct Vault {
    path: PathBuf,
    key: crypto::LockedKey,
    header: Header,
    entries: Vec<Entry>,
    browsers: Vec<BrowserClient>,
    _lock: VaultLock,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn new_id() -> Result<String> {
    let bytes = crypto::random_array::<8>()?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn field_aad(id: &str, field: &str) -> Vec<u8> {
    format!("aikotoba/v1/entry/{id}/{field}").into_bytes()
}

fn password_slot(password: &str, kdf: KdfParams, vault_key: &Key) -> Result<KeySlot> {
    let salt = crypto::random_array::<{ crypto::SALT_LEN }>()?;
    let kek = crypto::derive_key(password.as_bytes(), &salt, &kdf)?;
    let wrapped = crypto::seal(&kek, SLOT_PASSWORD_AAD, vault_key.as_ref())?;
    Ok(KeySlot::Password { salt, kdf, wrapped })
}

impl Vault {
    /// Create a new vault at `path`, protected by `password`, and return it with its recovery
    /// phrase. Fails if a file already exists there.
    pub fn create(path: &Path, password: &str, kdf: KdfParams) -> Result<(Vault, RecoveryPhrase)> {
        if let Some(dir) = path.parent() {
            store::ensure_private_dir(dir)?;
        }
        let lock = VaultLock::acquire(path)?;
        if path.exists() {
            return Err(Error::AlreadyExists(path.to_path_buf()));
        }
        let vault_key = crypto::random_key()?;

        let recovery_key = crypto::random_key()?;
        let recovery_wrapped = crypto::seal(&recovery_key, SLOT_RECOVERY_AAD, vault_key.as_ref())?;
        let mnemonic = Mnemonic::from_entropy(recovery_key.as_ref())
            .map_err(|e| Error::InvalidRecoveryPhrase(e.to_string()))?;
        let phrase = RecoveryPhrase(Zeroizing::new(mnemonic.to_string()));

        let header = Header {
            slots: vec![
                password_slot(password, kdf, &vault_key)?,
                KeySlot::Recovery {
                    wrapped: recovery_wrapped,
                },
            ],
        };
        let mut vault = Vault {
            path: path.to_path_buf(),
            key: crypto::LockedKey::new(&vault_key),
            header,
            entries: Vec::new(),
            browsers: Vec::new(),
            _lock: lock,
        };
        vault.save()?;
        Ok((vault, phrase))
    }

    fn read(path: &Path) -> Result<(VaultLock, format::ParsedFile)> {
        let lock = VaultLock::acquire(path)?;
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::VaultNotFound(path.to_path_buf()))
            }
            Err(e) => return Err(e.into()),
        };
        Ok((lock, format::parse(&bytes)?))
    }

    fn finish_open(
        path: &Path,
        lock: VaultLock,
        parsed: format::ParsedFile,
        key: Key,
    ) -> Result<Vault> {
        let plaintext = crypto::open(&key, &parsed.prefix, &parsed.body)
            .map_err(|_| Error::Corrupt("vault contents failed authentication".into()))?;
        let payload: Payload = ciborium::from_reader(&plaintext[..])
            .map_err(|e| Error::Corrupt(format!("cannot read entries: {e}")))?;
        if payload.schema > SCHEMA_VERSION {
            return Err(Error::Corrupt(format!(
                "entries use schema {}, newer than this version supports",
                payload.schema
            )));
        }
        Ok(Vault {
            path: path.to_path_buf(),
            key: crypto::LockedKey::new(&key),
            header: parsed.header,
            entries: payload.entries,
            browsers: payload.browsers,
            _lock: lock,
        })
    }

    /// Open the vault with the master password.
    pub fn unlock(path: &Path, password: &str) -> Result<Vault> {
        let (lock, parsed) = Self::read(path)?;
        let (salt, kdf, wrapped) = parsed
            .header
            .slots
            .iter()
            .find_map(|s| match s {
                KeySlot::Password { salt, kdf, wrapped } => Some((*salt, *kdf, wrapped.clone())),
                _ => None,
            })
            .ok_or_else(|| Error::Corrupt("no password key slot".into()))?;
        let kek = crypto::derive_key(password.as_bytes(), &salt, &kdf)?;
        let raw =
            crypto::open(&kek, SLOT_PASSWORD_AAD, &wrapped).map_err(|_| Error::WrongPassword)?;
        let key = crypto::key_from_bytes(&raw)?;
        Self::finish_open(path, lock, parsed, key)
    }

    /// Open the vault with the 24-word recovery phrase, for when the master password is lost.
    /// Follow with [`Vault::change_password`].
    pub fn unlock_with_recovery(path: &Path, phrase: &str) -> Result<Vault> {
        let normalized = phrase
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        let mnemonic = Mnemonic::parse_normalized(&normalized)
            .map_err(|e| Error::InvalidRecoveryPhrase(e.to_string()))?;
        let entropy = Zeroizing::new(mnemonic.to_entropy());
        if entropy.len() != KEY_LEN {
            return Err(Error::InvalidRecoveryPhrase("expected 24 words".into()));
        }
        let recovery_key = crypto::key_from_bytes(&entropy)?;
        let (lock, parsed) = Self::read(path)?;
        let wrapped = parsed
            .header
            .slots
            .iter()
            .find_map(|s| match s {
                KeySlot::Recovery { wrapped } => Some(wrapped.clone()),
                _ => None,
            })
            .ok_or_else(|| Error::Corrupt("no recovery key slot".into()))?;
        let raw = crypto::open(&recovery_key, SLOT_RECOVERY_AAD, &wrapped)
            .map_err(|_| Error::WrongRecoveryPhrase)?;
        let key = crypto::key_from_bytes(&raw)?;
        Self::finish_open(path, lock, parsed, key)
    }

    /// Replace the master password (and optionally its Argon2id cost). Only the 32-byte vault
    /// key is re-wrapped; entries are untouched. Saves immediately.
    pub fn change_password(&mut self, new_password: &str, kdf: KdfParams) -> Result<()> {
        let slot = password_slot(new_password, kdf, &self.key)?;
        self.header
            .slots
            .retain(|s| !matches!(s, KeySlot::Password { .. }));
        self.header.slots.insert(0, slot);
        self.save()
    }

    /// Check a master password against this open vault without reopening the file.
    pub fn check_password(&self, password: &str) -> Result<()> {
        let (salt, kdf, wrapped) = self
            .header
            .slots
            .iter()
            .find_map(|s| match s {
                KeySlot::Password { salt, kdf, wrapped } => Some((*salt, *kdf, wrapped.clone())),
                _ => None,
            })
            .ok_or_else(|| Error::Corrupt("no password key slot".into()))?;
        let kek = crypto::derive_key(password.as_bytes(), &salt, &kdf)?;
        let raw =
            crypto::open(&kek, SLOT_PASSWORD_AAD, &wrapped).map_err(|_| Error::WrongPassword)?;
        if raw.as_slice() == self.key.as_ref() {
            Ok(())
        } else {
            Err(Error::WrongPassword)
        }
    }

    /// The Argon2id settings of the master-password slot.
    pub fn password_kdf(&self) -> Option<KdfParams> {
        self.header.slots.iter().find_map(|s| match s {
            KeySlot::Password { kdf, .. } => Some(*kdf),
            _ => None,
        })
    }

    /// Encrypt and write the vault: back up the previous file, then replace it atomically.
    pub fn save(&mut self) -> Result<()> {
        let prefix = format::encode_prefix(&self.header)?;
        let payload = Payload {
            schema: SCHEMA_VERSION,
            entries: self.entries.clone(),
            browsers: self.browsers.clone(),
        };
        let mut plaintext = Zeroizing::new(Vec::new());
        ciborium::into_writer(&payload, &mut *plaintext)
            .map_err(|e| Error::Corrupt(format!("cannot encode entries: {e}")))?;
        let body = crypto::seal(&self.key, &prefix, &plaintext)?;
        let bytes = format::assemble(&prefix, &body)?;
        store::backup_existing(&self.path, BACKUPS_TO_KEEP)?;
        store::write_atomic(&self.path, &bytes)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn seal_field(&self, id: &str, field: &str, value: &str) -> Result<Sealed> {
        crypto::seal(&self.key, &field_aad(id, field), value.as_bytes())
    }

    fn open_field(
        &self,
        id: &str,
        field: &str,
        sealed: &Option<Sealed>,
    ) -> Result<Option<Zeroizing<String>>> {
        let Some(sealed) = sealed else {
            return Ok(None);
        };
        let bytes = crypto::open(&self.key, &field_aad(id, field), sealed)
            .map_err(|_| Error::Corrupt(format!("{field} of entry {id} failed authentication")))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| Error::Corrupt(format!("{field} of entry {id} is not text")))?;
        Ok(Some(Zeroizing::new(text.to_owned())))
    }

    /// Add an entry (not saved until [`Vault::save`]). Returns its id.
    pub fn add(&mut self, new: NewEntry) -> Result<String> {
        let id = new_id()?;
        let t = now();
        let secret = match &new.secret {
            Some(s) => Some(self.seal_field(&id, "secret", s)?),
            None => None,
        };
        let notes = match &new.notes {
            Some(n) => Some(self.seal_field(&id, "notes", n)?),
            None => None,
        };
        let totp = match &new.totp {
            Some(n) => Some(self.seal_field(&id, "totp", n)?),
            None => None,
        };
        self.entries.push(Entry {
            id: id.clone(),
            kind: new.kind,
            title: new.title,
            url: new.url,
            username: new.username,
            secret,
            notes,
            created: t,
            updated: t,
            totp,
            attachments: Vec::new(),
            public_key: new.public_key,
        });
        Ok(id)
    }

    /// Entries whose title, URL or username contains `query` (case-insensitive), in title
    /// order. An empty query returns everything.
    pub fn search(&self, query: &str) -> Vec<&Entry> {
        let q = query.to_lowercase();
        let mut hits: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| {
                q.is_empty()
                    || e.title.to_lowercase().contains(&q)
                    || e.url
                        .as_deref()
                        .is_some_and(|u| u.to_lowercase().contains(&q))
                    || e.username
                        .as_deref()
                        .is_some_and(|u| u.to_lowercase().contains(&q))
            })
            .collect();
        hits.sort_by_key(|e| e.title.to_lowercase());
        hits
    }

    /// Resolve `query` to exactly one entry: an id or id prefix (4+ characters), then an exact
    /// title, then a unique search match.
    pub fn find(&self, query: &str) -> Result<&Entry> {
        let q = query.trim();
        if q.len() >= 4 && q.chars().all(|c| c.is_ascii_hexdigit()) {
            let by_id: Vec<&Entry> = self
                .entries
                .iter()
                .filter(|e| e.id.starts_with(q))
                .collect();
            if by_id.len() == 1 {
                return Ok(by_id[0]);
            }
        }
        let exact: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| e.title.to_lowercase() == q.to_lowercase())
            .collect();
        let candidates = if exact.is_empty() {
            self.search(q)
        } else {
            exact
        };
        match candidates.len() {
            0 => Err(Error::NoMatch(q.to_owned())),
            1 => Ok(candidates[0]),
            _ => Err(Error::Ambiguous {
                query: q.to_owned(),
                candidates: candidates.iter().map(|e| e.label()).collect(),
            }),
        }
    }

    fn index_of(&self, id: &str) -> Result<usize> {
        self.entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| Error::UnknownId(id.to_owned()))
    }

    /// Decrypt an entry's password or token.
    pub fn reveal_secret(&self, entry: &Entry) -> Result<Option<Zeroizing<String>>> {
        self.open_field(&entry.id, "secret", &entry.secret)
    }

    /// Decrypt an entry's notes.
    pub fn reveal_notes(&self, entry: &Entry) -> Result<Option<Zeroizing<String>>> {
        self.open_field(&entry.id, "notes", &entry.notes)
    }

    /// Decrypt an entry's TOTP secret.
    pub fn reveal_totp(&self, entry: &Entry) -> Result<Option<Zeroizing<String>>> {
        self.open_field(&entry.id, "totp", &entry.totp)
    }

    /// Change an entry (not saved until [`Vault::save`]).
    pub fn update(&mut self, id: &str, changes: EntryUpdate) -> Result<()> {
        let idx = self.index_of(id)?;
        let secret = match &changes.secret {
            Some(Some(s)) => Some(Some(self.seal_field(id, "secret", s)?)),
            Some(None) => Some(None),
            None => None,
        };
        let notes = match &changes.notes {
            Some(Some(n)) => Some(Some(self.seal_field(id, "notes", n)?)),
            Some(None) => Some(None),
            None => None,
        };
        let totp = match &changes.totp {
            Some(Some(n)) => Some(Some(self.seal_field(id, "totp", n)?)),
            Some(None) => Some(None),
            None => None,
        };
        let e = &mut self.entries[idx];
        if let Some(t) = totp {
            e.totp = t;
        }
        if let Some(p) = changes.public_key {
            e.public_key = p;
        }
        if let Some(t) = changes.title {
            e.title = t;
        }
        if let Some(u) = changes.url {
            e.url = u;
        }
        if let Some(u) = changes.username {
            e.username = u;
        }
        if let Some(s) = secret {
            e.secret = s;
        }
        if let Some(n) = notes {
            e.notes = n;
        }
        e.updated = now();
        Ok(())
    }

    /// Remove an entry (not saved until [`Vault::save`]).
    pub fn remove(&mut self, id: &str) -> Result<Entry> {
        let idx = self.index_of(id)?;
        Ok(self.entries.remove(idx))
    }

    // ----- device (Touch ID) slots -----

    /// Add a slot that unlocks with `device_key`, a random key the device keeps (on a Mac,
    /// in the Keychain behind Touch ID). Returns the slot id. Saves immediately.
    pub fn add_device_slot(&mut self, device_key: &[u8; KEY_LEN]) -> Result<String> {
        let id = new_id()?;
        let wrapped = crypto::seal(device_key, &device_slot_aad(&id), self.key.as_ref())?;
        self.header.slots.push(KeySlot::Device { id: id.clone(), wrapped });
        self.save()?;
        Ok(id)
    }

    /// Ids of the device slots in this vault.
    pub fn device_slot_ids(&self) -> Vec<String> {
        self.header
            .slots
            .iter()
            .filter_map(|s| match s {
                KeySlot::Device { id, .. } => Some(id.clone()),
                _ => None,
            })
            .collect()
    }

    /// Remove a device slot (or all of them with `None`). Saves immediately.
    pub fn remove_device_slots(&mut self, id: Option<&str>) -> Result<usize> {
        let before = self.header.slots.len();
        self.header.slots.retain(|s| match s {
            KeySlot::Device { id: sid, .. } => id.is_some_and(|i| i != sid),
            _ => true,
        });
        let removed = before - self.header.slots.len();
        if removed > 0 {
            self.save()?;
        }
        Ok(removed)
    }

    /// Ids of the device slots in a vault file, read without unlocking it.
    pub fn device_slots_in(path: &Path) -> Result<Vec<String>> {
        let bytes = fs::read(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Error::VaultNotFound(path.to_path_buf()),
            _ => e.into(),
        })?;
        Ok(format::parse(&bytes)?
            .header
            .slots
            .iter()
            .filter_map(|s| match s {
                KeySlot::Device { id, .. } => Some(id.clone()),
                _ => None,
            })
            .collect())
    }

    /// Open the vault with a device key.
    pub fn unlock_with_device_key(path: &Path, id: &str, device_key: &[u8; KEY_LEN]) -> Result<Vault> {
        let (lock, parsed) = Self::read(path)?;
        let wrapped = parsed
            .header
            .slots
            .iter()
            .find_map(|s| match s {
                KeySlot::Device { id: sid, wrapped } if sid == id => Some(wrapped.clone()),
                _ => None,
            })
            .ok_or_else(|| Error::Invalid("this device is no longer set up to unlock the vault".into()))?;
        let raw = crypto::open(device_key, &device_slot_aad(id), &wrapped)
            .map_err(|_| Error::WrongPassword)?;
        let key = crypto::key_from_bytes(&raw)?;
        Self::finish_open(path, lock, parsed, key)
    }

    // ----- attachments -----

    /// Attach a small file to an entry (not saved until [`Vault::save`]). Returns its id.
    pub fn add_attachment(&mut self, entry_id: &str, name: &str, bytes: &[u8]) -> Result<String> {
        if bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err(Error::Invalid(format!(
                "attachments are limited to {} KiB",
                MAX_ATTACHMENT_BYTES / 1024
            )));
        }
        let total: u64 = self.entries.iter().flat_map(|e| &e.attachments).map(|a| a.size).sum();
        if total + bytes.len() as u64 > MAX_TOTAL_ATTACHMENT_BYTES {
            return Err(Error::Invalid("the vault's attachment space (32 MiB) is full".into()));
        }
        let name = std::path::Path::new(name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment")
            .to_owned();
        let idx = self.index_of(entry_id)?;
        let att_id = new_id()?;
        let data = crypto::seal(
            &self.key,
            &field_aad(entry_id, &format!("attachment/{att_id}")),
            bytes,
        )?;
        let e = &mut self.entries[idx];
        e.attachments.push(Attachment { id: att_id.clone(), name, size: bytes.len() as u64, data });
        e.updated = now();
        Ok(att_id)
    }

    /// Find an attachment by id prefix or exact name.
    pub fn find_attachment<'a>(&self, entry: &'a Entry, query: &str) -> Result<&'a Attachment> {
        let hits: Vec<&Attachment> = entry
            .attachments
            .iter()
            .filter(|a| a.name == query || (query.len() >= 4 && a.id.starts_with(query)))
            .collect();
        match hits.len() {
            1 => Ok(hits[0]),
            0 => Err(Error::NoMatch(query.to_owned())),
            _ => Err(Error::Ambiguous {
                query: query.to_owned(),
                candidates: hits.iter().map(|a| format!("{}  {}", &a.id[..8], a.name)).collect(),
            }),
        }
    }

    /// Decrypt an attachment.
    pub fn read_attachment(&self, entry: &Entry, attachment: &Attachment) -> Result<Zeroizing<Vec<u8>>> {
        crypto::open(
            &self.key,
            &field_aad(&entry.id, &format!("attachment/{}", attachment.id)),
            &attachment.data,
        )
        .map_err(|_| Error::Corrupt(format!("attachment {} failed authentication", attachment.name)))
    }

    /// Remove an attachment (not saved until [`Vault::save`]).
    pub fn remove_attachment(&mut self, entry_id: &str, attachment_id: &str) -> Result<()> {
        let idx = self.index_of(entry_id)?;
        let e = &mut self.entries[idx];
        let before = e.attachments.len();
        e.attachments.retain(|a| a.id != attachment_id);
        if e.attachments.len() == before {
            return Err(Error::UnknownId(attachment_id.to_owned()));
        }
        e.updated = now();
        Ok(())
    }

    // ----- autofill -----

    /// Logins that may be filled on `page_url`, best match first. Lookalike domains and
    /// http pages for https logins never match.
    pub fn logins_for_url(&self, page_url: &str) -> Vec<(&Entry, Match)> {
        let Some(page) = Site::parse(page_url) else {
            return Vec::new();
        };
        let mut hits: Vec<(&Entry, Match)> = self
            .entries
            .iter()
            .filter(|e| e.kind == EntryKind::Login)
            .filter_map(|e| {
                let saved = Site::parse(e.url.as_deref()?)?;
                page.matches(&saved).map(|m| (e, m))
            })
            .collect();
        hits.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.title.to_lowercase().cmp(&b.0.title.to_lowercase())));
        hits
    }

    // ----- import -----

    /// Add imported logins, skipping exact duplicates and handling conflicts by `policy`
    /// (not saved until [`Vault::save`]).
    pub fn import(&mut self, logins: Vec<ImportedLogin>, policy: ConflictPolicy) -> Result<ImportReport> {
        let mut report = ImportReport::default();
        let key_of = |url: Option<&str>, user: Option<&str>| -> String {
            let site = url
                .and_then(Site::parse)
                .map(|s| s.host)
                .unwrap_or_else(|| url.unwrap_or("").to_lowercase());
            format!("{site}\u{0}{}", user.unwrap_or("").to_lowercase())
        };
        for login in logins {
            if login.password.is_empty() {
                report.empty += 1;
                continue;
            }
            let k = key_of(login.url.as_deref(), login.username.as_deref());
            let existing: Vec<String> = self
                .entries
                .iter()
                .filter(|e| e.kind == EntryKind::Login && key_of(e.url.as_deref(), e.username.as_deref()) == k)
                .map(|e| e.id.clone())
                .collect();
            let mut same = None;
            for id in &existing {
                let e = &self.entries[self.index_of(id)?];
                if self.reveal_secret(e)?.as_deref().map(|s| s.as_str()) == Some(login.password.as_str()) {
                    same = Some(id.clone());
                    break;
                }
            }
            if same.is_some() {
                report.duplicates += 1;
                continue;
            }
            if let Some(first) = existing.first() {
                let label = {
                    let e = &self.entries[self.index_of(first)?];
                    match &e.username {
                        Some(u) => format!("{} ({u})", e.title),
                        None => e.title.clone(),
                    }
                };
                match policy {
                    ConflictPolicy::Skip => {
                        report.conflicts.push(label);
                        continue;
                    }
                    ConflictPolicy::Replace => {
                        self.update(
                            first,
                            EntryUpdate { secret: Some(Some(login.password)), ..Default::default() },
                        )?;
                        report.replaced += 1;
                        continue;
                    }
                    ConflictPolicy::KeepBoth => {
                        report.conflicts.push(label);
                        self.add(NewEntry {
                            kind: EntryKind::Login,
                            title: format!("{} (imported)", login.title),
                            url: login.url,
                            username: login.username,
                            secret: Some(login.password),
                            notes: login.notes,
                            ..Default::default()
                        })?;
                        report.added += 1;
                        continue;
                    }
                }
            }
            self.add(NewEntry {
                kind: EntryKind::Login,
                title: login.title,
                url: login.url,
                username: login.username,
                secret: Some(login.password),
                notes: login.notes,
                ..Default::default()
            })?;
            report.added += 1;
        }
        Ok(report)
    }

    /// What [`Vault::import`] would do with these logins, without changing the vault.
    pub fn preview_import(&self, logins: &[ImportedLogin], policy: ConflictPolicy) -> Result<ImportReport> {
        let mut report = ImportReport::default();
        let key_of = |url: Option<&str>, user: Option<&str>| -> String {
            let site = url
                .and_then(Site::parse)
                .map(|s| s.host)
                .unwrap_or_else(|| url.unwrap_or("").to_lowercase());
            format!("{site}\u{0}{}", user.unwrap_or("").to_lowercase())
        };
        // (key, password, label) for every login: the vault's, then rows "added" so far.
        let mut known: Vec<(String, Zeroizing<String>, String)> = Vec::new();
        for e in self.entries.iter().filter(|e| e.kind == EntryKind::Login) {
            let label = match &e.username {
                Some(u) => format!("{} ({u})", e.title),
                None => e.title.clone(),
            };
            let pw = self.reveal_secret(e)?.unwrap_or_default();
            known.push((key_of(e.url.as_deref(), e.username.as_deref()), pw, label));
        }
        for login in logins {
            if login.password.is_empty() {
                report.empty += 1;
                continue;
            }
            let k = key_of(login.url.as_deref(), login.username.as_deref());
            let same_key: Vec<usize> = (0..known.len()).filter(|&i| known[i].0 == k).collect();
            if same_key.iter().any(|&i| known[i].1.as_str() == login.password.as_str()) {
                report.duplicates += 1;
                continue;
            }
            let label = match &login.username {
                Some(u) => format!("{} ({u})", login.title),
                None => login.title.clone(),
            };
            match (same_key.first(), policy) {
                (Some(&i), ConflictPolicy::Skip) => report.conflicts.push(known[i].2.clone()),
                (Some(&i), ConflictPolicy::Replace) => {
                    known[i].1 = login.password.clone();
                    report.replaced += 1;
                }
                (Some(&i), ConflictPolicy::KeepBoth) => {
                    report.conflicts.push(known[i].2.clone());
                    known.push((k, login.password.clone(), label));
                    report.added += 1;
                }
                (None, _) => {
                    known.push((k, login.password.clone(), label));
                    report.added += 1;
                }
            }
        }
        Ok(report)
    }

    // ----- paired browser extensions -----

    /// Browser extensions paired with this vault.
    pub fn browser_clients(&self) -> &[BrowserClient] {
        &self.browsers
    }

    /// Add or replace a paired browser extension (not saved until [`Vault::save`]).
    pub fn add_browser_client(&mut self, client: BrowserClient) {
        self.browsers.retain(|c| c.id != client.id);
        self.browsers.push(client);
    }

    /// Forget a paired browser extension (not saved until [`Vault::save`]).
    pub fn remove_browser_client(&mut self, id: &str) -> bool {
        let before = self.browsers.len();
        self.browsers.retain(|c| c.id != id);
        self.browsers.len() != before
    }
}
