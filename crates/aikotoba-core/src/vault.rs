//! An unlocked vault: key slots, entries, and saving back to disk.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bip39::Mnemonic;
use zeroize::Zeroizing;

use crate::crypto::{self, KdfParams, Key, Sealed, KEY_LEN};
use crate::error::{Error, Result};
use crate::format::{self, Header, KeySlot, SLOT_PASSWORD_AAD, SLOT_RECOVERY_AAD};
use crate::model::{Entry, EntryUpdate, NewEntry, Payload, SCHEMA_VERSION};
use crate::store::{self, VaultLock};

/// How many previous versions of the vault file to keep in `backups/`.
pub const BACKUPS_TO_KEEP: usize = 20;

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
    key: Key,
    header: Header,
    entries: Vec<Entry>,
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
            key: vault_key,
            header,
            entries: Vec::new(),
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
            key,
            header: parsed.header,
            entries: payload.entries,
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
        let e = &mut self.entries[idx];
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
}
