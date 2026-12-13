//! On-disk layout of a vault file (format version 1).
//!
//! ```text
//! magic "AIKOTOBA" (8 bytes) | version u16 LE | header length u32 LE | header (CBOR)
//!   | body nonce (24 bytes) | body ciphertext + Poly1305 tag (rest of file)
//! ```
//!
//! The header holds the key slots: the random vault key wrapped once per way of unlocking
//! (master password, recovery phrase). The body is the vault payload sealed with the vault
//! key, and everything before it (magic, version, header) is its associated data, so editing
//! a single header byte makes the body fail to decrypt.

use serde::{Deserialize, Serialize};

use crate::crypto::{KdfParams, Sealed, NONCE_LEN, SALT_LEN};
use crate::error::{Error, Result};

pub const MAGIC: &[u8; 8] = b"AIKOTOBA";
pub const FORMAT_VERSION: u16 = 1;
const MAX_HEADER_LEN: usize = 1 << 20;
const PREFIX_LEN: usize = 8 + 2 + 4;
const TAG_LEN: usize = 16;

/// One way of unlocking the vault: the vault key, sealed under a key-encryption key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KeySlot {
    /// Key-encryption key = Argon2id(master password, salt, kdf).
    Password {
        salt: [u8; SALT_LEN],
        kdf: KdfParams,
        wrapped: Sealed,
    },
    /// Key-encryption key = the 256-bit entropy behind the 24-word recovery phrase.
    Recovery { wrapped: Sealed },
    /// Key-encryption key = a random 256-bit key kept by this device (on a Mac, in the
    /// Keychain behind Touch ID). `id` names the device's key.
    Device { id: String, wrapped: Sealed },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub slots: Vec<KeySlot>,
}

/// AAD used when wrapping the vault key in each kind of slot.
pub const SLOT_PASSWORD_AAD: &[u8] = b"aikotoba/v1/slot/password";
pub const SLOT_RECOVERY_AAD: &[u8] = b"aikotoba/v1/slot/recovery";

/// AAD for a device slot, bound to the slot's id.
pub fn device_slot_aad(id: &str) -> Vec<u8> {
    format!("aikotoba/v1/slot/device/{id}").into_bytes()
}

/// Serialize the magic, version and header. These bytes are also the body's AAD.
pub fn encode_prefix(header: &Header) -> Result<Vec<u8>> {
    let mut header_bytes = Vec::new();
    ciborium::into_writer(header, &mut header_bytes)
        .map_err(|e| Error::Corrupt(format!("cannot encode header: {e}")))?;
    let len =
        u32::try_from(header_bytes.len()).map_err(|_| Error::Corrupt("header too large".into()))?;
    let mut out = Vec::with_capacity(PREFIX_LEN + header_bytes.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&header_bytes);
    Ok(out)
}

/// Append the sealed body to an encoded prefix. The body is stored as raw bytes (nonce, then
/// ciphertext), not CBOR, so every byte after the header is covered by the AEAD tag and no
/// decoder leniency can let a changed byte through.
pub fn assemble(prefix: &[u8], body: &Sealed) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(prefix.len() + NONCE_LEN + body.ciphertext.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(&body.nonce);
    out.extend_from_slice(&body.ciphertext);
    Ok(out)
}

/// A parsed but still encrypted vault file.
pub struct ParsedFile {
    pub header: Header,
    /// Magic + version + header bytes exactly as stored: the body's AAD.
    pub prefix: Vec<u8>,
    pub body: Sealed,
}

/// Split a vault file into its header and sealed body, checking the framing.
pub fn parse(bytes: &[u8]) -> Result<ParsedFile> {
    if bytes.len() < PREFIX_LEN || &bytes[..8] != MAGIC {
        return Err(Error::Corrupt("missing aikotoba file signature".into()));
    }
    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    if version != FORMAT_VERSION {
        return Err(Error::UnsupportedVersion(version));
    }
    let header_len = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    if header_len > MAX_HEADER_LEN || bytes.len() < PREFIX_LEN + header_len {
        return Err(Error::Corrupt("header length is out of range".into()));
    }
    let header_end = PREFIX_LEN + header_len;
    let header: Header = ciborium::from_reader(&bytes[PREFIX_LEN..header_end])
        .map_err(|e| Error::Corrupt(format!("cannot read header: {e}")))?;
    let rest = &bytes[header_end..];
    if rest.len() < NONCE_LEN + TAG_LEN {
        return Err(Error::Corrupt("vault body is truncated".into()));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&rest[..NONCE_LEN]);
    let body = Sealed {
        nonce,
        ciphertext: rest[NONCE_LEN..].to_vec(),
    };
    Ok(ParsedFile {
        header,
        prefix: bytes[..header_end].to_vec(),
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (Header, Sealed) {
        let sealed = Sealed {
            nonce: [1; 24],
            ciphertext: vec![2; 48],
        };
        let header = Header {
            slots: vec![
                KeySlot::Password {
                    salt: [3; 16],
                    kdf: KdfParams::DEFAULT,
                    wrapped: sealed.clone(),
                },
                KeySlot::Recovery {
                    wrapped: sealed.clone(),
                },
            ],
        };
        (header, sealed)
    }

    #[test]
    fn encode_parse_round_trip() {
        let (header, body) = sample();
        let prefix = encode_prefix(&header).unwrap();
        let bytes = assemble(&prefix, &body).unwrap();
        let parsed = parse(&bytes).unwrap();
        assert_eq!(parsed.header, header);
        assert_eq!(parsed.body, body);
        assert_eq!(parsed.prefix, prefix);
    }

    #[test]
    fn rejects_foreign_and_future_files() {
        assert!(matches!(
            parse(b"hello world, not a vault"),
            Err(Error::Corrupt(_))
        ));
        let (header, body) = sample();
        let mut bytes = assemble(&encode_prefix(&header).unwrap(), &body).unwrap();
        bytes[8] = 9;
        assert!(matches!(parse(&bytes), Err(Error::UnsupportedVersion(9))));
    }

    #[test]
    fn rejects_truncated_files() {
        let (header, body) = sample();
        let prefix = encode_prefix(&header).unwrap();
        let bytes = assemble(&prefix, &body).unwrap();
        // Shorter than nonce + tag after the header: rejected by framing. Anything longer is
        // left to the AEAD tag check (see the vault tests).
        for cut in [0, 5, 14, 30, prefix.len() + NONCE_LEN + TAG_LEN - 1] {
            assert!(parse(&bytes[..cut]).is_err(), "cut at {cut} should fail");
        }
    }
}
