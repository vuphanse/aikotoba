//! Key derivation and authenticated encryption.
//!
//! - Master password to key: Argon2id (RFC 9106), parameters stored per key slot.
//! - Encryption: XChaCha20-Poly1305 with a fresh random 192-bit nonce per message.
//! - Every key and plaintext buffer is wrapped in [`Zeroizing`] so it is wiped on drop.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;

/// A 256-bit key that is wiped from memory when dropped.
pub type Key = Zeroizing<[u8; KEY_LEN]>;

/// A key on its own heap allocation that is kept out of swap (`mlock`) where the OS allows
/// it, and wiped and unlocked when dropped. Used for the vault key, which lives as long as
/// the vault is open.
pub struct LockedKey(Box<Zeroizing<[u8; KEY_LEN]>>);

impl LockedKey {
    pub fn new(bytes: &[u8; KEY_LEN]) -> Self {
        let mut b = Box::new(Zeroizing::new([0u8; KEY_LEN]));
        #[cfg(unix)]
        // SAFETY: the pointer and length describe the boxed array, which stays at this
        // address until Drop unlocks it. A failure (limits) only means it may be swapped.
        unsafe {
            libc::mlock(b.as_ptr() as *const libc::c_void, KEY_LEN);
        }
        b.copy_from_slice(bytes);
        LockedKey(b)
    }
}

impl std::ops::Deref for LockedKey {
    type Target = Key;
    fn deref(&self) -> &Key {
        &self.0
    }
}

impl Drop for LockedKey {
    fn drop(&mut self) {
        // Zeroizing wipes the bytes when the box is freed; unlock the page first.
        use zeroize::Zeroize;
        self.0.zeroize();
        #[cfg(unix)]
        // SAFETY: same region as in `new`.
        unsafe {
            libc::munlock(self.0.as_ptr() as *const libc::c_void, KEY_LEN);
        }
    }
}

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Number of passes.
    pub iterations: u32,
    /// Lanes.
    pub parallelism: u32,
}

impl KdfParams {
    /// The default for new vaults: 256 MiB, 3 passes, 4 lanes.
    pub const DEFAULT: Self = Self {
        memory_kib: 256 * 1024,
        iterations: 3,
        parallelism: 4,
    };

    /// OWASP's minimum for Argon2id (19 MiB, 2 passes, 1 lane). The CLI refuses anything weaker.
    /// The largest settings aikotoba will run: 4 GiB, 32 passes, 64 lanes.
    pub const MAXIMUM: Self = Self { memory_kib: 4 * 1024 * 1024, iterations: 32, parallelism: 64 };

    /// Whether these settings are small enough to run (see [`KdfParams::MAXIMUM`]).
    pub fn within_limits(&self) -> bool {
        self.memory_kib <= Self::MAXIMUM.memory_kib
            && (1..=Self::MAXIMUM.iterations).contains(&self.iterations)
            && (1..=Self::MAXIMUM.parallelism).contains(&self.parallelism)
    }

    pub const OWASP_MINIMUM: Self = Self {
        memory_kib: 19 * 1024,
        iterations: 2,
        parallelism: 1,
    };

    /// True when every parameter is at least the OWASP minimum.
    pub fn meets_minimum(&self) -> bool {
        self.memory_kib >= Self::OWASP_MINIMUM.memory_kib
            && self.iterations >= Self::OWASP_MINIMUM.iterations
            && self.parallelism >= Self::OWASP_MINIMUM.parallelism
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Fill an array from the operating system's random source.
pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| Error::Random(e.to_string()))?;
    Ok(buf)
}

/// A fresh random 256-bit key.
pub fn random_key() -> Result<Key> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(key.as_mut()).map_err(|e| Error::Random(e.to_string()))?;
    Ok(key)
}

/// Derive a 256-bit key from a password with Argon2id.
pub fn derive_key(password: &[u8], salt: &[u8; SALT_LEN], kdf: &KdfParams) -> Result<Key> {
    // The settings come from the file header, which is only authenticated after this key is
    // derived; refuse values that would hang or exhaust memory before we can tell.
    if !kdf.within_limits() {
        return Err(Error::Corrupt("the key derivation settings are out of range".into()));
    }
    let params = Params::new(
        kdf.memory_kib,
        kdf.iterations,
        kdf.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| Error::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|e| Error::Kdf(e.to_string()))?;
    Ok(out)
}

/// A nonce and an XChaCha20-Poly1305 ciphertext (with its 16-byte tag appended).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// Encrypt and authenticate `plaintext`, binding it to `aad`.
pub fn seal(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Sealed> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Encrypt)?;
    let nonce = random_array::<NONCE_LEN>()?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Encrypt)?;
    Ok(Sealed { nonce, ciphertext })
}

/// Decrypt `sealed`, failing if the key, the AAD or any byte of the ciphertext is wrong.
pub fn open(key: &[u8; KEY_LEN], aad: &[u8], sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Decrypt)?;
    cipher
        .decrypt(
            &XNonce::from(sealed.nonce),
            Payload {
                msg: &sealed.ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

/// Copy 32 decrypted bytes into a [`Key`].
pub(crate) fn key_from_bytes(bytes: &[u8]) -> Result<Key> {
    if bytes.len() != KEY_LEN {
        return Err(Error::Corrupt("wrapped key has the wrong length".into()));
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(bytes);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    #[test]
    fn seal_then_open_round_trips() {
        let key = random_key().unwrap();
        let sealed = seal(&key, b"ctx", b"hunter2").unwrap();
        assert_ne!(sealed.ciphertext, b"hunter2");
        assert_eq!(&open(&key, b"ctx", &sealed).unwrap()[..], b"hunter2");
    }

    #[test]
    fn open_rejects_wrong_key_wrong_aad_and_tampering() {
        let key = random_key().unwrap();
        let other = random_key().unwrap();
        let sealed = seal(&key, b"ctx", b"secret").unwrap();
        assert!(open(&other, b"ctx", &sealed).is_err());
        assert!(open(&key, b"other ctx", &sealed).is_err());
        let mut tampered = sealed.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(open(&key, b"ctx", &tampered).is_err());
        let mut tampered_nonce = sealed;
        tampered_nonce.nonce[0] ^= 1;
        assert!(open(&key, b"ctx", &tampered_nonce).is_err());
    }

    #[test]
    fn nonces_are_fresh() {
        let key = random_key().unwrap();
        let a = seal(&key, b"", b"same").unwrap();
        let b = seal(&key, b"", b"same").unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn derive_key_refuses_settings_from_a_tampered_header() {
        let salt = [7u8; SALT_LEN];
        for kdf in [
            KdfParams { memory_kib: 64, iterations: 200_000, parallelism: 1 },
            KdfParams { memory_kib: u32::MAX, iterations: 1, parallelism: 1 },
            KdfParams { memory_kib: 64, iterations: 1, parallelism: 0 },
            KdfParams { memory_kib: 64, iterations: 0, parallelism: 1 },
        ] {
            assert!(matches!(derive_key(b"pw", &salt, &kdf), Err(Error::Corrupt(_))), "{kdf:?}");
        }
        assert!(KdfParams::DEFAULT.within_limits());
    }

    #[test]
    fn derive_key_is_deterministic_and_salted() {
        let salt = [7u8; SALT_LEN];
        let k1 = derive_key(b"pw", &salt, &FAST).unwrap();
        let k2 = derive_key(b"pw", &salt, &FAST).unwrap();
        let k3 = derive_key(b"pw", &[8u8; SALT_LEN], &FAST).unwrap();
        let k4 = derive_key(b"pw2", &salt, &FAST).unwrap();
        assert_eq!(*k1, *k2);
        assert_ne!(*k1, *k3);
        assert_ne!(*k1, *k4);
    }

    #[test]
    fn minimum_check() {
        assert!(KdfParams::DEFAULT.meets_minimum());
        assert!(KdfParams::OWASP_MINIMUM.meets_minimum());
        assert!(!FAST.meets_minimum());
    }
}
