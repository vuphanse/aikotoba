use std::path::PathBuf;

/// Everything that can go wrong in the core library.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("wrong master password")]
    WrongPassword,
    #[error("that recovery phrase does not unlock this vault")]
    WrongRecoveryPhrase,
    #[error("invalid recovery phrase: {0}")]
    InvalidRecoveryPhrase(String),
    #[error("not an aikotoba vault, or the file is damaged: {0}")]
    Corrupt(String),
    #[error("vault format version {0} is newer than this version of aikotoba supports")]
    UnsupportedVersion(u16),
    #[error("a vault already exists at {}", .0.display())]
    AlreadyExists(PathBuf),
    #[error("no vault at {}; run `aiko init` first", .0.display())]
    VaultNotFound(PathBuf),
    #[error("the vault is open in another aikotoba process")]
    InUse,
    #[error("no entry matches \"{0}\"")]
    NoMatch(String),
    #[error("\"{query}\" matches several entries; use more of the title or the entry id:\n{}", .candidates.join("\n"))]
    Ambiguous {
        query: String,
        candidates: Vec<String>,
    },
    #[error("no entry with id {0}")]
    UnknownId(String),
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed")]
    Decrypt,
    #[error("the system random number generator failed: {0}")]
    Random(String),
    #[error("invalid password generator options: {0}")]
    Generator(String),
    /// Bad input from the caller (a file to import, a size limit, an option).
    #[error("{0}")]
    Invalid(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
