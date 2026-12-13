//! SSH keys kept in the vault, and an SSH agent (`SSH_AUTH_SOCK`) that signs with them while
//! the vault is unlocked. Private keys never leave the agent. Ed25519 and ECDSA (P-256,
//! P-384) keys are supported.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

use aikotoba_core::{EntryKind, Vault};
use signature::Signer;
use ssh_key::encoding::Encode;
use ssh_key::{HashAlg, PrivateKey};
use zeroize::Zeroizing;

use crate::protocol::SshKeyInfo;
use crate::service::Service;

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
const MAX_MESSAGE: usize = 256 * 1024;

fn parse_private(pem: &str) -> Result<PrivateKey, String> {
    let key = PrivateKey::from_openssh(pem.trim())
        .map_err(|_| "this is not an OpenSSH private key (it should start with -----BEGIN OPENSSH PRIVATE KEY-----)".to_string())?;
    if key.is_encrypted() {
        return Err("this key is protected by a passphrase; decrypt it first".into());
    }
    match key.algorithm() {
        ssh_key::Algorithm::Ed25519 | ssh_key::Algorithm::Ecdsa { .. } => Ok(key),
        other => Err(format!("{} keys are not supported yet; use Ed25519 or ECDSA", other.as_str())),
    }
}

/// Decrypt a passphrase-protected key so it can be stored (the vault encrypts it instead).
pub fn decrypt_private(pem: &str, passphrase: &str) -> Result<Zeroizing<String>, String> {
    let key = PrivateKey::from_openssh(pem.trim()).map_err(|_| "this is not an OpenSSH private key".to_string())?;
    let key = if key.is_encrypted() {
        key.decrypt(passphrase).map_err(|_| "wrong passphrase for this key".to_string())?
    } else {
        key
    };
    key.to_openssh(ssh_key::LineEnding::LF).map_err(|e| e.to_string())
}

pub fn is_encrypted(pem: &str) -> bool {
    PrivateKey::from_openssh(pem.trim()).map(|k| k.is_encrypted()).unwrap_or(false)
}

/// The OpenSSH public key line for a private key.
pub fn public_key_of(pem: &str) -> Result<String, String> {
    parse_private(pem)?.public_key().to_openssh().map_err(|e| e.to_string())
}

fn fingerprint_of(public: &str) -> String {
    ssh_key::PublicKey::from_openssh(public)
        .map(|k| k.fingerprint(HashAlg::Sha256).to_string())
        .unwrap_or_default()
}

/// SSH keys in the vault.
pub fn list_keys(vault: &Vault) -> Vec<SshKeyInfo> {
    vault
        .entries()
        .iter()
        .filter(|e| e.kind == EntryKind::SshKey)
        .filter_map(|e| {
            let public = e.public_key.clone()?;
            Some(SshKeyInfo { id: e.id.clone(), title: e.title.clone(), fingerprint: fingerprint_of(&public), public_key: public })
        })
        .collect()
}

// ---------- wire format ----------

fn read_u32(buf: &[u8], at: &mut usize) -> Option<u32> {
    let b = buf.get(*at..*at + 4)?;
    *at += 4;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_string<'a>(buf: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
    let n = read_u32(buf, at)? as usize;
    let s = buf.get(*at..at.checked_add(n)?)?;
    *at += n;
    Some(s)
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// Answer one agent message (without its length prefix).
pub fn answer(service: &Arc<Mutex<Service>>, msg: &[u8]) -> Vec<u8> {
    let failure = vec![SSH_AGENT_FAILURE];
    let Some((&kind, body)) = msg.split_first() else { return failure };
    // Signing does not count as use: a forwarded agent (ssh -A) must not keep the vault
    // unlocked forever, so the vault still locks after the idle timeout.
    let Ok(service) = service.lock() else { return failure };
    let Some(vault) = service.vault() else {
        // Locked: no identities, so ssh falls back to other keys or asks to unlock.
        return if kind == SSH_AGENTC_REQUEST_IDENTITIES { vec![SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0] } else { failure };
    };
    match kind {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            let mut keys = Vec::new();
            for e in vault.entries().iter().filter(|e| e.kind == EntryKind::SshKey) {
                let Some(p) = e.public_key.as_deref().and_then(|p| ssh_key::PublicKey::from_openssh(p).ok()) else { continue };
                if let Ok(blob) = p.to_bytes() {
                    keys.push((blob, e.title.clone()));
                }
            }
            let mut out = vec![SSH_AGENT_IDENTITIES_ANSWER];
            out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
            for (blob, title) in keys {
                put_string(&mut out, &blob);
                put_string(&mut out, title.as_bytes());
            }
            out
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let mut at = 0;
            let (Some(blob), Some(data)) = (read_string(body, &mut at), read_string(body, &mut at)) else { return failure };
            for e in vault.entries().iter().filter(|e| e.kind == EntryKind::SshKey) {
                let matches = e
                    .public_key
                    .as_deref()
                    .and_then(|p| ssh_key::PublicKey::from_openssh(p).ok())
                    .and_then(|p| p.to_bytes().ok())
                    .is_some_and(|b| b == blob);
                if !matches {
                    continue;
                }
                let Ok(Some(pem)) = vault.reveal_secret(e) else { return failure };
                let Ok(key) = parse_private(&pem) else { return failure };
                let Ok(sig) = key.try_sign(data) else { return failure };
                let Ok(sig_bytes) = sig.encode_vec() else { return failure };
                let mut out = vec![SSH_AGENT_SIGN_RESPONSE];
                put_string(&mut out, &sig_bytes);
                return out;
            }
            failure
        }
        _ => failure,
    }
}

/// Serve one SSH client connection until it closes.
pub fn serve_connection(service: Arc<Mutex<Service>>, mut stream: UnixStream) -> io::Result<()> {
    loop {
        let mut len = [0u8; 4];
        match stream.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let n = u32::from_be_bytes(len) as usize;
        if n == 0 || n > MAX_MESSAGE {
            return Ok(());
        }
        let mut msg = vec![0u8; n];
        stream.read_exact(&mut msg)?;
        let reply = answer(&service, &msg);
        stream.write_all(&(reply.len() as u32).to_be_bytes())?;
        stream.write_all(&reply)?;
    }
}
