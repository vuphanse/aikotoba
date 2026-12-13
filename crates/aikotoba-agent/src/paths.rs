//! Where the vault, the agent socket and the settings live.

use std::path::{Path, PathBuf};

/// `~/Library/Application Support/aikotoba/vault.aiko` on a Mac.
pub fn default_vault() -> Option<PathBuf> {
    Some(dirs::data_dir()?.join("aikotoba").join("vault.aiko"))
}

/// Extension ids, besides the built-in one, that `aiko browser install-host --extension-id`
/// allowed: `~/Library/Application Support/aikotoba/extension-ids`, one per line.
pub fn extra_extension_ids_file() -> Option<PathBuf> {
    Some(dirs::data_dir()?.join("aikotoba").join("extension-ids"))
}

/// The id of the aikotoba extension in this repository (fixed by its manifest key).
pub const EXTENSION_ID: &str = include_str!("../../../extension/EXTENSION_ID");

/// Whether `origin` is `chrome-extension://<id>/` for the built-in id or an allowed one.
pub fn extension_origin_allowed(origin: &str) -> bool {
    let Some(id) = origin.strip_prefix("chrome-extension://").and_then(|r| r.strip_suffix('/')) else {
        return false;
    };
    if id.len() != 32 || !id.chars().all(|c| ('a'..='p').contains(&c)) {
        return false;
    }
    if id == EXTENSION_ID.trim() {
        return true;
    }
    extra_extension_ids_file()
        .and_then(|f| std::fs::read_to_string(f).ok())
        .is_some_and(|text| text.lines().any(|l| l.trim() == id))
}

fn sibling(vault: &Path, name: &str) -> PathBuf {
    vault.parent().map(|p| p.join(name)).unwrap_or_else(|| PathBuf::from(name))
}

/// The agent's socket for a vault: `agent.sock` next to it, or `$AIKOTOBA_SOCKET`.
pub fn socket_for(vault: &Path) -> PathBuf {
    match std::env::var_os("AIKOTOBA_SOCKET") {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => sibling(vault, "agent.sock"),
    }
}

/// The SSH agent socket for a vault: `ssh-agent.sock` next to it.
pub fn ssh_socket_for(vault: &Path) -> PathBuf {
    sibling(vault, "ssh-agent.sock")
}

pub fn settings_for(vault: &Path) -> PathBuf {
    sibling(vault, "settings.json")
}

pub fn state_for(vault: &Path) -> PathBuf {
    sibling(vault, "state.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_aikotoba_extension_origin_is_allowed() {
        let id = EXTENSION_ID.trim();
        assert!(extension_origin_allowed(&format!("chrome-extension://{id}/")));
        assert!(!extension_origin_allowed(&format!("chrome-extension://{id}")));
        assert!(!extension_origin_allowed("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"));
        assert!(!extension_origin_allowed("chrome-extension://../"));
        assert!(!extension_origin_allowed(""));
        assert!(!extension_origin_allowed(&format!("https://{id}/")));
    }
}
