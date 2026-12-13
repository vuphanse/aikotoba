//! Keys this device keeps for Touch ID unlock. On a Mac the key lives in the login Keychain
//! and the agent asks for Touch ID (LocalAuthentication) before reading it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

pub type DeviceKey = Zeroizing<[u8; 32]>;

pub trait DeviceKeys: Send {
    /// Whether this device can do biometric unlock at all.
    fn available(&self) -> bool;
    fn store(&mut self, slot_id: &str, key: &[u8; 32]) -> Result<(), String>;
    /// Ask the user to confirm (Touch ID), then return the key. `reason` is shown in the prompt.
    fn load(&mut self, slot_id: &str, reason: &str) -> Result<DeviceKey, String>;
    fn delete(&mut self, slot_id: &str);
}

/// No biometric hardware: Touch ID is never offered.
pub struct NoDeviceKeys;

impl DeviceKeys for NoDeviceKeys {
    fn available(&self) -> bool {
        false
    }
    fn store(&mut self, _: &str, _: &[u8; 32]) -> Result<(), String> {
        Err("Touch ID is not available on this computer".into())
    }
    fn load(&mut self, _: &str, _: &str) -> Result<DeviceKey, String> {
        Err("Touch ID is not available on this computer".into())
    }
    fn delete(&mut self, _: &str) {}
}

/// Keys in memory, for tests. `approve` decides what the fake Touch ID prompt answers.
#[derive(Clone)]
pub struct MemoryDeviceKeys {
    pub keys: Arc<Mutex<HashMap<String, [u8; 32]>>>,
    pub approve: Arc<Mutex<bool>>,
}

impl Default for MemoryDeviceKeys {
    fn default() -> Self {
        MemoryDeviceKeys { keys: Default::default(), approve: Arc::new(Mutex::new(true)) }
    }
}

impl DeviceKeys for MemoryDeviceKeys {
    fn available(&self) -> bool {
        true
    }
    fn store(&mut self, slot_id: &str, key: &[u8; 32]) -> Result<(), String> {
        self.keys.lock().map_err(|e| e.to_string())?.insert(slot_id.to_owned(), *key);
        Ok(())
    }
    fn load(&mut self, slot_id: &str, _reason: &str) -> Result<DeviceKey, String> {
        if !*self.approve.lock().map_err(|e| e.to_string())? {
            return Err("Touch ID was cancelled".into());
        }
        self.keys
            .lock()
            .map_err(|e| e.to_string())?
            .get(slot_id)
            .map(|k| Zeroizing::new(*k))
            .ok_or_else(|| "no key for this vault on this device".into())
    }
    fn delete(&mut self, slot_id: &str) {
        if let Ok(mut k) = self.keys.lock() {
            k.remove(slot_id);
        }
    }
}

/// The device keys for this build: the Keychain and Touch ID on macOS, none elsewhere.
pub fn system() -> Box<dyn DeviceKeys> {
    #[cfg(target_os = "macos")]
    {
        Box::new(crate::touchid::KeychainTouchId::new())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Box::new(NoDeviceKeys)
    }
}
