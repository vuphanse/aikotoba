//! Touch ID unlock on macOS.
//!
//! The device key is a random 256-bit key stored as a generic password in the login
//! Keychain (service "aikotoba.touchid", account = the vault's device-slot id). Before
//! reading it, the agent asks LocalAuthentication for a biometric check, so a Touch ID
//! prompt appears on every unlock. The key only opens the vault's device slot; the master
//! password is still needed after a restart and every 14 days (enforced by the service).
//!
//! This works for an unsigned or ad-hoc-signed build. A build signed with an Apple
//! Developer ID could instead keep the key in the data-protection Keychain with a
//! biometry-bound access control, which ties the key itself to Touch ID.

use std::sync::mpsc;
use std::time::Duration;

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};
use security_framework::passwords;
use zeroize::Zeroizing;

use crate::device::{DeviceKey, DeviceKeys};

const SERVICE: &str = "aikotoba.touchid";

pub struct KeychainTouchId;

impl KeychainTouchId {
    pub fn new() -> Self {
        KeychainTouchId
    }
}

impl Default for KeychainTouchId {
    fn default() -> Self {
        Self::new()
    }
}

/// Ask for Touch ID. Blocks until the user answers (or two minutes pass).
fn ask_touch_id(reason: &str) -> Result<(), String> {
    // SAFETY: plain Objective-C calls on objects we own; the reply block is Send-safe because
    // it only sends on a channel.
    unsafe {
        let ctx = LAContext::new();
        ctx.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
            .map_err(|e| format!("Touch ID is not available: {}", e.localizedDescription()))?;
        let (tx, rx) = mpsc::channel::<Result<(), String>>();
        let block = RcBlock::new(move |ok: Bool, err: *mut NSError| {
            let result = if ok.as_bool() {
                Ok(())
            } else if let Some(e) = err.as_ref() {
                Err(e.localizedDescription().to_string())
            } else {
                Err("Touch ID failed".to_string())
            };
            let _ = tx.send(result);
        });
        let reason = NSString::from_str(reason);
        ctx.evaluatePolicy_localizedReason_reply(
            LAPolicy::DeviceOwnerAuthenticationWithBiometrics,
            &reason,
            &block,
        );
        // Keep ctx alive until the reply arrives.
        let answer = rx
            .recv_timeout(Duration::from_secs(120))
            .unwrap_or_else(|_| Err("Touch ID timed out".to_string()));
        drop(ctx);
        answer
    }
}

impl DeviceKeys for KeychainTouchId {
    fn available(&self) -> bool {
        // SAFETY: see ask_touch_id.
        unsafe {
            LAContext::new()
                .canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
                .is_ok()
        }
    }

    fn store(&mut self, slot_id: &str, key: &[u8; 32]) -> Result<(), String> {
        ask_touch_id("turn on Touch ID for aikotoba")?;
        passwords::set_generic_password(SERVICE, slot_id, key)
            .map_err(|e| format!("could not save the key in the Keychain: {e}"))
    }

    fn load(&mut self, slot_id: &str, reason: &str) -> Result<DeviceKey, String> {
        ask_touch_id(reason)?;
        let bytes = Zeroizing::new(
            passwords::get_generic_password(SERVICE, slot_id)
                .map_err(|e| format!("could not read the key from the Keychain: {e}"))?,
        );
        let key: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| "the Keychain key has the wrong length".to_string())?;
        Ok(Zeroizing::new(key))
    }

    fn delete(&mut self, slot_id: &str) {
        let _ = passwords::delete_generic_password(SERVICE, slot_id);
    }
}
