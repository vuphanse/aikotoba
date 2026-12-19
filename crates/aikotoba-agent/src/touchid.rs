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

use std::cell::Cell;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use block2::RcBlock;
use objc2::rc::autoreleasepool;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};
use security_framework::passwords;
use zeroize::Zeroizing;

use crate::device::{DeviceKey, DeviceKeys};

const SERVICE: &str = "aikotoba.touchid";
/// Status is polled twice a second, and each probe is a round trip to coreauthd. Availability
/// only changes when a Touch ID keyboard comes or goes, or biometry locks out, so a short
/// delay in noticing is fine.
const RECHECK_AFTER: Duration = Duration::from_secs(30);

pub struct KeychainTouchId {
    probe: fn() -> bool,
    last_check: Cell<Option<(Instant, bool)>>,
}

impl KeychainTouchId {
    pub fn new() -> Self {
        Self::with_probe(biometrics_available)
    }

    fn with_probe(probe: fn() -> bool) -> Self {
        KeychainTouchId { probe, last_check: Cell::new(None) }
    }

    fn available_at(&self, now: Instant) -> bool {
        if let Some((at, answer)) = self.last_check.get() {
            if now.saturating_duration_since(at) < RECHECK_AFTER {
                return answer;
            }
        }
        let answer = (self.probe)();
        self.last_check.set(Some((now, answer)));
        answer
    }
}

impl Default for KeychainTouchId {
    fn default() -> Self {
        Self::new()
    }
}

/// Ask for Touch ID. Blocks until the user answers (or two minutes pass).
fn ask_touch_id(reason: &str) -> Result<(), String> {
    // Callers run on plain Rust threads, which have no autorelease pool: without this one,
    // every object LocalAuthentication autoreleases stays alive for the life of the thread.
    autoreleasepool(|_| ask_touch_id_unpooled(reason))
}

fn ask_touch_id_unpooled(reason: &str) -> Result<(), String> {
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

/// Ask LocalAuthentication right now whether biometric unlock is possible. Uncached.
pub fn biometrics_available() -> bool {
    // Pooled for the same reason as ask_touch_id.
    autoreleasepool(|_| {
        // SAFETY: see ask_touch_id_unpooled.
        unsafe {
            LAContext::new()
                .canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
                .is_ok()
        }
    })
}

impl DeviceKeys for KeychainTouchId {
    fn available(&self) -> bool {
        self.available_at(Instant::now())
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

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::Instant;

    use super::*;

    thread_local! {
        static PROBES: Cell<usize> = const { Cell::new(0) };
        static ANSWER: Cell<bool> = const { Cell::new(true) };
    }

    fn fake_probe() -> bool {
        PROBES.with(|p| p.set(p.get() + 1));
        ANSWER.with(Cell::get)
    }

    #[test]
    fn repeated_checks_within_the_window_probe_once() {
        let t = KeychainTouchId::with_probe(fake_probe);
        let start = Instant::now();
        for i in 0..10 {
            assert!(t.available_at(start + Duration::from_secs(i)));
        }
        assert_eq!(PROBES.with(Cell::get), 1);
    }

    #[test]
    fn a_check_after_the_window_probes_again_and_sees_the_change() {
        let t = KeychainTouchId::with_probe(fake_probe);
        let start = Instant::now();
        assert!(t.available_at(start));
        ANSWER.with(|a| a.set(false));
        assert!(t.available_at(start + RECHECK_AFTER - Duration::from_secs(1)));
        assert!(!t.available_at(start + RECHECK_AFTER));
        assert_eq!(PROBES.with(Cell::get), 2);
    }
}
