//! A background thread that keeps the window in step with the agent: it tells the window
//! when the vault locks, opens the pairing screen when a browser asks to pair, and locks the
//! vault when the computer sleeps or the screen locks (if that setting is on).

use std::time::{Duration, Instant, SystemTime};

use tauri::{AppHandle, Emitter, Manager};

use crate::{lock, show_view, AppState};

const EVERY: Duration = Duration::from_millis(500);
/// Wall-clock time that passed beyond the monotonic clock: the computer was asleep.
const SLEEP_GAP: Duration = Duration::from_secs(5);

pub fn start(app: AppHandle) {
    std::thread::Builder::new()
        .name("aikotoba-watch".into())
        .spawn(move || run(app))
        .expect("cannot start the watcher thread");
}

fn run(app: AppHandle) {
    let mut was_locked = true;
    let mut pending = 0usize;
    let mut last_mono = Instant::now();
    let mut last_wall = SystemTime::now();
    let mut screen_was_locked = false;
    loop {
        std::thread::sleep(EVERY);
        let state = app.state::<AppState>();
        let mono = last_mono.elapsed();
        let wall = last_wall.elapsed().unwrap_or_default();
        last_mono = Instant::now();
        last_wall = SystemTime::now();
        // Monotonic clocks stop while the computer sleeps; the wall clock doesn't.
        let slept = wall > mono + SLEEP_GAP;
        let screen_locked = screen_is_locked();
        let screen_just_locked = screen_locked && !screen_was_locked;
        screen_was_locked = screen_locked;

        let (locked, now_pending) = {
            let mut s = lock(&state.service);
            if (slept || screen_just_locked) && s.settings().lock_on_sleep && !s.is_locked() {
                s.lock();
            }
            (s.is_locked(), s.status().pending_pairings)
        };
        if locked && !was_locked {
            let _ = app.emit("locked", ());
        }
        was_locked = locked;
        if now_pending > pending {
            show_view(&app, "pairing");
        }
        pending = now_pending;
    }
}

#[cfg(target_os = "macos")]
fn screen_is_locked() -> bool {
    use core_foundation::base::TCFType;
    use core_foundation::string::CFString;
    use core_foundation_sys::base::CFRelease;
    use core_foundation_sys::dictionary::{CFDictionaryGetValue, CFDictionaryRef};
    use core_foundation_sys::number::kCFBooleanTrue;

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
    }
    // SAFETY: CGSessionCopyCurrentDictionary returns an owned dictionary or null; we read
    // one value and release it.
    unsafe {
        let dict = CGSessionCopyCurrentDictionary();
        if dict.is_null() {
            return false;
        }
        let key = CFString::from_static_string("CGSSessionScreenIsLocked");
        let value = CFDictionaryGetValue(dict, key.as_concrete_TypeRef() as *const _);
        let locked = !value.is_null() && value == kCFBooleanTrue as *const _;
        CFRelease(dict as *const _);
        locked
    }
}

#[cfg(not(target_os = "macos"))]
fn screen_is_locked() -> bool {
    false
}
