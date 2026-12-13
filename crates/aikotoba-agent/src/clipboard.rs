//! The system clipboard, behind a trait so tests can use a fake one.

use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

pub trait Clipboard: Send {
    /// Put a secret on the clipboard, kept out of clipboard history where the system allows.
    fn set(&mut self, text: &str) -> Result<(), String>;
    /// What the clipboard holds now, if it is text.
    fn get(&mut self) -> Option<Zeroizing<String>>;
    fn clear(&mut self) -> Result<(), String>;
}

/// The real clipboard (macOS pasteboard, X11 or Wayland).
#[cfg(feature = "clipboard")]
pub struct SystemClipboard(Option<arboard::Clipboard>);

#[cfg(feature = "clipboard")]
impl SystemClipboard {
    pub fn new() -> Self {
        SystemClipboard(arboard::Clipboard::new().ok())
    }

    fn inner(&mut self) -> Result<&mut arboard::Clipboard, String> {
        if self.0.is_none() {
            self.0 = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
        }
        Ok(self.0.as_mut().expect("just set"))
    }
}

#[cfg(feature = "clipboard")]
impl Default for SystemClipboard {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "clipboard")]
impl Clipboard for SystemClipboard {
    fn set(&mut self, text: &str) -> Result<(), String> {
        let cb = self.inner()?;
        let set = cb.set();
        // Ask clipboard managers and Universal Clipboard not to keep it.
        #[cfg(target_os = "macos")]
        let set = {
            use arboard::SetExtApple;
            set.exclude_from_history()
        };
        #[cfg(all(unix, not(target_os = "macos")))]
        let set = {
            use arboard::SetExtLinux;
            set.exclude_from_history()
        };
        set.text(text.to_owned()).map_err(|e| e.to_string())
    }

    fn get(&mut self) -> Option<Zeroizing<String>> {
        self.inner().ok()?.get_text().ok().map(Zeroizing::new)
    }

    fn clear(&mut self) -> Result<(), String> {
        self.inner()?.clear().map_err(|e| e.to_string())
    }
}

/// A clipboard in memory, for tests and machines without a display.
#[derive(Clone, Default)]
pub struct MemoryClipboard(pub Arc<Mutex<Option<String>>>);

impl Clipboard for MemoryClipboard {
    fn set(&mut self, text: &str) -> Result<(), String> {
        *self.0.lock().map_err(|e| e.to_string())? = Some(text.to_owned());
        Ok(())
    }
    fn get(&mut self) -> Option<Zeroizing<String>> {
        self.0.lock().ok()?.clone().map(Zeroizing::new)
    }
    fn clear(&mut self) -> Result<(), String> {
        *self.0.lock().map_err(|e| e.to_string())? = None;
        Ok(())
    }
}

/// The default clipboard for this build.
pub fn system() -> Box<dyn Clipboard> {
    #[cfg(feature = "clipboard")]
    {
        Box::new(SystemClipboard::new())
    }
    #[cfg(not(feature = "clipboard"))]
    {
        Box::new(MemoryClipboard::default())
    }
}
