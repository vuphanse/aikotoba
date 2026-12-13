// Settings form parsing and accelerator checks.

const MODIFIERS = new Set([
  'commandorcontrol', 'cmdorctrl', 'command', 'cmd', 'control', 'ctrl', 'alt', 'option',
  'altgr', 'shift', 'super', 'meta',
]);

const NAMED_KEYS = new Set([
  'space', 'tab', 'enter', 'return', 'backspace', 'delete', 'escape', 'esc', 'up', 'down', 'left', 'right',
  'home', 'end', 'pageup', 'pagedown', 'insert', 'plus', 'minus', 'comma', 'period', 'slash', 'backslash',
  'semicolon', 'quote', 'backquote', 'bracketleft', 'bracketright', 'equal',
  'arrowup', 'arrowdown', 'arrowleft', 'arrowright',
]);

/** Error text for a Tauri accelerator like "CommandOrControl+Shift+Space", or null. */
export function checkAccelerator(text) {
  const s = String(text ?? '').trim();
  if (!s) return 'Enter a shortcut.';
  const parts = s.split('+').map((p) => p.trim());
  if (parts.some((p) => !p)) return 'Separate keys with “+”, like CommandOrControl+Shift+Space.';
  const key = parts[parts.length - 1];
  const mods = parts.slice(0, -1);
  if (mods.length === 0) return 'Add at least one modifier, like CommandOrControl or Alt.';
  for (const m of mods) {
    if (!MODIFIERS.has(m.toLowerCase())) return `“${m}” isn’t a modifier. Use CommandOrControl, Control, Alt, Shift or Super.`;
  }
  const k = key.toLowerCase();
  const ok = key.length === 1 || NAMED_KEYS.has(k) || /^f([1-9]|1[0-9]|2[0-4])$/.test(k) || /^(key[a-z]|digit[0-9])$/.test(k);
  if (!ok || MODIFIERS.has(k)) return `“${key}” isn’t a key Tauri knows.`;
  return null;
}

function wholeNumber(v, { min, max }) {
  const s = String(v ?? '').trim();
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  return n >= min && n <= max ? n : null;
}

/** Parse the settings form. Returns {settings} or {error, field}. */
export function parseSettingsForm(form) {
  const auto = wholeNumber(form.autoLockMinutes, { min: 0, max: 1440 });
  if (auto === null) return { error: 'Auto-lock needs a whole number of minutes (0 to 1440).', field: 'autoLockMinutes' };
  const clip = wholeNumber(form.clipboardClearSeconds, { min: 0, max: 3600 });
  if (clip === null) return { error: 'Clipboard clearing needs a whole number of seconds (0 to 3600).', field: 'clipboardClearSeconds' };
  const hotkeyError = checkAccelerator(form.hotkey);
  if (hotkeyError) return { error: hotkeyError, field: 'hotkey' };
  return {
    settings: {
      auto_lock_minutes: auto,
      clipboard_clear_seconds: clip,
      hotkey: String(form.hotkey).trim(),
      lock_on_sleep: !!form.lockOnSleep,
    },
  };
}

/** Shortcut text for display: "CommandOrControl+Shift+Space" -> "⌘⇧Space". */
export function prettyAccelerator(text) {
  const map = {
    commandorcontrol: '⌘', cmdorctrl: '⌘', command: '⌘', cmd: '⌘', super: '⌘', meta: '⌘',
    control: '⌃', ctrl: '⌃', alt: '⌥', option: '⌥', altgr: '⌥', shift: '⇧',
  };
  return String(text ?? '')
    .split('+')
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => map[p.toLowerCase()] || (p.length === 1 ? p.toUpperCase() : p))
    .join('');
}
