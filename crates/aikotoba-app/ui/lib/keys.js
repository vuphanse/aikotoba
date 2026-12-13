// Keyboard helpers: turn a KeyboardEvent-like object into a combo string, then map
// combos to actions. Pure, so it can be tested without a DOM.

const KEY_ALIASES = { ' ': 'Space', Esc: 'Escape', Left: 'ArrowLeft', Right: 'ArrowRight', Up: 'ArrowUp', Down: 'ArrowDown' };

/** "Mod+Shift+Enter", "ArrowDown", "Mod+T". Mod is ⌘ (or Ctrl elsewhere). */
export function comboOf(e) {
  if (!e || !e.key) return '';
  let key = KEY_ALIASES[e.key] || e.key;
  if (key === 'Meta' || key === 'Control' || key === 'Shift' || key === 'Alt') return '';
  if (key.length === 1) key = key.toUpperCase();
  const mods = [];
  if (e.metaKey || e.ctrlKey) mods.push('Mod');
  if (e.altKey) mods.push('Alt');
  // Shift is part of a printable character already (",": "<"), except for letters.
  if (e.shiftKey && (key.length > 1 || /[A-Z]/.test(key))) mods.push('Shift');
  return [...mods, key].join('+');
}

const SEARCH_KEYS = {
  ArrowDown: 'down',
  ArrowUp: 'up',
  PageDown: 'page-down',
  PageUp: 'page-up',
  Enter: 'copy-password',
  'Shift+Enter': 'copy-username',
  'Mod+T': 'copy-totp',
  'Mod+O': 'open-url',
  'Mod+I': 'details',
  ArrowRight: 'details',
  Escape: 'escape',
};

/** Action for a key in the search view, or null. */
export function searchAction(combo) {
  return SEARCH_KEYS[combo] || null;
}

const DETAIL_KEYS = {
  Escape: 'back',
  ArrowLeft: 'back',
  Enter: 'copy-password',
  'Shift+Enter': 'copy-username',
  'Mod+T': 'copy-totp',
  'Mod+O': 'open-url',
  'Mod+E': 'edit',
  'Mod+Backspace': 'delete',
};

export function detailsAction(combo) {
  return DETAIL_KEYS[combo] || null;
}

const GLOBAL_KEYS = {
  'Mod+L': 'lock',
  'Mod+,': 'settings',
  'Mod+N': 'add',
  'Mod+G': 'generator',
  'Mod+K': 'search',
  'Mod+F': 'search',
  'Mod+P': 'pairing',
  'Mod+W': 'hide',
};

/** App-wide shortcuts while unlocked. */
export function globalAction(combo) {
  return GLOBAL_KEYS[combo] || null;
}

/** Move a selection by delta inside [0, len); -1 when empty. Does not wrap. */
export function moveIndex(index, delta, len) {
  if (!len || len <= 0) return -1;
  const start = index < 0 ? (delta > 0 ? -1 : len) : index;
  return Math.min(len - 1, Math.max(0, start + delta));
}

/** Whether a text field's caret is at the end (so → can mean "open details"). */
export function caretAtEnd(field) {
  if (!field || typeof field.value !== 'string') return true;
  const len = field.value.length;
  return field.selectionStart === len && field.selectionEnd === len;
}
