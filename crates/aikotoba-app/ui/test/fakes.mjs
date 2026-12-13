// Fakes for tests: an in-memory agent and manual timers.

export function fakeTimers() {
  let now = 0;
  let id = 0;
  const pending = new Map();
  return {
    setTimeout(fn, ms) {
      id += 1;
      pending.set(id, { fn, at: now + ms });
      return id;
    },
    clearTimeout(h) {
      pending.delete(h);
    },
    advance(ms) {
      now += ms;
      for (const [h, t] of [...pending].sort((a, b) => a[1].at - b[1].at)) {
        if (t.at <= now) {
          pending.delete(h);
          t.fn();
        }
      }
    },
    count: () => pending.size,
  };
}

export const ENTRIES = [
  { id: 'aaaa1111', kind: 'login', title: 'GitHub', username: 'vu', url: 'https://github.com', has_secret: true, has_totp: true, attachments: [], updated: 1700000000 },
  { id: 'bbbb2222', kind: 'login', title: 'Gmail', username: 'vu@example.com', url: 'https://mail.google.com', has_secret: true, has_totp: false, attachments: [], updated: 1700000000 },
  { id: 'cccc3333', kind: 'note', title: 'Wifi', username: null, url: null, has_secret: false, has_totp: false, attachments: [], updated: 1700000000 },
];

/** call(request) that answers like the agent, records every request. */
export function fakeAgent({ entries = ENTRIES, locked = false, delays = {}, handlers = {} } = {}) {
  const requests = [];
  const state = { locked, settings: { auto_lock_minutes: 10, clipboard_clear_seconds: 30, hotkey: 'CommandOrControl+Shift+Space', lock_on_sleep: true } };
  const err = (code, message) => ({ type: 'error', code, message });
  async function call(request) {
    requests.push(request);
    const d = delays[request.op];
    if (typeof d === 'function') await d(request);
    if (handlers[request.op]) return handlers[request.op](request, state);
    switch (request.op) {
      case 'status':
        return { type: 'status', locked: state.locked, vault_exists: true, seconds_until_lock: state.locked ? null : 600, pending_pairings: 0 };
      case 'unlock':
        if (request.password !== 'correct horse battery') return err('wrong_password', 'wrong password');
        state.locked = false;
        return { type: 'status', locked: false };
      case 'list': {
        if (state.locked) return err('locked', 'the vault is locked');
        const q = (request.query || '').toLowerCase();
        return { type: 'entries', entries: entries.filter((e) => !q || e.title.toLowerCase().includes(q) || (e.username || '').toLowerCase().includes(q)) };
      }
      case 'copy': {
        if (state.locked) return err('locked', 'the vault is locked');
        const e = entries.find((x) => x.id === request.query);
        if (!e) return err('not_found', 'no match');
        return { type: 'copied', what: request.field, clear_after_seconds: state.settings.clipboard_clear_seconds };
      }
      case 'get_settings':
        return { type: 'settings', settings: { ...state.settings } };
      case 'set_settings':
        state.settings = { ...request.settings };
        return { type: 'ok' };
      case 'generate':
        return { type: 'generated', password: 'x'.repeat(request.spec.length || 8), bits: 99 };
      default:
        return err('invalid', `unknown op ${request.op}`);
    }
  }
  return { call, requests, state };
}
