// Thin wrapper over Tauri's invoke/listen. Everything else talks to this object, so
// tests can pass a fake `tauri` ({core:{invoke}, event:{listen}}).

function errorString(e) {
  if (e == null) return 'Unknown error';
  if (typeof e === 'string') return e;
  if (typeof e.message === 'string') return e.message;
  try {
    return JSON.stringify(e);
  } catch {
    return String(e);
  }
}

export function createApi(tauri, env = globalThis) {
  const invoke = (name, args) => tauri.core.invoke(name, args);
  return {
    /** Agent request. Always resolves to a reply; a rejected invoke becomes an error reply. */
    async call(request) {
      try {
        const reply = await invoke('call', { request });
        if (reply && typeof reply === 'object' && typeof reply.type === 'string') return reply;
        return { type: 'error', code: 'internal', message: 'The agent sent an empty reply' };
      } catch (e) {
        return { type: 'error', code: 'internal', message: errorString(e) };
      }
    },
    vaultInfo: () => invoke('vault_info'),
    createVault: (password) => invoke('create_vault', { password }),
    pickCsv: () => invoke('pick_csv'),
    importGoogle: ({ path, policy, dryRun, deleteFile }) =>
      invoke('import_google', { path, policy, dryRun: !!dryRun, deleteFile: !!deleteFile }),
    hideWindow: () => invoke('hide_window'),
    quit: () => invoke('quit'),
    openUrl: (url) => invoke('open_url', { url }),
    /** listen(name, cb) -> Promise<unlisten>; cb gets the payload. */
    listen: (name, cb) => tauri.event.listen(name, (event) => cb(event ? event.payload : undefined)),
    /** For text that is not in the vault (a generated password, a public key). */
    async copyText(text) {
      // The app copies it so it is cleared after the clipboard timeout, like vault fields.
      try {
        await invoke('copy_text', { text });
        return true;
      } catch {
        // not running inside the app (tests, a plain browser): fall back below
      }
      const nav = env.navigator;
      if (nav && nav.clipboard && nav.clipboard.writeText) {
        try {
          await nav.clipboard.writeText(text);
          return true;
        } catch {
          // fall through to the selection trick
        }
      }
      const doc = env.document;
      if (!doc) return false;
      const ta = doc.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.className = 'offscreen';
      doc.body.appendChild(ta);
      ta.select();
      let ok = false;
      try {
        ok = doc.execCommand('copy');
      } catch {
        ok = false;
      }
      ta.value = '';
      ta.remove();
      return ok;
    },
  };
}

function missingTauri() {
  const fail = () => Promise.reject(new Error('Tauri is not available'));
  return { core: { invoke: fail }, event: { listen: () => Promise.resolve(() => {}) } };
}

export function defaultApi() {
  const t = typeof window !== 'undefined' && window.__TAURI__ ? window.__TAURI__ : missingTauri();
  return createApi(t);
}
