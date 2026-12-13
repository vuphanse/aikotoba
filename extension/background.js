// aikotoba background service worker (classic worker so it can share lib/*.js with the
// content script and the tests). It is the only part of the extension that talks to
// aikotoba, and the only part that sees passwords other than the ones being filled.
//
// Security notes:
// - The page URL used for matches/fill/save always comes from `sender` (what Chrome says
//   sent the message), or from chrome.tabs for the popup, never from message contents.
// - Our frames inside web pages (dropdown, save prompt) prove which page frame they belong
//   to with a one-time nonce registered by that frame's content script.
// - Passwords are never stored in chrome.storage.local. A pending "save this login?" item
//   lives in chrome.storage.session (memory only, trusted contexts only) for 2 minutes.
'use strict';

importScripts('lib/site.js', 'lib/queue.js', 'lib/nonces.js', 'lib/validate.js');

const { siteOf, sameSite, displayHost, isInsecure, parseWebUrl } = self.aikotobaSite;
const { createNativeClient } = self.aikotobaQueue;
const { createNonceStore } = self.aikotobaNonces;
const { authorize } = self.aikotobaValidate;

const HOST_NAME = 'com.aikotoba.host';
const EXT_ID = chrome.runtime.id;
const PENDING_TTL_MS = 2 * 60 * 1000;
const USERNAME_TTL_MS = 5 * 60 * 1000;
const PAIRING_TTL_MS = 5 * 60 * 1000;
const CLIENT_ID_RE = /^[A-Za-z0-9-]{16,128}$/;
const MAX_NEVER_SITES = 1000;

// Content scripts can't read chrome.storage.session; only extension pages and this worker.
chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }).catch(() => {});

// ---------- native messaging ----------

const native = createNativeClient({
  connect: () => chrome.runtime.connectNative(HOST_NAME),
  lastError: () => chrome.runtime.lastError,
});

async function clientId() {
  const { client_id: existing } = await chrome.storage.local.get('client_id');
  if (typeof existing === 'string' && CLIENT_ID_RE.test(existing)) return existing;
  const id = crypto.randomUUID();
  await chrome.storage.local.set({ client_id: id });
  return id;
}

async function getToken() {
  const { token } = await chrome.storage.local.get('token');
  return typeof token === 'string' && token ? token : null;
}

/** Send one request to aikotoba. Always resolves to a reply object (errors included). */
async function call(request) {
  const [cid, token] = await Promise.all([clientId(), getToken()]);
  const message = { client_id: cid, request };
  if (token) message.token = token;
  let reply;
  try {
    reply = await native.send(message);
  } catch (e) {
    return { type: 'error', code: (e && e.code) || 'unavailable', message: String((e && e.message) || e) };
  }
  if (!reply || typeof reply !== 'object' || typeof reply.type !== 'string') {
    return { type: 'error', code: 'internal', message: 'unexpected reply from aikotoba' };
  }
  // The user removed this browser in aikotoba: forget the token.
  if (reply.type === 'error' && reply.code === 'not_paired' && token) {
    await chrome.storage.local.remove('token');
  }
  return reply;
}

/** {state: ready|locked|not_paired|unavailable|host_missing|error, touchId, version, message?} */
async function status() {
  const hello = await call({ op: 'hello' });
  if (hello.type === 'error') {
    const state = hello.code === 'host_missing' ? 'host_missing' : hello.code === 'unavailable' ? 'unavailable' : 'error';
    return { state, message: hello.message };
  }
  if (hello.type !== 'hello') return { state: 'error', message: 'unexpected reply from aikotoba' };
  const base = { touchId: !!hello.touch_id, version: String(hello.version || '') };
  const token = await getToken();
  if (!token) return { ...base, state: 'not_paired' };
  if (hello.locked) return { ...base, state: 'locked' };
  // `paired` is only meaningful while unlocked (the list of paired browsers is in the vault).
  if (!hello.paired) {
    await chrome.storage.local.remove('token');
    return { ...base, state: 'not_paired' };
  }
  return { ...base, state: 'ready' };
}

function errorOf(reply) {
  return reply && reply.type === 'error'
    ? { error: reply.code, message: reply.message }
    : { error: 'internal', message: 'unexpected reply from aikotoba' };
}

async function unlock() {
  const r = await call({ op: 'unlock' });
  return r.type === 'ok' ? { ok: true } : errorOf(r);
}

// ---------- session storage helpers ----------

async function getFresh(key) {
  const obj = await chrome.storage.session.get(key);
  const v = obj[key];
  if (!v) return null;
  if (typeof v.expires !== 'number' || v.expires <= Date.now()) {
    await chrome.storage.session.remove(key);
    return null;
  }
  return v;
}

const pendingKey = (tabId) => `pending:${tabId}`;
const generatedKey = (tabId) => `generated:${tabId}`;
const usernameKey = (tabId) => `user:${tabId}`;

async function neverSites() {
  const { never } = await chrome.storage.local.get('never');
  return Array.isArray(never) ? never : [];
}

async function addNeverSite(site) {
  const list = await neverSites();
  if (!list.includes(site)) {
    list.push(site);
    await chrome.storage.local.set({ never: list.slice(-MAX_NEVER_SITES) });
  }
}

// ---------- nonces ----------

const nonces = createNonceStore({ makeId: () => crypto.randomUUID() });
// The worker may be restarted; keep nonces in session storage so open frames keep working.
const ready = chrome.storage.session
  .get('nonces')
  .then(({ nonces: saved }) => nonces.restore(saved))
  .catch(() => {});

function persistNonces() {
  chrome.storage.session.set({ nonces: nonces.snapshot() }).catch(() => {});
}

function sendToFrame(tabId, frameId, documentId, message) {
  const options = documentId ? { frameId, documentId } : { frameId };
  return chrome.tabs.sendMessage(tabId, message, options).catch(() => null);
}

// ---------- saving ----------

const norm = (u) => (u == null ? '' : String(u).trim().toLowerCase());

/**
 * Is this exact login already saved? Compares the password here in the worker only;
 * it never goes back to the page. Returns {checked, kind: 'save'|'update'|'unchanged'}.
 */
async function compareWithVault(url, username, password) {
  const m = await call({ op: 'matches', url });
  if (m.type !== 'matches' || !Array.isArray(m.logins)) return { checked: false, kind: 'save', reply: m };
  const same = m.logins.find((l) => l.matched === 'same_host' && norm(l.username) === norm(username));
  if (!same) return { checked: true, kind: 'save' };
  const f = await call({ op: 'fill', id: same.id, url });
  if (f.type === 'fill' && f.password === password) return { checked: true, kind: 'unchanged' };
  return { checked: true, kind: 'update' };
}

async function offerSavePrompt(tabId, item) {
  nonces.removeWhere((e) => e.purpose === 'save' && e.tabId === tabId);
  const nonce = nonces.register({ purpose: 'save', tabId, frameId: 0, pendingId: item.id });
  persistNonces();
  // The top frame's content script shows it only if it's still on the same site.
  const res = await sendToFrame(tabId, 0, undefined, { kind: 'show-save', nonce, site: siteOf(item.url) });
  if (!res || !res.shown) {
    nonces.remove(nonce);
    persistNonces();
  }
}

async function handleSubmit(ctx, msg) {
  const site = siteOf(ctx.url);
  if (!site) return {};
  if ((await neverSites()).includes(site)) return {};
  // A captured submit means the form was seen: no need to offer a generated password later.
  await chrome.storage.session.remove(generatedKey(ctx.tabId));

  let username = msg.username ? msg.username.trim() : '';
  if (!username) {
    const prev = await getFresh(usernameKey(ctx.tabId));
    if (prev && prev.site === site) username = prev.username;
  }
  username = username || null;

  const cmp = await compareWithVault(ctx.url, username, msg.password);
  if (cmp.kind === 'unchanged') return {};
  if (!cmp.checked) {
    // Locked: offer to save once unlocked (and check then). Not paired / not running:
    // don't nag on every login.
    const code = cmp.reply && cmp.reply.code;
    if (code !== 'locked' || !(await getToken())) return {};
  }
  const item = {
    id: crypto.randomUUID(),
    tabId: ctx.tabId,
    url: ctx.url,
    username,
    password: msg.password,
    kind: cmp.kind,
    checked: cmp.checked,
    expires: Date.now() + PENDING_TTL_MS,
  };
  await chrome.storage.session.set({ [pendingKey(ctx.tabId)]: item });
  await offerSavePrompt(ctx.tabId, item);
  return {};
}

/** The pending item a save-prompt frame may act on, or null. */
async function pendingFor(entry) {
  const item = await getFresh(pendingKey(entry.tabId));
  return item && item.id === entry.pendingId ? item : null;
}

async function closeSave(entry, nonce) {
  nonces.remove(nonce);
  persistNonces();
  await sendToFrame(entry.tabId, 0, undefined, { kind: 'close-save', nonce });
}

// ---------- handlers ----------

async function handleContent(ctx, msg) {
  switch (msg.kind) {
    case 'cs:open': {
      // One dropdown per frame.
      nonces.removeWhere((e) => e.purpose === 'dropdown' && e.tabId === ctx.tabId && e.frameId === ctx.frameId);
      const nonce = nonces.register({
        purpose: 'dropdown',
        tabId: ctx.tabId,
        frameId: ctx.frameId,
        documentId: ctx.documentId,
        url: ctx.url, // from sender.url
        field: msg.field,
        signup: msg.signup,
      });
      persistNonces();
      return { nonce };
    }
    case 'cs:close':
    case 'cs:close-save': {
      if (nonces.forOpener(msg.nonce, ctx)) {
        nonces.remove(msg.nonce);
        persistNonces();
      }
      return {};
    }
    case 'cs:submit':
      return handleSubmit(ctx, msg);
    case 'cs:username': {
      const site = siteOf(ctx.url);
      if (site) {
        await chrome.storage.session.set({
          [usernameKey(ctx.tabId)]: { site, username: msg.username.trim(), expires: Date.now() + USERNAME_TTL_MS },
        });
      }
      return {};
    }
    case 'cs:pending': {
      if (ctx.frameId !== 0) return {};
      let item = await getFresh(pendingKey(ctx.tabId));
      if (!item) {
        // A password we generated, on a form whose submit we didn't see: offer it after
        // the page moved on within the same site.
        const gen = await getFresh(generatedKey(ctx.tabId));
        if (gen && gen.url !== ctx.url && sameSite(gen.url, ctx.url) && !(await neverSites()).includes(siteOf(gen.url))) {
          await chrome.storage.session.remove(generatedKey(ctx.tabId));
          let username = gen.username || null;
          if (!username) {
            const prev = await getFresh(usernameKey(ctx.tabId));
            if (prev && prev.site === siteOf(gen.url)) username = prev.username;
          }
          item = {
            id: crypto.randomUUID(),
            tabId: ctx.tabId,
            url: gen.url,
            username,
            password: gen.password,
            kind: 'save',
            checked: false,
            expires: Date.now() + PENDING_TTL_MS,
          };
          await chrome.storage.session.set({ [pendingKey(ctx.tabId)]: item });
        }
      }
      if (!item || !sameSite(item.url, ctx.url)) return {};
      nonces.removeWhere((e) => e.purpose === 'save' && e.tabId === ctx.tabId);
      const nonce = nonces.register({ purpose: 'save', tabId: ctx.tabId, frameId: 0, pendingId: item.id });
      persistNonces();
      return { nonce };
    }
    default:
      return { error: 'invalid' };
  }
}

async function handleDropdown(ctx, msg) {
  const entry = nonces.claim(msg.nonce, { tabId: ctx.tabId, frameId: ctx.frameId, purpose: 'dropdown' });
  if (!entry) return { state: 'closed' };
  const target = (message) => sendToFrame(entry.tabId, entry.frameId, entry.documentId, message);

  switch (msg.kind) {
    case 'dd:init': {
      const st = await status();
      const out = {
        ...st,
        field: entry.field,
        signup: entry.signup,
        host: displayHost(entry.url),
        insecure: isInsecure(entry.url),
        logins: [],
      };
      if (st.state !== 'ready') return out;
      const m = await call({ op: 'matches', url: entry.url });
      if (m.type !== 'matches') return { ...out, ...errorOf(m), state: m.code === 'locked' ? 'locked' : out.state };
      out.logins = (m.logins || [])
        .filter((l) => entry.field !== 'otp' || l.has_totp)
        .map((l) => ({
          id: String(l.id),
          title: String(l.title || ''),
          username: l.username == null ? null : String(l.username),
          sameSite: l.matched === 'same_site',
        }));
      return out;
    }
    case 'dd:fill': {
      const r = await call({ op: 'fill', id: msg.id, url: entry.url });
      if (r.type !== 'fill') return errorOf(r);
      let payload;
      if (entry.field === 'otp') {
        if (!r.totp) return { error: 'not_found', message: 'This login has no one-time code.' };
        payload = { mode: 'otp', totp: r.totp }; // only the code goes to the page
      } else {
        payload = { mode: 'login', username: r.username, password: r.password, totp: r.totp || null };
      }
      const res = await target({ kind: 'fill', nonce: msg.nonce, ...payload });
      nonces.remove(msg.nonce);
      persistNonces();
      return res && res.ok ? { ok: true } : { error: 'invalid', message: 'The field is gone or can’t be filled.' };
    }
    case 'dd:generate': {
      const r = await call({ op: 'generate', url: entry.url });
      if (r.type !== 'generated') return errorOf(r);
      const res = await target({ kind: 'fill-generated', nonce: msg.nonce, password: r.password });
      nonces.remove(msg.nonce);
      persistNonces();
      if (!res || !res.ok) return { error: 'invalid', message: 'The password fields are gone or can’t be filled.' };
      await chrome.storage.session.set({
        [generatedKey(entry.tabId)]: {
          url: entry.url,
          password: r.password,
          username: typeof res.username === 'string' && res.username.trim() ? res.username.trim().slice(0, 512) : null,
          expires: Date.now() + PENDING_TTL_MS,
        },
      });
      return { ok: true };
    }
    case 'dd:unlock':
      return unlock();
    case 'dd:close':
      nonces.remove(msg.nonce);
      persistNonces();
      await target({ kind: 'close-dropdown', nonce: msg.nonce });
      return {};
    case 'dd:resize':
      await target({ kind: 'resize-dropdown', nonce: msg.nonce, height: msg.height });
      return {};
    default:
      return { error: 'invalid' };
  }
}

async function handleSave(ctx, msg) {
  const entry = nonces.claim(msg.nonce, { tabId: ctx.tabId, frameId: ctx.frameId, purpose: 'save' });
  if (!entry) return { state: 'closed' };

  switch (msg.kind) {
    case 'sp:init': {
      const item = await pendingFor(entry);
      if (!item) return { state: 'closed' };
      const st = await status();
      if (st.state === 'ready' && !item.checked) {
        const cmp = await compareWithVault(item.url, item.username, item.password);
        if (cmp.kind === 'unchanged') {
          await chrome.storage.session.remove(pendingKey(entry.tabId));
          return { ...st, state: 'unchanged', host: displayHost(item.url) };
        }
        if (cmp.checked) {
          item.kind = cmp.kind;
          item.checked = true;
          await chrome.storage.session.set({ [pendingKey(entry.tabId)]: item });
        }
      }
      return {
        ...st,
        kind: item.kind,
        host: displayHost(item.url),
        username: item.username,
        insecure: isInsecure(item.url),
      };
    }
    case 'sp:save': {
      const item = await pendingFor(entry);
      if (!item) return { state: 'closed' };
      const r = await call({ op: 'save', url: item.url, username: item.username, password: item.password, title: null });
      if (r.type !== 'saved') return errorOf(r);
      await chrome.storage.session.remove(pendingKey(entry.tabId));
      return { ok: true, outcome: r.outcome };
    }
    case 'sp:dismiss':
    case 'sp:never': {
      const item = await pendingFor(entry);
      if (item && msg.kind === 'sp:never') {
        const site = siteOf(item.url);
        if (site) await addNeverSite(site);
      }
      await chrome.storage.session.remove(pendingKey(entry.tabId));
      await closeSave(entry, msg.nonce);
      return { ok: true };
    }
    case 'sp:unlock':
      return unlock();
    case 'sp:close':
      await closeSave(entry, msg.nonce);
      return {};
    case 'sp:resize':
      await sendToFrame(entry.tabId, 0, undefined, { kind: 'resize-save', nonce: msg.nonce, height: msg.height });
      return {};
    default:
      return { error: 'invalid' };
  }
}

/** The active tab's real URL (activeTab grants it once the user opens the popup). */
async function tabUrl(tabId) {
  if (tabId === null) return null;
  try {
    const tab = await chrome.tabs.get(tabId);
    return tab && parseWebUrl(tab.url) ? tab.url : null;
  } catch {
    return null;
  }
}

async function platformName() {
  try {
    const { os } = await chrome.runtime.getPlatformInfo();
    return { mac: 'macOS', win: 'Windows', linux: 'Linux', cros: 'ChromeOS', android: 'Android' }[os] || os;
  } catch {
    return 'this computer';
  }
}

async function handlePopup(msg) {
  switch (msg.kind) {
    case 'pp:status': {
      const st = await status();
      const url = await tabUrl(msg.tabId);
      const out = { ...st, web: !!url, host: url ? displayHost(url) : '', insecure: url ? isInsecure(url) : false, logins: [] };
      if (st.state === 'not_paired') {
        const pairing = await getFresh('pairing');
        if (pairing) out.pairingCode = pairing.code;
      }
      if (st.state !== 'ready' || !url) return out;
      const m = await call({ op: 'matches', url });
      if (m.type !== 'matches') return { ...out, ...errorOf(m) };
      out.logins = (m.logins || []).map((l) => ({
        id: String(l.id),
        title: String(l.title || ''),
        username: l.username == null ? null : String(l.username),
        sameSite: l.matched === 'same_site',
      }));
      return out;
    }
    case 'pp:pair': {
      const r = await call({ op: 'pair', name: `Chrome on ${await platformName()}` });
      if (r.type !== 'pair_code') return errorOf(r);
      await chrome.storage.session.set({ pairing: { code: String(r.code), expires: Date.now() + PAIRING_TTL_MS } });
      return { code: String(r.code) };
    }
    case 'pp:pair_status': {
      const r = await call({ op: 'pair_status' });
      if (r.type !== 'pair_status') return errorOf(r);
      if (r.status === 'approved' && typeof r.token === 'string' && r.token) {
        await chrome.storage.local.set({ token: r.token });
        await chrome.storage.session.remove('pairing');
        return { status: 'approved' }; // the token stays here
      }
      if (r.status === 'denied' || r.status === 'expired' || r.status === 'none') {
        await chrome.storage.session.remove('pairing');
      }
      return { status: r.status === 'approved' ? 'none' : r.status };
    }
    case 'pp:unlock':
      return unlock();
    case 'pp:fill': {
      const url = await tabUrl(msg.tabId);
      if (!url) return { error: 'invalid', message: 'Open the website first.' };
      const r = await call({ op: 'fill', id: msg.id, url });
      if (r.type !== 'fill') return errorOf(r);
      // Frame 0 only; it refuses if its origin is no longer the one we looked up.
      const res = await sendToFrame(msg.tabId, 0, undefined, {
        kind: 'fill-top',
        origin: new URL(url).origin,
        username: r.username,
        password: r.password,
        totp: r.totp || null,
      });
      return res && res.ok ? { ok: true } : { error: 'invalid', message: 'No login form to fill on this page.' };
    }
    case 'pp:generate': {
      const url = await tabUrl(msg.tabId);
      if (!url) return { error: 'invalid', message: 'Open the website you’re signing up on first.' };
      const r = await call({ op: 'generate', url });
      if (r.type !== 'generated') return errorOf(r);
      return { password: r.password, bits: r.bits };
    }
    default:
      return { error: 'invalid' };
  }
}

function handle(msg, ctx) {
  switch (ctx.role) {
    case 'content':
      return handleContent(ctx, msg);
    case 'dropdown':
      return handleDropdown(ctx, msg);
    case 'save':
      return handleSave(ctx, msg);
    case 'popup':
      return handlePopup(msg);
    default:
      return Promise.resolve({ error: 'invalid' });
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const auth = authorize(msg, sender, EXT_ID);
  if (!auth.ok) {
    sendResponse({ error: 'rejected', message: auth.error });
    return false;
  }
  ready
    .then(() => handle(msg, auth.ctx))
    .then(sendResponse, (e) => sendResponse({ error: 'internal', message: String((e && e.message) || e) }));
  return true; // async response
});

chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.session.remove([pendingKey(tabId), generatedKey(tabId), usernameKey(tabId)]).catch(() => {});
  nonces.removeWhere((e) => e.tabId === tabId);
  persistNonces();
});
