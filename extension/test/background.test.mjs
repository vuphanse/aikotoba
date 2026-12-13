// Runs background.js in a VM with a fake `chrome` and a fake aikotoba host, and checks
// the routing and security decisions end to end.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { root } from './helpers.mjs';

const EXT = 'pfejnincklckmdnippbcoeccbepgaifh';
const plain = (v) => (v === undefined ? v : JSON.parse(JSON.stringify(v)));

function setup({ vault = {}, locked = false, paired = true, token = 'tok-1', tabs = {}, tabReply } = {}) {
  const local = new Map([['client_id', '11111111-2222-4333-8444-555555555555']]);
  if (token) local.set('token', token);
  const session = new Map();
  const area = (m) => ({
    get: async (keys) => {
      const ks = keys == null ? [...m.keys()] : [].concat(keys);
      const o = {};
      for (const k of ks) if (m.has(k)) o[k] = structuredClone(m.get(k));
      return o;
    },
    set: async (obj) => {
      for (const [k, v] of Object.entries(obj)) m.set(k, structuredClone(plain(v)));
    },
    remove: async (keys) => {
      for (const k of [].concat(keys)) m.delete(k);
    },
    setAccessLevel: async () => {},
  });
  const listeners = [];
  const native = []; // requests the host received
  const toTabs = []; // messages sent to content scripts
  const host = (msg) => {
    const r = msg.request;
    const ok = paired && msg.token === token;
    switch (r.op) {
      case 'hello':
        return { type: 'hello', locked, paired: !locked && ok, touch_id: true, version: '0.1.0' };
      case 'pair':
        return { type: 'pair_code', code: '123456' };
      case 'pair_status':
        return { type: 'pair_status', status: 'approved', token: 'tok-new' };
      case 'unlock':
        return { type: 'ok' };
    }
    if (locked) return { type: 'error', code: 'locked', message: 'aikotoba is locked' };
    if (!ok) return { type: 'error', code: 'not_paired', message: 'not paired' };
    switch (r.op) {
      case 'matches':
        return { type: 'matches', logins: (vault[new URL(r.url).host] || []).map(({ password, totp, ...l }) => l) };
      case 'fill': {
        const l = (vault[new URL(r.url).host] || []).find((x) => x.id === r.id);
        return l
          ? { type: 'fill', username: l.username, password: l.password, totp: l.totp || null }
          : { type: 'error', code: 'forbidden', message: 'that login is not for this site' };
      }
      case 'generate':
        return { type: 'generated', password: 'Gen3rated-pw', bits: 80.5 };
      case 'save':
        return { type: 'saved', outcome: 'updated', id: 'L1' };
    }
    return { type: 'error', code: 'invalid', message: 'unexpected' };
  };
  const chrome = {
    runtime: {
      id: EXT,
      lastError: undefined,
      onMessage: { addListener: (f) => listeners.push(f) },
      getPlatformInfo: async () => ({ os: 'mac' }),
      connectNative: () => {
        const onMsg = [];
        return {
          onMessage: { addListener: (f) => onMsg.push(f) },
          onDisconnect: { addListener: () => {} },
          postMessage: (m) => {
            m = plain(m);
            native.push(m);
            const reply = host(m);
            setImmediate(() => onMsg.forEach((f) => f(reply)));
          },
          disconnect: () => {},
        };
      },
    },
    storage: { local: area(local), session: area(session) },
    tabs: {
      sendMessage: async (tabId, msg, opts) => {
        toTabs.push(plain({ tabId, msg, opts }));
        return tabReply ? tabReply(plain(msg), plain(opts)) : { ok: true, shown: true };
      },
      get: async (id) => tabs[id] || { id },
      onRemoved: { addListener: () => {} },
    },
  };
  const ctx = vm.createContext({ chrome, crypto: globalThis.crypto, setTimeout, clearTimeout, console, URL, structuredClone });
  ctx.self = ctx;
  ctx.importScripts = (...files) => {
    for (const f of files) vm.runInContext(readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
  };
  vm.runInContext(readFileSync(path.join(root, 'background.js'), 'utf8'), ctx, { filename: 'background.js' });
  const send = (msg, sender) =>
    new Promise((resolve) => {
      listeners[0](msg, sender, (r) => resolve(plain(r)));
    });
  return { send, native, toTabs, local, session };
}

const content = (over = {}) => ({ id: EXT, url: 'https://example.com/login', tab: { id: 7 }, frameId: 2, documentId: 'doc-a', ...over });
const frame = (page, over = {}) => ({ id: EXT, url: `chrome-extension://${EXT}/frames/${page}.html`, tab: { id: 7 }, frameId: 5, ...over });
const popup = { id: EXT, url: `chrome-extension://${EXT}/popup/popup.html` };
const VAULT = {
  'example.com': [
    { id: 'L1', title: 'Example', username: 'vu', matched: 'same_host', has_totp: true, password: 'old-pw', totp: '123456' },
    { id: 'L2', title: 'Example SSO', username: null, matched: 'same_site', has_totp: false, password: 'sso-pw' },
  ],
};

test('messages from unknown senders are rejected', async () => {
  const bg = setup({ vault: VAULT });
  assert.equal((await bg.send({ kind: 'cs:pending' }, content({ id: 'another-extension' }))).error, 'rejected');
  assert.equal((await bg.send({ kind: 'dd:init', nonce: '0f8fad5b-d9cb-469f-a165-70867728950e' }, content())).error, 'rejected');
  assert.equal((await bg.send({ kind: 'pp:status', tabId: 7 }, frame('dropdown'))).error, 'rejected');
  assert.equal(bg.native.length, 0);
});

test('dropdown frames only get data for the frame that opened them', async () => {
  const bg = setup({ vault: VAULT });
  // A guessed nonce gets nothing.
  const guess = await bg.send({ kind: 'dd:init', nonce: '0f8fad5b-d9cb-469f-a165-70867728950e' }, frame('dropdown'));
  assert.equal(guess.state, 'closed');
  assert.equal(bg.native.length, 0);

  const { nonce } = await bg.send({ kind: 'cs:open', field: 'password', signup: false }, content());
  assert.match(nonce, /^[0-9a-f-]{36}$/);
  // Same nonce from another tab: nothing.
  assert.equal((await bg.send({ kind: 'dd:init', nonce }, frame('dropdown', { tab: { id: 8 } }))).state, 'closed');

  const init = await bg.send({ kind: 'dd:init', nonce }, frame('dropdown'));
  assert.equal(init.state, 'ready');
  assert.equal(init.host, 'example.com');
  assert.deepEqual(init.logins.map((l) => [l.id, l.sameSite]), [['L1', false], ['L2', true]]);
  assert.ok(!JSON.stringify(init).includes('old-pw'));
  // The URL used is the content script's sender.url.
  assert.deepEqual(bg.native.filter((m) => m.request.op === 'matches').map((m) => m.request.url), ['https://example.com/login']);
  // A second frame (e.g. one the page made from the nonce it can see) gets nothing.
  assert.equal((await bg.send({ kind: 'dd:init', nonce }, frame('dropdown', { frameId: 6 }))).state, 'closed');

  const fill = await bg.send({ kind: 'dd:fill', nonce, id: 'L1' }, frame('dropdown'));
  assert.deepEqual(fill, { ok: true });
  const sent = bg.toTabs.at(-1);
  assert.equal(sent.tabId, 7);
  assert.deepEqual(sent.opts, { frameId: 2, documentId: 'doc-a' });
  assert.equal(sent.msg.kind, 'fill');
  assert.equal(sent.msg.password, 'old-pw');
  assert.equal(sent.msg.username, 'vu');
  // The nonce is spent after a fill.
  assert.equal((await bg.send({ kind: 'dd:fill', nonce, id: 'L1' }, frame('dropdown'))).state, 'closed');
});

test('OTP fields get only the code, and only logins with one', async () => {
  const bg = setup({ vault: VAULT });
  const { nonce } = await bg.send({ kind: 'cs:open', field: 'otp', signup: false }, content());
  const init = await bg.send({ kind: 'dd:init', nonce }, frame('dropdown'));
  assert.deepEqual(init.logins.map((l) => l.id), ['L1']);
  await bg.send({ kind: 'dd:fill', nonce, id: 'L1' }, frame('dropdown'));
  const { msg } = bg.toTabs.at(-1);
  assert.equal(msg.totp, '123456');
  assert.equal(msg.password, undefined);
  assert.equal(msg.username, undefined);
});

test('a login for another site is refused by aikotoba and nothing is filled', async () => {
  const bg = setup({ vault: VAULT });
  const { nonce } = await bg.send({ kind: 'cs:open', field: 'password', signup: false }, content({ url: 'https://evil.example/' }));
  const r = await bg.send({ kind: 'dd:fill', nonce, id: 'L1' }, frame('dropdown'));
  assert.equal(r.error, 'forbidden');
  assert.equal(bg.toTabs.length, 0);
});

test('status states', async () => {
  let bg = setup({ token: null });
  let { nonce } = await bg.send({ kind: 'cs:open', field: 'username', signup: false }, content());
  assert.equal((await bg.send({ kind: 'dd:init', nonce }, frame('dropdown'))).state, 'not_paired');

  // Locked: keep the token (pairing can't be checked while locked).
  bg = setup({ locked: true });
  ({ nonce } = await bg.send({ kind: 'cs:open', field: 'username', signup: false }, content()));
  const locked = await bg.send({ kind: 'dd:init', nonce }, frame('dropdown'));
  assert.equal(locked.state, 'locked');
  assert.equal(locked.touchId, true);
  assert.equal(bg.local.get('token'), 'tok-1');

  // Unlocked but the user removed this browser: forget the token.
  bg = setup({ paired: false });
  ({ nonce } = await bg.send({ kind: 'cs:open', field: 'username', signup: false }, content()));
  assert.equal((await bg.send({ kind: 'dd:init', nonce }, frame('dropdown'))).state, 'not_paired');
  assert.equal(bg.local.has('token'), false);
});

test('not_paired error drops the token', async () => {
  const bg = setup({ paired: false });
  const r = await bg.send({ kind: 'pp:generate', tabId: 3 }, popup);
  assert.ok(r.error); // tab 3 has no web URL
  const bg2 = setup({ paired: false, tabs: { 3: { id: 3, url: 'https://example.com/' } } });
  const r2 = await bg2.send({ kind: 'pp:generate', tabId: 3 }, popup);
  assert.equal(r2.error, 'not_paired');
  assert.equal(bg2.local.has('token'), false);
});

test('save flow: unchanged logins are ignored, changed ones prompt without exposing the password', async () => {
  const bg = setup({ vault: VAULT });
  // Same password as saved: nothing to do.
  await bg.send({ kind: 'cs:submit', username: 'VU ', password: 'old-pw', formKind: 'login' }, content());
  assert.equal(bg.session.has('pending:7'), false);
  assert.equal(bg.toTabs.length, 0);

  await bg.send({ kind: 'cs:submit', username: 'vu', password: 'new-pw', formKind: 'login' }, content());
  const pending = bg.session.get('pending:7');
  assert.equal(pending.kind, 'update');
  assert.equal(pending.url, 'https://example.com/login');
  const show = bg.toTabs.at(-1);
  assert.equal(show.msg.kind, 'show-save');
  assert.equal(show.msg.site, 'example.com');
  assert.deepEqual(show.opts, { frameId: 0 });
  assert.ok(!JSON.stringify(show).includes('new-pw'));

  const nonce = show.msg.nonce;
  const init = await bg.send({ kind: 'sp:init', nonce }, frame('save', { frameId: 9 }));
  assert.equal(init.kind, 'update');
  assert.equal(init.username, 'vu');
  assert.ok(!JSON.stringify(init).includes('new-pw'));

  const saved = await bg.send({ kind: 'sp:save', nonce }, frame('save', { frameId: 9 }));
  assert.deepEqual(saved, { ok: true, outcome: 'updated' });
  const req = bg.native.at(-1).request;
  assert.deepEqual(req, { op: 'save', url: 'https://example.com/login', username: 'vu', password: 'new-pw', title: null });
  assert.equal(bg.session.has('pending:7'), false);
});

test('save prompt after navigation only on the same site, and "never" sticks', async () => {
  const bg = setup({ vault: VAULT, tabReply: () => ({ shown: false }) });
  await bg.send({ kind: 'cs:submit', username: 'someone', password: 'pw', formKind: 'login' }, content());
  assert.equal(bg.session.get('pending:7').kind, 'save');
  // Top frame of another site: no prompt. Subframe: no prompt.
  assert.deepEqual(await bg.send({ kind: 'cs:pending' }, content({ url: 'https://other.example/', frameId: 0 })), {});
  assert.deepEqual(await bg.send({ kind: 'cs:pending' }, content({ url: 'https://www.example.com/home', frameId: 2 })), {});
  const { nonce } = await bg.send({ kind: 'cs:pending' }, content({ url: 'https://www.example.com/home', frameId: 0 }));
  assert.ok(nonce);
  await bg.send({ kind: 'sp:never', nonce }, frame('save'));
  assert.deepEqual(bg.local.get('never'), ['example.com']);
  assert.equal(bg.session.has('pending:7'), false);
  await bg.send({ kind: 'cs:submit', username: 'x', password: 'y', formKind: 'login' }, content());
  assert.equal(bg.session.has('pending:7'), false);
});

test('generated password is filled into the opener frame and offered later if no submit was seen', async () => {
  const bg = setup({ vault: VAULT, tabReply: (msg) => (msg.kind === 'fill-generated' ? { ok: true, username: 'new@vu.dev' } : { shown: true }) });
  const { nonce } = await bg.send({ kind: 'cs:open', field: 'password', signup: true }, content({ url: 'https://example.com/signup' }));
  assert.deepEqual(await bg.send({ kind: 'dd:generate', nonce }, frame('dropdown')), { ok: true });
  assert.equal(bg.toTabs.at(-1).msg.password, 'Gen3rated-pw');
  assert.deepEqual(bg.toTabs.at(-1).opts, { frameId: 2, documentId: 'doc-a' });
  const res = await bg.send({ kind: 'cs:pending' }, content({ url: 'https://example.com/welcome', frameId: 0 }));
  assert.ok(res.nonce);
  const item = bg.session.get('pending:7');
  assert.equal(item.username, 'new@vu.dev');
  assert.equal(item.url, 'https://example.com/signup');
});

test('popup fill uses the tab URL from chrome.tabs and frame 0', async () => {
  const bg = setup({ vault: VAULT, tabs: { 4: { id: 4, url: 'https://example.com/account' } } });
  const st = await bg.send({ kind: 'pp:status', tabId: 4 }, popup);
  assert.equal(st.state, 'ready');
  assert.equal(st.logins.length, 2);
  assert.deepEqual(await bg.send({ kind: 'pp:fill', tabId: 4, id: 'L1' }, popup), { ok: true });
  const sent = bg.toTabs.at(-1);
  assert.deepEqual(sent.opts, { frameId: 0 });
  assert.equal(sent.msg.origin, 'https://example.com');
  assert.equal(bg.native.at(-1).request.url, 'https://example.com/account');
});

test('pairing stores the token and never returns it', async () => {
  const bg = setup({ token: null });
  const code = await bg.send({ kind: 'pp:pair' }, popup);
  assert.deepEqual(code, { code: '123456' });
  assert.equal(bg.native.at(-1).request.name, 'Chrome on macOS');
  assert.equal(bg.native.at(-1).client_id, '11111111-2222-4333-8444-555555555555');
  assert.equal('token' in bg.native.at(-1), false);
  const st = await bg.send({ kind: 'pp:pair_status' }, popup);
  assert.deepEqual(st, { status: 'approved' });
  assert.equal(bg.local.get('token'), 'tok-new');
});
