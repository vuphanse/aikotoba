// Smoke tests: render each view against a fake agent in a tiny DOM.
import test from 'node:test';
import assert from 'node:assert/strict';
import { installDom, allElements, byText } from './dom-shim.mjs';
import { fakeAgent } from './fakes.mjs';

installDom();
const { searchView } = await import('../views/search.js');
const { detailsView } = await import('../views/details.js');
const { editView } = await import('../views/edit.js');
const { generatorView } = await import('../views/generator.js');
const { pairingView } = await import('../views/pairing.js');
const { settingsView } = await import('../views/settings.js');
const { unlockView } = await import('../views/unlock.js');
const { welcomeView } = await import('../views/welcome.js');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const key = (target) => ({ target: target || document.body });

const STATUS = { type: 'status', version: '0.1.0', protocol: 1, vault: '/Users/x/vault.aiko', vault_exists: true, locked: false, entries: 3, touch_id_available: true, touch_id_enabled: false, touch_id_ready: true, seconds_until_lock: 600, pending_pairings: 0 };

const DETAIL = {
  id: 'aaaa1111', kind: 'login', title: 'GitHub', username: 'vu', url: 'https://github.com', has_secret: true, has_totp: true,
  attachments: [{ id: 'f1', name: 'codes.txt', size: 120 }], updated: 1700000000,
  secret: 'hunter2-very-secret', notes: 'recovery in safe', totp_code: '123456', public_key: null,
};

function setup(agentOpts = {}, apiExtra = {}) {
  const agent = fakeAgent({
    ...agentOpts,
    handlers: {
      get: () => ({ type: 'entry', entry: { ...DETAIL } }),
      totp: () => ({ type: 'totp', code: '654321', remaining_seconds: 17 }),
      remove: () => ({ type: 'ok' }),
      add: () => ({ type: 'added', id: 'newid000' }),
      edit: () => ({ type: 'ok' }),
      pairings: () => ({ type: 'pairings', paired: [{ id: 'p1', name: 'Firefox', added: 1700000000 }], pending: [{ code: '482913', name: 'Chrome', seconds_left: 110 }] }),
      pair_approve: () => ({ type: 'ok' }),
      ssh_keys: () => ({ type: 'ssh_keys', keys: [{ id: 'k', title: 'laptop', public_key: 'ssh-ed25519 AAAA', fingerprint: 'SHA256:abc' }] }),
      audit: () => ({ type: 'audit', checked: 3, reused: [['aaaa1111  GitHub (vu)', 'bbbb2222  Gmail (vu)']], weak: [], duplicates: [] }),
      touch_id_enable: () => ({ type: 'ok' }),
      ...(agentOpts.handlers || {}),
    },
  });
  const log = { go: [], back: 0, reset: [], toasts: [], hidden: 0, opened: [], copied: [], imports: [], after: null };
  const api = {
    call: agent.call,
    copyText: async (t) => { log.copied.push(t); return true; },
    openUrl: async (u) => { log.opened.push(u); },
    pickCsv: async () => '/tmp/passwords.csv',
    importGoogle: async (args) => {
      log.imports.push(args);
      return { read: 3, skipped: 0, result: { type: 'imported', added: args.dryRun ? 1 : 2, duplicates: 1, replaced: 0, empty: 0, conflicts: args.dryRun ? ['aaaa1111  GitHub (vu)'] : [] } };
    },
    createVault: async () => ({ phrase: Array.from({ length: 24 }, (_, i) => `word${i + 1}`) }),
    quit: () => {},
    ...apiExtra,
  };
  const ctx = {
    api,
    call: agent.call,
    state: { search: { query: '', selectedId: null } },
    go: (n, p, o) => log.go.push([n, p, o]),
    back: () => { log.back += 1; },
    reset: (n, p) => log.reset.push([n, p]),
    toast: (t, o) => log.toasts.push([t, !!(o && o.error)]),
    hide: () => { log.hidden += 1; },
    status: () => STATUS,
    refreshStatus: async () => STATUS,
    afterUnlock: async (n) => { log.after = n || 'search'; },
  };
  return { agent, ctx, log };
}

const rows = (el) => allElements(el).filter((e) => e.classList.contains('row'));

test('search: lists, moves, copies with Enter and hides', async () => {
  const { agent, ctx, log } = setup();
  const v = searchView(ctx, { fresh: true });
  await sleep(5);
  assert.equal(rows(v.el).length, 3);
  assert.ok(rows(v.el)[0].classList.contains('selected'));
  assert.match(v.el.textContent, /vu · github\.com/);
  assert.match(v.el.textContent, /2FA/);
  assert.equal(v.onKey('ArrowDown', key()), true);
  assert.ok(rows(v.el)[1].classList.contains('selected'));
  v.onKey('Enter', key());
  await sleep(5);
  assert.deepEqual(agent.requests.at(-1), { op: 'copy', query: 'bbbb2222', field: 'password' });
  assert.deepEqual(log.toasts.at(-1), ['Password copied, clears in 30 s', false]);
  assert.equal(log.hidden, 1);
  v.onKey('Mod+T', key());
  await sleep(5);
  assert.equal(log.toasts.at(-1)[1], true, 'Gmail has no TOTP');
  v.onKey('Mod+O', key());
  await sleep(5);
  assert.deepEqual(log.opened, ['https://mail.google.com/']);
  v.onKey('Mod+I', key());
  await sleep(5);
  assert.deepEqual(log.go.at(-1).slice(0, 2), ['details', { id: 'bbbb2222' }]);
  v.destroy();
});

test('search: typing filters, Esc clears then hides', async () => {
  const { ctx, log } = setup();
  const v = searchView(ctx, { fresh: true });
  await sleep(5);
  const input = v.el.querySelector('input');
  input.value = 'wifi';
  input.dispatch('input');
  assert.equal(ctx.state.search.query, 'wifi');
  await sleep(120);
  assert.equal(rows(v.el).length, 1);
  v.onKey('Shift+Enter', key(input));
  await sleep(5);
  assert.match(log.toasts.at(-1)[0], /no username/);
  v.onKey('Escape', key(input));
  await sleep(5);
  assert.equal(input.value, '');
  assert.equal(rows(v.el).length, 3);
  assert.equal(log.hidden, 0);
  v.onKey('Escape', key(input));
  assert.equal(log.hidden, 1);
  // → only opens details when the caret is at the end of the query
  input.value = 'gi';
  input.selectionStart = input.selectionEnd = 1;
  assert.equal(v.onKey('ArrowRight', key(input)), false);
  v.destroy();
});

test('search: empty vault and errors', async () => {
  const { ctx } = setup({ entries: [] });
  const v = searchView(ctx, { fresh: true });
  await sleep(5);
  assert.match(v.el.textContent, /vault is empty/);
  v.destroy();
  const locked = setup({ locked: true });
  const w = searchView(locked.ctx, {});
  await sleep(5);
  assert.match(w.el.textContent, /locked/);
  w.destroy();
});

test('details: masked secret, reveal, TOTP, copy, delete', async () => {
  const { agent, ctx, log } = setup();
  const v = detailsView(ctx, { id: 'aaaa1111' });
  await sleep(10);
  const text = v.el.textContent;
  assert.ok(!text.includes('hunter2'), 'secret hidden by default');
  assert.match(text, /codes\.txt/);
  assert.match(text, /recovery in safe/);
  assert.match(text, /654 321/);
  assert.match(text, /17 s/);
  byText(v.el, 'Show', 'button').click();
  assert.match(v.el.textContent, /hunter2-very-secret/);
  byText(v.el, 'Hide', 'button').click();
  assert.ok(!v.el.textContent.includes('hunter2'));
  v.onKey('Enter', key());
  await sleep(5);
  assert.deepEqual(agent.requests.at(-1), { op: 'copy', query: 'aaaa1111', field: 'password' });
  v.onKey('Mod+T', key());
  await sleep(5);
  assert.deepEqual(agent.requests.at(-1), { op: 'copy', query: 'aaaa1111', field: 'totp' });
  assert.equal(v.onKey('Enter', { target: { tagName: 'BUTTON' } }), false, 'Enter on a button presses it');
  v.onKey('Mod+Backspace', key());
  assert.match(v.el.textContent, /can’t be undone/);
  byText(v.el, 'Delete', 'button').click();
  await sleep(5);
  assert.deepEqual(agent.requests.at(-1), { op: 'remove', id: 'aaaa1111' });
  assert.equal(log.reset.at(-1)[0], 'search');
  v.onKey('Escape', key());
  assert.equal(log.back, 1);
  v.destroy();
  assert.equal(v.el.textContent, '');
});

test('edit: add a login', async () => {
  const { agent, ctx, log } = setup();
  const v = editView(ctx, {});
  await sleep(5);
  const form = v.el.querySelector('form');
  form.dispatch('submit');
  await sleep(5);
  assert.match(v.el.textContent, /Give it a title/);
  const inputs = v.el.querySelectorAll('input');
  inputs[0].value = 'Example';
  inputs[1].value = 'example.com';
  inputs[3].value = 'pw-123';
  form.dispatch('submit');
  await sleep(5);
  assert.deepEqual(agent.requests.at(-1), { op: 'add', entry: { kind: 'login', title: 'Example', url: 'example.com', secret: 'pw-123' } });
  assert.deepEqual(log.go.at(-1), ['details', { id: 'newid000' }, { replace: true }]);
  v.destroy();
});

test('edit: inline generator in site mode, then save only changes', async () => {
  const { agent, ctx, log } = setup();
  const v = editView(ctx, { id: 'aaaa1111' });
  await sleep(5);
  const inputs = v.el.querySelectorAll('input');
  assert.equal(inputs[0].value, 'GitHub');
  byText(v.el, 'Generate', 'button').click();
  await sleep(5);
  const gen = agent.requests.find((r) => r.op === 'generate');
  assert.deepEqual(gen.spec, { mode: 'site', site: 'github.com' });
  byText(v.el, 'Use password', 'button').click();
  v.el.querySelector('form').dispatch('submit');
  await sleep(5);
  const edit = agent.requests.at(-1);
  assert.equal(edit.op, 'edit');
  assert.equal(edit.id, 'aaaa1111');
  assert.deepEqual(Object.keys(edit.changes), ['secret']);
  assert.equal(log.back, 1);
  v.destroy();
});

test('generator view: tabs and entropy word', async () => {
  const { agent, ctx, log } = setup({ handlers: { generate: (r) => ({ type: 'generated', password: 'abc', bits: r.spec.mode === 'pin' ? 19.9 : 85 }) } });
  const v = generatorView(ctx);
  await sleep(5);
  assert.deepEqual(agent.requests.at(-1).spec.mode, 'random');
  assert.match(v.el.textContent, /85 bits · strong/);
  byText(v.el, 'PIN', 'button').click();
  await sleep(5);
  assert.deepEqual(agent.requests.at(-1).spec, { mode: 'pin', length: 6 });
  assert.match(v.el.textContent, /20 bits · weak/);
  byText(v.el, 'Copy', 'button').click();
  await sleep(5);
  assert.deepEqual(log.copied, ['abc']);
  v.onKey('Escape', key());
  assert.equal(log.back, 1);
  v.destroy();
});

test('pairing: shows the code, highlights the newest, approves', async () => {
  const { agent, ctx, log } = setup();
  const v = pairingView(ctx, { highlightNewest: true });
  await sleep(5);
  assert.match(v.el.textContent, /482 913/);
  assert.match(v.el.textContent, /Firefox/);
  assert.ok(v.el.querySelector('.pair-card').classList.contains('highlight'));
  byText(v.el, 'Approve', 'button').click();
  await sleep(5);
  assert.ok(agent.requests.some((r) => r.op === 'pair_approve' && r.code === '482913'));
  assert.equal(log.toasts.at(-1)[0], 'Browser paired');
  v.destroy();
});

test('settings: loads, saves, previews and runs an import, audits', async () => {
  const { agent, ctx, log } = setup();
  const v = settingsView(ctx);
  await sleep(10);
  const nums = v.el.querySelectorAll('input').filter((i) => i.type === 'number');
  assert.equal(String(nums[0].value), '10');
  nums[0].value = '15';
  v.el.querySelector('form').dispatch('submit');
  await sleep(5);
  const set = agent.requests.find((r) => r.op === 'set_settings');
  assert.equal(set.settings.auto_lock_minutes, 15);
  assert.match(v.el.textContent, /Saved\./);
  assert.match(v.el.textContent, /SHA256:abc/);
  assert.match(v.el.textContent, /14 days/);

  byText(v.el, 'Choose CSV…', 'button').click();
  await sleep(5);
  assert.deepEqual(log.imports[0], { path: '/tmp/passwords.csv', policy: 'skip', dryRun: true, deleteFile: false });
  assert.match(v.el.textContent, /1 would be added, 1 already there, 1 with a different password:/);
  assert.match(v.el.textContent, /GitHub \(vu\)/);
  byText(v.el, 'Import', 'button').click();
  await sleep(5);
  assert.deepEqual(log.imports[1], { path: '/tmp/passwords.csv', policy: 'keep-both', dryRun: false, deleteFile: true });
  assert.match(v.el.textContent, /Done: 2 items added/);

  byText(v.el, 'Run audit', 'button').click();
  await sleep(5);
  assert.match(v.el.textContent, /Same password \(2\)/);
  byText(v.el, 'Gmail (vu)', 'button').click();
  assert.deepEqual(log.reset.at(-1), ['search', { query: 'Gmail' }]);
  v.destroy();
});

test('unlock: wrong password, then right', async () => {
  const { ctx, log } = setup({ locked: true });
  const v = unlockView(ctx, { next: 'pairing' });
  const pw = v.el.querySelector('input');
  const form = v.el.querySelector('form');
  assert.equal(byText(v.el, 'Unlock with Touch ID', 'button').hidden, false);
  pw.value = 'nope';
  form.dispatch('submit');
  await sleep(5);
  assert.match(v.el.textContent, /Wrong password/);
  pw.value = 'correct horse battery';
  form.dispatch('submit');
  await sleep(5);
  assert.equal(log.after, 'pairing');
  assert.equal(pw.value, '');
  v.destroy();
});

test('welcome: creates a vault and shows 24 words once', async () => {
  const { ctx, log } = setup();
  const v = welcomeView(ctx, { path: '/Users/x/vault.aiko' });
  const [a, b] = v.el.querySelectorAll('input');
  a.value = 'short';
  b.value = 'short';
  v.el.querySelector('form').dispatch('submit');
  await sleep(5);
  assert.match(v.el.textContent, /12 characters/);
  a.value = 'correct horse battery';
  b.value = 'correct horse battery';
  v.el.querySelector('form').dispatch('submit');
  await sleep(5);
  const words = v.el.querySelectorAll('li');
  assert.equal(words.length, 24);
  assert.match(words[23].textContent, /24word24/);
  const cont = byText(v.el, 'Continue', 'button');
  assert.equal(cont.disabled, true);
  const box = v.el.querySelector('input');
  box.checked = true;
  box.dispatch('change');
  assert.equal(cont.disabled, false);
  cont.click();
  assert.equal(log.reset.at(-1)[0], 'search');
  v.destroy();
});
