import test from 'node:test';
import assert from 'node:assert/strict';
import { createApi } from '../api.js';

function fakeTauri(handler) {
  const invoked = [];
  const listeners = {};
  return {
    invoked,
    listeners,
    core: {
      invoke: async (name, args) => {
        invoked.push([name, args]);
        return handler(name, args);
      },
    },
    event: {
      listen: async (name, cb) => {
        listeners[name] = cb;
        return () => delete listeners[name];
      },
    },
  };
}

test('call wraps the request and returns the reply', async () => {
  const t = fakeTauri(() => ({ type: 'ok' }));
  const api = createApi(t);
  assert.deepEqual(await api.call({ op: 'lock' }), { type: 'ok' });
  assert.deepEqual(t.invoked[0], ['call', { request: { op: 'lock' } }]);
});

test('a rejected invoke becomes an error reply', async () => {
  const api = createApi(fakeTauri(() => { throw 'agent not running'; }));
  assert.deepEqual(await api.call({ op: 'status' }), { type: 'error', code: 'internal', message: 'agent not running' });
  const api2 = createApi(fakeTauri(() => null));
  assert.equal((await api2.call({ op: 'status' })).type, 'error');
});

test('commands use camelCase argument keys', async () => {
  const t = fakeTauri(() => null);
  const api = createApi(t);
  await api.vaultInfo();
  await api.createVault('pw');
  await api.pickCsv();
  await api.importGoogle({ path: '/x.csv', policy: 'skip', dryRun: true, deleteFile: false });
  await api.hideWindow();
  await api.quit();
  await api.openUrl('https://example.com/');
  assert.deepEqual(t.invoked, [
    ['vault_info', undefined],
    ['create_vault', { password: 'pw' }],
    ['pick_csv', undefined],
    ['import_google', { path: '/x.csv', policy: 'skip', dryRun: true, deleteFile: false }],
    ['hide_window', undefined],
    ['quit', undefined],
    ['open_url', { url: 'https://example.com/' }],
  ]);
});

test('create_vault rejections pass through', async () => {
  const api = createApi(fakeTauri(() => { throw 'vault already exists'; }));
  await assert.rejects(api.createVault('x'), (e) => e === 'vault already exists');
});

test('listen hands the payload to the callback', async () => {
  const t = fakeTauri(() => null);
  const api = createApi(t);
  const got = [];
  await api.listen('show-view', (p) => got.push(p));
  t.listeners['show-view']({ event: 'show-view', payload: 'pairing' });
  assert.deepEqual(got, ['pairing']);
});

test('copyText asks the app first, so the clipboard is cleared later', async () => {
  const calls = [];
  const api = createApi({ core: { invoke: async (n, a) => { calls.push([n, a]); return 30; } }, event: { listen: async () => () => {} } }, {});
  assert.equal(await api.copyText('pw'), true);
  assert.deepEqual(calls, [['copy_text', { text: 'pw' }]]);
});

test('copyText falls back to navigator.clipboard when the app refuses', async () => {
  const written = [];
  const failing = { core: { invoke: async () => { throw new Error('no app'); } }, event: { listen: async () => () => {} } };
  const api = createApi(failing, { navigator: { clipboard: { writeText: async (s) => { written.push(s); } } } });
  assert.equal(await api.copyText('ssh-ed25519 AAAA'), true);
  assert.deepEqual(written, ['ssh-ed25519 AAAA']);
  const none = createApi(failing, {});
  assert.equal(await none.copyText('x'), false);
});
