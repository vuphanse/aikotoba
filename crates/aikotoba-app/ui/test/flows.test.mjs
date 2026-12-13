import test from 'node:test';
import assert from 'node:assert/strict';
import { copyField, copiedText, missingFieldText, unlock, saveSettings, generate, importDryRun, importForReal } from '../lib/flows.js';
import { fakeAgent, ENTRIES } from './fakes.mjs';

test('copy toast says what and when it clears', async () => {
  const agent = fakeAgent();
  const r = await copyField(agent.call, 'aaaa1111', 'password');
  assert.deepEqual(r, { ok: true, text: 'Password copied, clears in 30 s' });
  assert.deepEqual(agent.requests[0], { op: 'copy', query: 'aaaa1111', field: 'password' });
  assert.equal(copiedText('totp', { clear_after_seconds: 0 }), 'Code copied');
  const bad = await copyField(agent.call, 'nope', 'username');
  assert.equal(bad.ok, false);
  assert.equal(bad.code, 'not_found');
});

test('missing field messages', () => {
  assert.equal(missingFieldText(ENTRIES[0], 'totp'), null);
  assert.match(missingFieldText(ENTRIES[1], 'totp'), /no 2FA/);
  assert.match(missingFieldText(ENTRIES[2], 'password'), /no password/);
  assert.match(missingFieldText(null, 'password'), /Nothing/);
});

test('unlock accepts ok or status replies and flags a wrong password', async () => {
  const agent = fakeAgent({ locked: true });
  const bad = await unlock(agent.call, 'nope');
  assert.equal(bad.ok, false);
  assert.equal(bad.wrongPassword, true);
  assert.deepEqual(await unlock(agent.call, 'correct horse battery'), { ok: true });
  assert.deepEqual(await unlock(async () => ({ type: 'ok' }), 'x'), { ok: true });
});

test('saveSettings re-reads when set answers ok', async () => {
  const agent = fakeAgent();
  const s = await saveSettings(agent.call, { auto_lock_minutes: 5, clipboard_clear_seconds: 20, hotkey: 'Alt+Space', lock_on_sleep: false });
  assert.equal(s.auto_lock_minutes, 5);
  assert.deepEqual(agent.requests.map((r) => r.op), ['set_settings', 'get_settings']);
  const direct = await saveSettings(async (req) => ({ type: 'settings', settings: req.settings }), { hotkey: 'Alt+K' });
  assert.equal(direct.hotkey, 'Alt+K');
  await assert.rejects(saveSettings(async () => ({ type: 'error', code: 'invalid', message: 'the shortcut cannot be empty' }), {}), /shortcut/);
});

test('generate passes the spec through', async () => {
  const agent = fakeAgent();
  assert.deepEqual(await generate(agent.call, { mode: 'pin', length: 6 }), { password: 'xxxxxx', bits: 99 });
  assert.deepEqual(agent.requests[0], { op: 'generate', spec: { mode: 'pin', length: 6 } });
});

test('import: dry run uses policy skip, the real one passes the choice', async () => {
  const calls = [];
  const importGoogle = async (args) => {
    calls.push(args);
    return { read: 1, skipped: 0, result: { type: 'imported', added: 1, duplicates: 0, replaced: 0, empty: 0, conflicts: [] } };
  };
  await importDryRun(importGoogle, '/tmp/p.csv');
  await importForReal(importGoogle, '/tmp/p.csv', 'replace', true);
  assert.deepEqual(calls, [
    { path: '/tmp/p.csv', policy: 'skip', dryRun: true, deleteFile: false },
    { path: '/tmp/p.csv', policy: 'replace', dryRun: false, deleteFile: true },
  ]);
});
