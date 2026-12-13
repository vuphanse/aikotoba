import test from 'node:test';
import assert from 'node:assert/strict';
import { checkNewPassword, validateEntry, buildNewEntry, buildChanges, isEmptyChanges, fieldsForKind } from '../lib/validate.js';

test('master password needs 12+ characters, typed twice', () => {
  assert.match(checkNewPassword('short', 'short'), /12/);
  assert.match(checkNewPassword('correct horse battery', 'correct horse batterx'), /match/);
  assert.equal(checkNewPassword('correct horse battery', 'correct horse battery'), null);
  // counts characters, not UTF-16 units
  assert.match(checkNewPassword('🔑🔑🔑🔑🔑🔑', '🔑🔑🔑🔑🔑🔑'), /12/);
});

test('title is required', () => {
  assert.ok(validateEntry({ title: '   ' }));
  assert.equal(validateEntry({ title: 'GitHub' }), null);
});

test('new entry keeps only the kind’s non-empty fields', () => {
  assert.deepEqual(
    buildNewEntry({ kind: 'login', title: ' GitHub ', url: 'github.com', username: '', secret: 'pw', totp: '', notes: 'n' }),
    { kind: 'login', title: 'GitHub', url: 'github.com', secret: 'pw', notes: 'n' });
  assert.deepEqual(buildNewEntry({ kind: 'note', title: 'Wifi', url: 'x', secret: 'y', notes: 'code 1234' }), { kind: 'note', title: 'Wifi', notes: 'code 1234' });
  assert.equal(buildNewEntry({ kind: 'bogus', title: 'x' }).kind, 'login');
  assert.deepEqual(fieldsForKind('token'), ['title', 'url', 'username', 'secret', 'notes']);
});

test('edit changes: only what changed, "" clears, TOTP only when typed or removed', () => {
  const original = { kind: 'login', title: 'GitHub', url: 'https://github.com', username: 'vu', secret: 'old', notes: '', has_totp: true };
  const same = { title: 'GitHub', url: 'https://github.com', username: 'vu', secret: 'old', notes: '', totp: '' };
  assert.ok(isEmptyChanges(buildChanges(original, same)));
  assert.deepEqual(buildChanges(original, { ...same, secret: 'new', username: '' }), { username: '', secret: 'new' });
  assert.deepEqual(buildChanges(original, { ...same, totp: ' JBSWY3DPEHPK3PXP ' }), { totp: 'JBSWY3DPEHPK3PXP' });
  assert.deepEqual(buildChanges(original, { ...same, removeTotp: true }), { totp: '' });
  assert.deepEqual(buildChanges({ ...original, has_totp: false }, { ...same, removeTotp: true }), {});
  // fields outside the kind are ignored
  assert.deepEqual(buildChanges({ kind: 'note', title: 'a', notes: 'x' }, { title: 'a', notes: 'y', secret: 'zzz' }), { notes: 'y' });
});
