import test from 'node:test';
import assert from 'node:assert/strict';
import { ensure, ReplyError, errorText, isError } from '../lib/reply.js';

test('ensure returns matching replies and throws on errors', () => {
  const r = { type: 'entries', entries: [] };
  assert.equal(ensure(r, 'entries'), r);
  assert.equal(ensure({ type: 'ok' }, 'settings', 'ok').type, 'ok');
  assert.throws(() => ensure({ type: 'error', code: 'locked', message: 'the vault is locked' }, 'entries'), (e) => e instanceof ReplyError && e.code === 'locked');
  assert.throws(() => ensure({ type: 'weird' }, 'entries'), (e) => e.code === 'internal');
  assert.throws(() => ensure(null, 'entries'), ReplyError);
});

test('errorText is friendly', () => {
  assert.equal(errorText({ type: 'error', code: 'wrong_password', message: 'wrong password' }), 'Wrong password.');
  assert.equal(errorText({ type: 'error', code: 'invalid', message: 'the new master password needs at least 12 characters' }), 'The new master password needs at least 12 characters.');
  assert.equal(errorText('cannot read file'), 'Cannot read file');
  assert.equal(errorText(new Error('boom')), 'Boom.');
  assert.equal(errorText(null), 'Something went wrong.');
  assert.equal(isError({ type: 'error' }), true);
  assert.equal(isError({ type: 'ok' }), false);
});
