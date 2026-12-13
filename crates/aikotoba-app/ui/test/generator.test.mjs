import test from 'node:test';
import assert from 'node:assert/strict';
import { defaultSpec, siteSpec, normalizeSpec, validateSpec } from '../lib/generator.js';

test('default specs match the agent protocol', () => {
  assert.deepEqual(defaultSpec('random'), { mode: 'random', length: 20, lowercase: true, uppercase: true, digits: true, symbols: true, avoid_ambiguous: false });
  assert.deepEqual(defaultSpec('passphrase'), { mode: 'passphrase', words: 5, separator: '-', capitalize: false, add_digit: false });
  assert.deepEqual(defaultSpec('pin'), { mode: 'pin', length: 6 });
  const a = defaultSpec('pin');
  a.length = 99;
  assert.equal(defaultSpec('pin').length, 6, 'defaults are copied');
});

test('site spec uses the host', () => {
  assert.deepEqual(siteSpec('https://www.apple.com/account'), { mode: 'site', site: 'apple.com' });
  assert.equal(siteSpec(''), null);
});

test('normalize clamps numbers', () => {
  assert.equal(normalizeSpec({ mode: 'random', length: 3 }).length, 8);
  assert.equal(normalizeSpec({ mode: 'random', length: '500' }).length, 128);
  assert.equal(normalizeSpec({ mode: 'passphrase', words: 'x', separator: null }).words, 3);
  assert.equal(normalizeSpec({ mode: 'passphrase', words: 7, separator: null }).separator, '');
  assert.equal(normalizeSpec({ mode: 'pin', length: 30 }).length, 16);
});

test('validate needs a character class', () => {
  assert.ok(validateSpec({ mode: 'random', length: 20, lowercase: false, uppercase: false, digits: false, symbols: false }));
  assert.equal(validateSpec(defaultSpec('random')), null);
  assert.ok(validateSpec({ mode: 'site', site: '' }));
  assert.ok(validateSpec(null));
});
