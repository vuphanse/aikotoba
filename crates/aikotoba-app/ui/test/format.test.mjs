import test from 'node:test';
import assert from 'node:assert/strict';
import { hostOf, openableUrl, strengthOf, entropyText, formatSeconds, formatBytes, formatCode, badgesFor, subtitleFor, toDate, secretLabel, kindLabel } from '../lib/format.js';

test('hostOf handles full URLs, bare domains and junk', () => {
  assert.equal(hostOf('https://www.github.com/login'), 'github.com');
  assert.equal(hostOf('accounts.google.com'), 'accounts.google.com');
  assert.equal(hostOf('http://localhost:8080/x'), 'localhost');
  assert.equal(hostOf(''), '');
  assert.equal(hostOf(null), '');
  assert.equal(hostOf('not a url at all'), '');
});

test('openableUrl allows only http and https', () => {
  assert.equal(openableUrl('example.com'), 'https://example.com/');
  assert.equal(openableUrl('http://a.b/c?d=1'), 'http://a.b/c?d=1');
  assert.equal(openableUrl('javascript:alert(1)'), null);
  assert.equal(openableUrl('file:///etc/passwd'), null);
  assert.equal(openableUrl('ftp://x.y'), null);
  assert.equal(openableUrl(''), null);
});

test('strength thresholds: weak < 60, good < 80, strong >= 80', () => {
  assert.equal(strengthOf(0).word, 'weak');
  assert.equal(strengthOf(59.9).word, 'weak');
  assert.equal(strengthOf(60).word, 'good');
  assert.equal(strengthOf(79.99).word, 'good');
  assert.equal(strengthOf(80).word, 'strong');
  assert.equal(strengthOf(130).level, 2);
  assert.equal(entropyText(64.6), '65 bits · good');
});

test('formatSeconds', () => {
  assert.equal(formatSeconds(null), '');
  assert.equal(formatSeconds(undefined), '');
  assert.equal(formatSeconds(0), '0 s');
  assert.equal(formatSeconds(45), '45 s');
  assert.equal(formatSeconds(65), '1:05');
  assert.equal(formatSeconds(600), '10:00');
  assert.equal(formatSeconds(3723), '1:02:03');
  assert.equal(formatSeconds(-3), '0 s');
});

test('formatBytes', () => {
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(2048), '2.0 KB');
  assert.equal(formatBytes(50 * 1024), '50 KB');
  assert.equal(formatBytes(3 * 1024 * 1024), '3.0 MB');
});

test('formatCode groups pairing codes', () => {
  assert.equal(formatCode('123456'), '123 456');
  assert.equal(formatCode('12345678'), '1234 5678');
  assert.equal(formatCode('1234'), '1234');
  assert.equal(formatCode(' 12 34 56 '), '123 456');
});

test('toDate takes unix seconds, ms and ISO strings', () => {
  assert.equal(toDate(1700000000).getTime(), 1700000000000);
  assert.equal(toDate(1700000000000).getTime(), 1700000000000);
  assert.equal(toDate('2024-01-02T00:00:00Z').getUTCFullYear(), 2024);
  assert.equal(toDate(null), null);
  assert.equal(toDate('nope'), null);
});

test('badges and subtitle for result rows', () => {
  const e = { kind: 'login', title: 'GitHub', username: 'vu', url: 'https://github.com', has_totp: true, attachments: [{ id: 'a' }] };
  assert.deepEqual(badgesFor(e).map((b) => b.text), ['2FA', '1 file']);
  assert.deepEqual(badgesFor({ kind: 'ssh', attachments: [] }).map((b) => b.text), ['ssh']);
  assert.deepEqual(badgesFor({ kind: 'token' }).map((b) => b.text), ['token']);
  assert.deepEqual(badgesFor({ kind: 'note' }).map((b) => b.text), ['note']);
  assert.equal(subtitleFor(e), 'vu · github.com');
  assert.equal(subtitleFor({ title: 'x' }), '');
  assert.equal(secretLabel('token'), 'Token');
  assert.equal(secretLabel('login'), 'Password');
  assert.equal(kindLabel('ssh'), 'SSH key');
});
