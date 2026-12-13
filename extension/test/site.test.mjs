import test from 'node:test';
import assert from 'node:assert/strict';
import { lib } from './helpers.mjs';

const S = lib('site.js');

test('siteOf', () => {
  assert.equal(S.siteOf('https://accounts.example.com/login'), 'example.com');
  assert.equal(S.siteOf('https://example.com'), 'example.com');
  assert.equal(S.siteOf('https://www.bbc.co.uk/'), 'bbc.co.uk');
  assert.equal(S.siteOf('https://vu.github.io/x'), 'vu.github.io');
  assert.equal(S.siteOf('http://127.0.0.1:8080/'), '127.0.0.1:8080');
  assert.equal(S.siteOf('http://localhost:3000/'), 'localhost:3000');
  assert.equal(S.siteOf('https://example.com:8443/'), 'example.com:8443');
  assert.equal(S.siteOf('https://example.com:443/'), 'example.com');
  assert.equal(S.siteOf('https://a.b.workers.dev/'), 'b.workers.dev');
  assert.equal(S.siteOf('https://bucket.s3.amazonaws.com/x'), 'bucket.s3.amazonaws.com');
  assert.equal(S.siteOf('https://bucket.s3.eu-west-1.amazonaws.com/'), 'bucket.s3.eu-west-1.amazonaws.com');
  assert.equal(S.siteOf('HTTPS://Login.Example.COM./'), 'example.com');
  assert.equal(S.siteOf('ftp://example.com/'), null);
  assert.equal(S.siteOf('chrome-extension://abc/popup.html'), null);
  assert.equal(S.siteOf('javascript:alert(1)'), null);
  assert.equal(S.siteOf('not a url'), null);
  assert.equal(S.siteOf(undefined), null);
});

test('sameSite', () => {
  assert.ok(S.sameSite('https://a.example.com/', 'https://b.example.com/x'));
  assert.ok(!S.sameSite('https://example.com/', 'https://example.org/'));
  assert.ok(!S.sameSite('https://a.github.io/', 'https://b.github.io/'));
  assert.ok(!S.sameSite('https://example.co.uk/', 'https://other.co.uk/'));
  assert.ok(!S.sameSite('about:blank', 'about:blank'));
  assert.ok(!S.sameSite('https://example.com/', 'https://example.com:8443/'));
});

test('displayHost and isInsecure', () => {
  assert.equal(S.displayHost('https://www.example.com/a'), 'example.com');
  assert.equal(S.displayHost('https://login.example.com/a'), 'login.example.com');
  assert.equal(S.displayHost('https://example.com:8443/a'), 'example.com:8443');
  assert.ok(S.isInsecure('http://example.com/'));
  assert.ok(!S.isInsecure('https://example.com/'));
  assert.ok(!S.isInsecure('file:///etc/passwd'));
});
