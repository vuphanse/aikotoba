import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { lib } from './helpers.mjs';

const V = lib('validate.js');
const { createNonceStore } = lib('nonces.js');
const EXT = 'pfejnincklckmdnippbcoeccbepgaifh';
const N = '0f8fad5b-d9cb-469f-a165-70867728950e';

const contentSender = { id: EXT, url: 'https://example.com/login', tab: { id: 7 }, frameId: 0, documentId: 'doc1' };
const dropdownSender = { id: EXT, url: `chrome-extension://${EXT}/frames/dropdown.html#${N}`, tab: { id: 7 }, frameId: 3 };
const popupSender = { id: EXT, url: `chrome-extension://${EXT}/popup/popup.html` };

test('classifySender recognises our own contexts only', () => {
  assert.deepEqual(V.classifySender(contentSender, EXT), {
    role: 'content', tabId: 7, frameId: 0, documentId: 'doc1', url: 'https://example.com/login',
  });
  assert.deepEqual(V.classifySender(dropdownSender, EXT), { role: 'dropdown', tabId: 7, frameId: 3 });
  assert.deepEqual(V.classifySender({ ...dropdownSender, url: `chrome-extension://${EXT}/frames/save.html` }, EXT), {
    role: 'save', tabId: 7, frameId: 3,
  });
  assert.deepEqual(V.classifySender(popupSender, EXT), { role: 'popup' });

  // Another extension, or no id.
  assert.equal(V.classifySender({ ...contentSender, id: 'other' }, EXT), null);
  assert.equal(V.classifySender({ ...contentSender, id: undefined }, EXT), null);
  // Content script without a tab or frame, or on a non-web page.
  assert.equal(V.classifySender({ ...contentSender, tab: undefined }, EXT), null);
  assert.equal(V.classifySender({ ...contentSender, frameId: undefined }, EXT), null);
  assert.equal(V.classifySender({ ...contentSender, url: 'file:///x' }, EXT), null);
  // Our frame opened as a top-level tab, or outside a tab.
  assert.equal(V.classifySender({ ...dropdownSender, frameId: 0 }, EXT), null);
  assert.equal(V.classifySender({ ...dropdownSender, tab: undefined }, EXT), null);
  // The popup page opened in a tab isn't the popup.
  assert.equal(V.classifySender({ ...popupSender, tab: { id: 1 }, frameId: 0 }, EXT), null);
  // Some other extension page.
  assert.equal(V.classifySender({ ...popupSender, url: `chrome-extension://${EXT}/other.html` }, EXT), null);
  // Another extension's frame pretending to be ours.
  assert.equal(V.classifySender({ ...dropdownSender, url: `chrome-extension://zzzz/frames/dropdown.html` }, EXT), null);
  assert.equal(V.classifySender(null, EXT), null);
});

test('checkMessage enforces kind per role and field types', () => {
  assert.equal(V.checkMessage('content', { kind: 'cs:open', field: 'password', signup: true }), null);
  assert.ok(V.checkMessage('content', { kind: 'cs:open', field: 'credit-card', signup: true }));
  assert.ok(V.checkMessage('content', { kind: 'cs:open', field: 'password' })); // missing signup
  // Content scripts can't ask for logins or fills.
  assert.ok(V.checkMessage('content', { kind: 'dd:fill', nonce: N, id: 'x' }));
  assert.ok(V.checkMessage('content', { kind: 'pp:fill', tabId: 1, id: 'x' }));
  // A content script can't name the URL to use.
  assert.ok(V.checkMessage('content', { kind: 'cs:submit', username: 'a', password: 'b', formKind: 'login', url: 'https://evil.example/' }));
  assert.equal(V.checkMessage('content', { kind: 'cs:submit', username: null, password: 'b', formKind: 'login' }), null);
  assert.ok(V.checkMessage('content', { kind: 'cs:submit', username: null, password: '', formKind: 'login' }));
  assert.ok(V.checkMessage('content', { kind: 'cs:submit', username: null, password: 'x'.repeat(5000), formKind: 'login' }));
  // Frames must carry a well-formed nonce.
  assert.equal(V.checkMessage('dropdown', { kind: 'dd:fill', nonce: N, id: 'abc' }), null);
  assert.ok(V.checkMessage('dropdown', { kind: 'dd:fill', id: 'abc' }));
  assert.ok(V.checkMessage('dropdown', { kind: 'dd:fill', nonce: 'guess', id: 'abc' }));
  assert.ok(V.checkMessage('dropdown', { kind: 'sp:save', nonce: N }));
  assert.ok(V.checkMessage('save', { kind: 'dd:fill', nonce: N, id: 'abc' }));
  assert.ok(V.checkMessage('dropdown', { kind: 'dd:resize', nonce: N, height: Infinity }));
  assert.equal(V.checkMessage('popup', { kind: 'pp:status', tabId: null }), null);
  assert.ok(V.checkMessage('popup', { kind: 'pp:fill', tabId: -1, id: 'a' }));
  assert.ok(V.checkMessage('popup', { kind: 'toString' }));
  assert.ok(V.checkMessage('popup', null));
  assert.ok(V.checkMessage('popup', []));
});

test('authorize combines both checks', () => {
  assert.equal(V.authorize({ kind: 'cs:pending' }, contentSender, EXT).ok, true);
  assert.equal(V.authorize({ kind: 'cs:pending' }, { ...contentSender, id: 'x' }, EXT).ok, false);
  assert.equal(V.authorize({ kind: 'pp:pair' }, contentSender, EXT).ok, false);
});

test('nonces bind to a tab and to the first frame that uses them', () => {
  let t = 1000;
  const store = createNonceStore({ now: () => t, makeId: randomUUID });
  const nonce = store.register({ purpose: 'dropdown', tabId: 7, frameId: 0, url: 'https://example.com/' });
  assert.equal(store.claim(nonce, { tabId: 8, frameId: 3, purpose: 'dropdown' }), null); // other tab
  assert.equal(store.claim(nonce, { tabId: 7, frameId: 3, purpose: 'save' }), null); // other purpose
  assert.equal(store.claim(nonce, { tabId: 7, frameId: 3, purpose: 'dropdown' }).url, 'https://example.com/');
  assert.equal(store.claim(nonce, { tabId: 7, frameId: 4, purpose: 'dropdown' }), null); // second frame
  assert.ok(store.claim(nonce, { tabId: 7, frameId: 3, purpose: 'dropdown' })); // owner again
  assert.equal(store.claim('not-a-nonce', { tabId: 7, frameId: 3 }), null);
  assert.equal(store.claim(randomUUID(), { tabId: 7, frameId: 3 }), null);
  // Only the opener's frame may close it.
  assert.equal(store.forOpener(nonce, { tabId: 7, frameId: 1 }), null);
  assert.ok(store.forOpener(nonce, { tabId: 7, frameId: 0 }));
  // Expiry after two minutes.
  t += 2 * 60 * 1000;
  assert.equal(store.claim(nonce, { tabId: 7, frameId: 3, purpose: 'dropdown' }), null);
  assert.equal(store.size, 0);
});

test('nonce store survives a snapshot/restore and removes by predicate', () => {
  const store = createNonceStore({ makeId: randomUUID });
  const a = store.register({ purpose: 'dropdown', tabId: 1, frameId: 0 });
  const b = store.register({ purpose: 'save', tabId: 2, frameId: 0 });
  const copy = createNonceStore({ makeId: randomUUID });
  copy.restore(JSON.parse(JSON.stringify(store.snapshot())));
  assert.ok(copy.claim(a, { tabId: 1, frameId: 5, purpose: 'dropdown' }));
  copy.removeWhere((e) => e.tabId === 2);
  assert.equal(copy.claim(b, { tabId: 2, frameId: 5, purpose: 'save' }), null);
  copy.restore({ bogus: { expires: Date.now() + 1000 } });
  assert.equal(copy.size, 0);
});
