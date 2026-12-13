// One-time nonces that tie an extension frame (the suggestion dropdown or the save
// prompt) to the page frame it was opened for. The content script registers a nonce;
// the background stores the tab, frame and frame URL as it saw them in the content
// script's message (sender.*), never as claimed by anyone. The extension frame passes
// the nonce back, and the first frame of that tab to use it owns it.
// Works as a classic script (globalThis.aikotobaNonces) and as a CommonJS module.
(function (root) {
  'use strict';

  const TTL_MS = 2 * 60 * 1000;
  const NONCE_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

  function createNonceStore({ now = () => Date.now(), makeId, ttlMs = TTL_MS } = {}) {
    if (typeof makeId !== 'function') throw new Error('makeId is required');
    const map = new Map();

    function sweep() {
      const t = now();
      for (const [nonce, entry] of map) if (entry.expires <= t) map.delete(nonce);
    }

    /** entry: {tabId, frameId, documentId?, url, purpose, ...extra}. Returns the nonce. */
    function register(entry) {
      sweep();
      const nonce = makeId();
      map.set(nonce, { ...entry, expires: now() + ttlMs, ownerFrameId: null });
      return nonce;
    }

    /**
     * Look up a nonce for an extension frame. Only a frame in the same tab may use it,
     * and only the first frame that does (so a second copy of the frame, made by the
     * page from the nonce it can see in the iframe's src, gets nothing).
     */
    function claim(nonce, { tabId, frameId, purpose }) {
      if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) return null;
      const entry = map.get(nonce);
      if (!entry) return null;
      if (entry.expires <= now()) {
        map.delete(nonce);
        return null;
      }
      if (entry.tabId !== tabId) return null;
      if (purpose && entry.purpose !== purpose) return null;
      if (entry.ownerFrameId === null) entry.ownerFrameId = frameId;
      else if (entry.ownerFrameId !== frameId) return null;
      return entry;
    }

    /** For the content script that registered it (same tab and frame). */
    function forOpener(nonce, { tabId, frameId }) {
      const entry = map.get(nonce);
      if (!entry || entry.expires <= now()) return null;
      return entry.tabId === tabId && entry.frameId === frameId ? entry : null;
    }

    function remove(nonce) {
      return map.delete(nonce);
    }

    /** Forget nonces matching a predicate (e.g. all of a tab's, when it closes). */
    function removeWhere(pred) {
      for (const [nonce, entry] of map) if (pred(entry)) map.delete(nonce);
    }

    function snapshot() {
      sweep();
      return Object.fromEntries(map);
    }

    function restore(obj) {
      map.clear();
      if (!obj || typeof obj !== 'object') return;
      for (const [nonce, entry] of Object.entries(obj)) {
        if (NONCE_RE.test(nonce) && entry && typeof entry.expires === 'number') map.set(nonce, entry);
      }
      sweep();
    }

    return {
      register,
      claim,
      forOpener,
      remove,
      removeWhere,
      snapshot,
      restore,
      get size() {
        return map.size;
      },
    };
  }

  const api = { createNonceStore, NONCE_RE, TTL_MS };
  root.aikotobaNonces = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
