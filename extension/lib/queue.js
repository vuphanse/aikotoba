// One persistent native messaging port with a FIFO queue of pending requests.
// The host answers every message with exactly one reply, in order, so the oldest
// pending request owns the next reply. Works as a classic script
// (globalThis.aikotobaQueue) and as a CommonJS module for the tests.
(function (root) {
  'use strict';

  const DEFAULT_TIMEOUT_MS = 130 * 1000; // Touch ID can take a while.

  function nativeError(code, message) {
    const e = new Error(message);
    e.code = code;
    return e;
  }

  /** Map chrome.runtime.lastError's text after a disconnect to our error codes. */
  function disconnectError(message) {
    const text = String(message || '');
    // "Specified native messaging host not found." or "Access to the specified native
    // messaging host is forbidden." both mean the host manifest isn't installed right.
    if (/not found|forbidden|invalid native messaging host/i.test(text)) {
      return nativeError('host_missing', text || 'native messaging host not found');
    }
    return nativeError('unavailable', text || 'the aikotoba host disconnected');
  }

  /**
   * connect(): returns a Port-like object {postMessage, disconnect, onMessage, onDisconnect}.
   * lastError(): returns chrome.runtime.lastError (read inside onDisconnect).
   */
  function createNativeClient({
    connect,
    lastError = () => undefined,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    setTimer = setTimeout,
    clearTimer = clearTimeout,
  }) {
    let port = null;
    let pending = [];

    function rejectAll(err) {
      const list = pending;
      pending = [];
      for (const entry of list) {
        clearTimer(entry.timer);
        entry.reject(err);
      }
    }

    // Drop the port ourselves (timeout or send failure). Any reply still in flight
    // would be matched to the wrong request, so everything pending fails and the
    // next request opens a fresh port.
    function drop(err) {
      const p = port;
      port = null;
      if (p) {
        try {
          p.disconnect();
        } catch {
          // already gone
        }
      }
      rejectAll(err);
    }

    function open() {
      const p = connect();
      p.onMessage.addListener((msg) => {
        if (p !== port) return;
        const entry = pending.shift();
        if (!entry) return; // unsolicited; ignore
        clearTimer(entry.timer);
        entry.resolve(msg);
      });
      p.onDisconnect.addListener(() => {
        const le = lastError(); // always read it, so Chrome doesn't log it as unchecked
        if (p !== port) return;
        port = null;
        rejectAll(disconnectError(le && le.message));
      });
      return p;
    }

    function send(message) {
      return new Promise((resolve, reject) => {
        if (!port) {
          try {
            port = open();
          } catch (e) {
            port = null;
            reject(disconnectError(e && e.message));
            return;
          }
        }
        const entry = { resolve, reject, timer: null };
        entry.timer = setTimer(
          () => drop(nativeError('unavailable', 'aikotoba did not answer in time')),
          timeoutMs,
        );
        pending.push(entry);
        try {
          port.postMessage(message);
        } catch (e) {
          drop(nativeError('unavailable', (e && e.message) || 'could not reach the aikotoba host'));
        }
      });
    }

    return {
      send,
      close: () => drop(nativeError('unavailable', 'closed')),
      get pendingCount() {
        return pending.length;
      },
      get connected() {
        return port !== null;
      },
    };
  }

  const api = { createNativeClient, disconnectError, nativeError, DEFAULT_TIMEOUT_MS };
  root.aikotobaQueue = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
