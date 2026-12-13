// Who sent a runtime message, and is the message well formed?
// The background trusts only what Chrome puts in `sender` (tab, frame, URL), never a
// URL or id inside the message. Works as a classic script (globalThis.aikotobaValidate)
// and as a CommonJS module for the tests.
(function (root) {
  'use strict';

  const NONCE_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

  const isNonce = (v) => typeof v === 'string' && NONCE_RE.test(v);
  const isBool = (v) => typeof v === 'boolean';
  const isTabId = (v) => Number.isInteger(v) && v >= 0;
  const str = (min, max) => (v) => typeof v === 'string' && v.length >= min && v.length <= max;
  const optStr = (max) => (v) => v === null || (typeof v === 'string' && v.length <= max);
  const oneOf = (...values) => (v) => values.includes(v);
  const num = (min, max) => (v) => typeof v === 'number' && Number.isFinite(v) && v >= min && v <= max;

  const id = str(1, 200);
  const nonceOnly = { nonce: isNonce };
  const resize = { nonce: isNonce, height: num(0, 2000) };

  // Every message kind, which sender role may send it, and its fields.
  const SCHEMAS = {
    content: {
      'cs:open': { field: oneOf('username', 'password', 'otp'), signup: isBool },
      'cs:close': nonceOnly,
      'cs:submit': {
        username: optStr(512),
        password: str(1, 4096),
        formKind: oneOf('login', 'signup', 'change'),
      },
      'cs:username': { username: str(1, 512) },
      'cs:pending': {},
      'cs:close-save': nonceOnly,
    },
    dropdown: {
      'dd:init': nonceOnly,
      'dd:fill': { nonce: isNonce, id },
      'dd:generate': nonceOnly,
      'dd:unlock': nonceOnly,
      'dd:close': nonceOnly,
      'dd:resize': resize,
    },
    save: {
      'sp:init': nonceOnly,
      'sp:save': nonceOnly,
      'sp:dismiss': nonceOnly,
      'sp:never': nonceOnly,
      'sp:unlock': nonceOnly,
      'sp:close': nonceOnly,
      'sp:resize': resize,
    },
    popup: {
      'pp:status': { tabId: (v) => v === null || isTabId(v) },
      'pp:pair': {},
      'pp:pair_status': {},
      'pp:unlock': {},
      'pp:fill': { tabId: isTabId, id },
      'pp:generate': { tabId: isTabId },
    },
  };

  const FRAME_PAGES = {
    '/frames/dropdown.html': 'dropdown',
    '/frames/save.html': 'save',
  };

  /**
   * Classify a runtime.onMessage sender:
   *   {role:'content', tabId, frameId, documentId, url}  a content script in a web page
   *   {role:'dropdown'|'save', tabId, frameId}            our frame inside a web page
   *   {role:'popup'}                                       the toolbar popup
   *   null                                                 anything else
   */
  function classifySender(sender, extensionId) {
    if (!sender || typeof sender !== 'object' || !extensionId || sender.id !== extensionId) return null;
    const url = typeof sender.url === 'string' ? sender.url : '';
    const extOrigin = `chrome-extension://${extensionId}/`;
    const tabId = sender.tab && sender.tab.id;
    const inTab = isTabId(tabId) && Number.isInteger(sender.frameId) && sender.frameId >= 0;

    if (url.startsWith(extOrigin)) {
      let path;
      try {
        path = new URL(url).pathname;
      } catch {
        return null;
      }
      if (path === '/popup/popup.html') {
        // The real popup has no tab. The same page opened in a tab is not the popup.
        return sender.tab ? null : { role: 'popup' };
      }
      const role = FRAME_PAGES[path];
      // Our frames only ever live inside a web page, never as a top-level tab.
      if (role && inTab && sender.frameId > 0) return { role, tabId, frameId: sender.frameId };
      return null;
    }

    if (inTab && /^https?:\/\//i.test(url)) {
      return {
        role: 'content',
        tabId,
        frameId: sender.frameId,
        documentId: typeof sender.documentId === 'string' ? sender.documentId : undefined,
        url,
      };
    }
    return null;
  }

  /** Null if the message is valid for that role, else a short reason. */
  function checkMessage(role, msg) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return 'not an object';
    const schemas = SCHEMAS[role];
    if (!schemas) return 'unknown sender';
    const schema = Object.prototype.hasOwnProperty.call(schemas, msg.kind) ? schemas[msg.kind] : null;
    if (!schema) return 'unexpected message';
    for (const key of Object.keys(msg)) {
      if (key !== 'kind' && !Object.prototype.hasOwnProperty.call(schema, key)) return `unexpected field ${key}`;
    }
    for (const [key, check] of Object.entries(schema)) {
      if (!check(msg[key])) return `bad field ${key}`;
    }
    return null;
  }

  /** {ok:true, ctx} or {ok:false, error}. */
  function authorize(msg, sender, extensionId) {
    const ctx = classifySender(sender, extensionId);
    if (!ctx) return { ok: false, error: 'unknown sender' };
    const problem = checkMessage(ctx.role, msg);
    if (problem) return { ok: false, error: problem };
    return { ok: true, ctx };
  }

  const api = { classifySender, checkMessage, authorize, SCHEMAS, NONCE_RE };
  root.aikotobaValidate = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
