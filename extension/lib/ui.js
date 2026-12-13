// Small DOM helpers for the extension's own pages (popup, dropdown, save prompt).
// Everything is built with textContent; vault data never goes through innerHTML.
(function (root) {
  'use strict';

  /** h('div', {class: 'x', onclick: fn}, 'text', child, ...) */
  function h(tag, props, ...children) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'text') el.textContent = v;
      else el.setAttribute(k, v === true ? '' : String(v));
    }
    for (const c of children.flat()) {
      if (c == null || c === false) continue;
      el.append(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return el;
  }

  /** A paragraph with `code` spans for text in backticks. */
  function withCode(text) {
    const p = h('p', { class: 'msg' });
    String(text)
      .split(/(`[^`]+`)/)
      .forEach((part) => {
        if (part.startsWith('`') && part.endsWith('`') && part.length > 2) p.append(h('code', { text: part.slice(1, -1) }));
        else if (part) p.append(document.createTextNode(part));
      });
    return p;
  }

  const MESSAGES = {
    host_missing: 'Run `aiko browser install-host` once, then restart Chrome.',
    unavailable: 'aikotoba isn’t running. Open the aikotoba app, or run `aiko unlock`.',
    locked: 'aikotoba is locked.',
    lockedNoTouchId: 'Unlock it in the aikotoba app, or run `aiko unlock`.',
    not_paired: 'This browser isn’t paired with aikotoba yet. Click the aikotoba button in the toolbar to pair it.',
    closed: 'This has closed. Click the field again.',
  };

  /** Text for an error reply {error, message}. */
  function errorText(res) {
    if (!res) return 'aikotoba didn’t answer.';
    switch (res.error) {
      case 'host_missing':
        return MESSAGES.host_missing;
      case 'unavailable':
        return MESSAGES.unavailable;
      case 'locked':
        return 'aikotoba is locked. ' + MESSAGES.lockedNoTouchId;
      case 'not_paired':
        return MESSAGES.not_paired;
      case 'forbidden':
        return 'That login isn’t for this site.';
      default:
        return res.message || 'Something went wrong.';
    }
  }

  root.aikotobaUi = { h, withCode, errorText, MESSAGES };
})(globalThis);
