// aikotoba content script (classic script; lib/site.js and lib/detect.js load first).
//
// What the page can see: the key icon (an empty button in a closed shadow root), our
// iframes (whose insides it can't read), and the values we fill into its fields after
// the user clicks a login. It never sees titles, usernames or passwords from the vault
// otherwise: the list of logins is only ever inside the extension's own iframe.
(() => {
  'use strict';
  if (globalThis.__aikotobaContent) return; // isolated-world global, not the page's
  globalThis.__aikotobaContent = true;

  const D = globalThis.aikotobaDetect;
  const S = globalThis.aikotobaSite;
  if (!D || !S) return;

  // Taken from the isolated world's own prototype, which page scripts can't patch.
  const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  const INPUT_TYPES = new Set(['', 'text', 'email', 'tel', 'number', 'password']);
  const ICON_SIZE = 18;
  // Older and newer names of the same checkVisibility() options (Chrome 116 / 121+).
  const VISIBILITY_OPTIONS = { checkOpacity: true, checkVisibilityCSS: true, opacityProperty: true, visibilityProperty: true };
  const DROPDOWN_URL = chrome.runtime.getURL('frames/dropdown.html');
  const SAVE_URL = chrome.runtime.getURL('frames/save.html');
  const isTop = window === window.top;

  const state = {
    fields: new Map(), // input element -> {role, group}
    icons: new Map(), // input element -> icon host element
    ours: new WeakSet(), // our own elements, ignored by the mutation observer
    dropdown: null, // {nonce, el, group, role, frame}
    save: null, // {nonce, frame}
    autoOpened: false,
    filling: false, // true while we fill, so our own focus() calls open nothing
    lastUsername: '',
    lastCapture: { key: '', at: 0 },
  };

  // ---------- fields ----------

  function isVisible(el) {
    if (!el || !el.isConnected) return false;
    if (typeof el.checkVisibility === 'function' && !el.checkVisibility(VISIBILITY_OPTIONS)) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 4 && r.height > 4;
  }

  function fillable(el) {
    return el instanceof HTMLInputElement && !el.disabled && !el.readOnly && isVisible(el);
  }

  function groupOf(el) {
    return el.form || el.closest('form') || document;
  }

  function inputsOf(group) {
    const list =
      group === document
        ? Array.from(document.querySelectorAll('input')).filter((i) => !i.form && !i.closest('form'))
        : Array.from(group.querySelectorAll('input'));
    if (group !== document && group.elements) {
      // Inputs outside the <form> element that belong to it with form="id".
      for (const el of group.elements) if (el instanceof HTMLInputElement && !list.includes(el)) list.push(el);
      list.sort((a, b) => (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1));
    }
    return list.filter((i) => INPUT_TYPES.has(String(i.type || '').toLowerCase()));
  }

  function labelText(el) {
    const label = el.labels && el.labels[0];
    return label ? String(label.textContent || '').trim().slice(0, 100) : '';
  }

  function model(el) {
    return {
      el,
      tagName: el.tagName,
      type: el.type,
      name: el.name,
      id: el.id,
      autocomplete: el.getAttribute('autocomplete') || '',
      placeholder: el.placeholder || '',
      ariaLabel: el.getAttribute('aria-label') || '',
      label: labelText(el),
      inputMode: el.inputMode || el.getAttribute('inputmode') || '',
      maxLength: el.maxLength,
      visible: isVisible(el),
      disabled: el.disabled || el.readOnly,
      value: el.value,
    };
  }

  function formHints(group) {
    if (group === document) return '';
    return [group.id, group.getAttribute('name'), group.getAttribute('action'), group.className]
      .filter((v) => typeof v === 'string')
      .join(' ');
  }

  function classify(group) {
    return D.classifyForm(inputsOf(group).map(model), formHints(group));
  }

  const modelOf = (form, el) =>
    [form.username, form.otp, ...form.passwords].find((m) => m && m.el === el) || null;

  // ---------- scanning ----------

  function scan() {
    const groups = new Set();
    for (const el of document.querySelectorAll('input')) {
      if (INPUT_TYPES.has(String(el.type || '').toLowerCase())) groups.add(groupOf(el));
    }
    const seen = new Set();
    for (const group of groups) {
      const form = classify(group);
      if (!form.kind) continue;
      const roles = [];
      if (form.username) roles.push([form.username, 'username']);
      for (const p of form.passwords) roles.push([p, 'password']);
      if (form.otp) roles.push([form.otp, 'otp']);
      for (const [m, role] of roles) {
        seen.add(m.el);
        track(m.el, role, group);
      }
    }
    for (const el of Array.from(state.fields.keys())) if (!seen.has(el)) untrack(el);
    schedulePosition();
  }

  let scanTimer = 0;
  function scheduleScan() {
    clearTimeout(scanTimer);
    scanTimer = setTimeout(scan, 350);
  }

  function track(el, role, group) {
    const known = state.fields.get(el);
    state.fields.set(el, { role, group });
    if (known) return;
    el.addEventListener('focus', onFieldFocus);
    state.icons.set(el, makeIcon(el));
  }

  function untrack(el) {
    state.fields.delete(el);
    el.removeEventListener('focus', onFieldFocus);
    const icon = state.icons.get(el);
    if (icon) icon.remove();
    state.icons.delete(el);
    if (state.dropdown && state.dropdown.el === el) closeDropdown();
  }

  function onFieldFocus(event) {
    const el = event.currentTarget;
    // Open by itself only on the first focus after the page loaded, and only when empty.
    if (state.filling || state.autoOpened || el.value) return;
    state.autoOpened = true;
    openDropdown(el);
  }

  // ---------- styling helpers (CSSOM only: no <style> elements, so page CSP can't interfere) ----------

  function setStyles(el, styles) {
    for (const [prop, value] of Object.entries(styles)) el.style.setProperty(prop, value, 'important');
  }

  // Inline !important beats any page stylesheet, so the page can't hide or fade our frames
  // with CSS. Changing the inline style from script is caught by the guard below.
  const HARDENED = {
    all: 'initial',
    position: 'fixed',
    display: 'block',
    visibility: 'visible',
    opacity: '1',
    filter: 'none',
    transform: 'none',
    'clip-path': 'none',
    mask: 'none',
    'mix-blend-mode': 'normal',
    'pointer-events': 'auto',
    'z-index': '2147483647',
    margin: '0',
    padding: '0',
    border: '0',
    'box-sizing': 'border-box',
  };

  // ---------- the key icon ----------

  function makeIcon(el) {
    const host = document.createElement('aikotoba-icon');
    state.ours.add(host);
    setStyles(host, { ...HARDENED, width: `${ICON_SIZE}px`, height: `${ICON_SIZE}px`, 'z-index': '2147483646', display: 'none' });
    const shadow = host.attachShadow({ mode: 'closed' });
    const button = document.createElement('button');
    button.type = 'button';
    button.title = 'aikotoba';
    button.setAttribute('aria-label', 'Show aikotoba logins');
    button.tabIndex = -1;
    setStyles(button, {
      all: 'initial',
      display: 'block',
      width: `${ICON_SIZE}px`,
      height: `${ICON_SIZE}px`,
      cursor: 'pointer',
      'border-radius': '5px',
      background: '#23262f',
    });
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', String(ICON_SIZE));
    svg.setAttribute('height', String(ICON_SIZE));
    svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS(NS, 'path');
    // A small key: ring on the left, shaft with two teeth to the right.
    path.setAttribute('d', 'M8 8.5a3.5 3.5 0 1 0 0 7a3.5 3.5 0 0 0 0-7zm0 2a1.5 1.5 0 1 1 0 3a1.5 1.5 0 0 1 0-3zM11 11h8v2h-1.5v2h-2v-2H14v1.5h-2V13h-1z');
    path.setAttribute('fill', '#f2efe6');
    path.setAttribute('fill-rule', 'evenodd');
    svg.appendChild(path);
    button.appendChild(svg);
    shadow.appendChild(button);
    // Keep focus in the field.
    button.addEventListener('mousedown', (e) => {
      e.preventDefault();
      e.stopPropagation();
    });
    button.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (!e.isTrusted) return;
      if (state.dropdown && state.dropdown.el === el) closeDropdown();
      else openDropdown(el);
    });
    document.documentElement.appendChild(host);
    return host;
  }

  // ---------- positioning ----------

  let positionQueued = false;
  function schedulePosition() {
    if (positionQueued) return;
    positionQueued = true;
    requestAnimationFrame(() => {
      positionQueued = false;
      positionAll();
    });
  }

  function positionAll() {
    for (const [el, host] of state.icons) {
      const r = el.getBoundingClientRect();
      const inView = r.bottom > 0 && r.top < innerHeight && r.right > 0 && r.left < innerWidth;
      if (!inView || r.width < 60 || r.height < 16 || !isVisible(el)) {
        host.style.setProperty('display', 'none', 'important');
        continue;
      }
      const size = Math.min(ICON_SIZE, Math.floor(r.height - 4));
      setStyles(host, {
        display: 'block',
        width: `${size}px`,
        height: `${size}px`,
        left: `${Math.round(r.right - size - 6)}px`,
        top: `${Math.round(r.top + (r.height - size) / 2)}px`,
      });
    }
    if (state.dropdown) positionDropdown();
  }

  function positionDropdown() {
    const dd = state.dropdown;
    const r = dd.el.getBoundingClientRect();
    if (!isVisible(dd.el) || r.bottom < 0 || r.top > innerHeight) {
      closeDropdown();
      return;
    }
    const width = Math.min(380, Math.max(280, r.width), innerWidth - 8);
    const left = Math.max(4, Math.min(r.left, innerWidth - width - 4));
    const below = innerHeight - r.bottom - 8;
    const top = below >= dd.height || r.top < dd.height + 8 ? r.bottom + 4 : r.top - dd.height - 4;
    guardedStyle(dd, {
      left: `${Math.round(left)}px`,
      top: `${Math.round(top)}px`,
      width: `${Math.round(width)}px`,
      height: `${Math.round(dd.height)}px`,
    });
  }

  // ---------- our iframes, with a tamper guard ----------

  function makeFrame(src, styles) {
    const frame = document.createElement('iframe');
    state.ours.add(frame);
    frame.src = src;
    setStyles(frame, {
      ...HARDENED,
      'color-scheme': 'normal',
      background: 'transparent',
      'border-radius': '10px',
      'box-shadow': '0 6px 24px rgba(0,0,0,.25)',
      ...styles,
    });
    return frame;
  }

  // Set styles and remember the result, so the guard can tell our changes from the page's.
  function guardedStyle(holder, styles) {
    setStyles(holder.frame, styles);
    holder.expectedStyle = holder.frame.getAttribute('style');
  }

  // If a page script changes our iframe (to make it transparent, move it under the
  // pointer, swap its src...), close it. The frame itself also checks it is really
  // visible (IntersectionObserver v2) before it accepts a click.
  function guard(holder, onTamper) {
    holder.expectedStyle = holder.frame.getAttribute('style');
    holder.expectedSrc = holder.frame.getAttribute('src');
    const check = () => {
      const f = holder.frame;
      if (
        !f.isConnected ||
        f.getAttribute('style') !== holder.expectedStyle ||
        f.getAttribute('src') !== holder.expectedSrc ||
        f.attributes.length !== 2
      ) {
        onTamper();
      }
    };
    const attrs = new MutationObserver(check);
    attrs.observe(holder.frame, { attributes: true });
    const removal = new MutationObserver(() => {
      if (!holder.frame.isConnected) onTamper();
    });
    removal.observe(document.documentElement, { childList: true });
    holder.stopGuard = () => {
      attrs.disconnect();
      removal.disconnect();
    };
  }

  // ---------- dropdown ----------

  let openToken = 0;
  async function openDropdown(el) {
    const info = state.fields.get(el);
    if (!info || !isVisible(el)) return;
    closeDropdown();
    state.autoOpened = true; // after any open, focusing a field no longer opens by itself
    const token = ++openToken;
    const form = classify(info.group);
    const signup = info.role === 'password' && D.wantsNewPassword(modelOf(form, el), form);
    let res;
    try {
      res = await chrome.runtime.sendMessage({ kind: 'cs:open', field: info.role, signup });
    } catch {
      return;
    }
    if (token !== openToken || !res || typeof res.nonce !== 'string') return;
    const frame = makeFrame(`${DROPDOWN_URL}#${res.nonce}`, { width: '300px', height: '120px', left: '0px', top: '0px' });
    const dd = { nonce: res.nonce, el, group: info.group, role: info.role, frame, height: 120 };
    state.dropdown = dd;
    document.documentElement.appendChild(frame);
    guard(dd, () => {
      if (state.dropdown === dd) closeDropdown();
    });
    positionDropdown();
  }

  function closeDropdown(notify = true) {
    const dd = state.dropdown;
    openToken++;
    if (!dd) return;
    state.dropdown = null;
    dd.stopGuard && dd.stopGuard();
    dd.frame.remove();
    if (notify) chrome.runtime.sendMessage({ kind: 'cs:close', nonce: dd.nonce }).catch(() => {});
  }

  // ---------- save prompt (top frame only) ----------

  function showSave(nonce) {
    if (!isTop) return;
    closeSave();
    const frame = makeFrame(`${SAVE_URL}#${nonce}`, {
      width: '360px',
      height: '140px',
      top: '16px',
      right: '16px',
    });
    const holder = { nonce, frame };
    state.save = holder;
    document.documentElement.appendChild(frame);
    guard(holder, () => {
      if (state.save === holder) closeSave();
    });
  }

  function closeSave(notify = true) {
    const sp = state.save;
    if (!sp) return;
    state.save = null;
    sp.stopGuard && sp.stopGuard();
    sp.frame.remove();
    if (notify) chrome.runtime.sendMessage({ kind: 'cs:close-save', nonce: sp.nonce }).catch(() => {});
  }

  // ---------- filling ----------

  function setValue(el, value) {
    if (!fillable(el) || typeof value !== 'string') return 0;
    state.filling = true;
    state.autoOpened = true;
    try {
      el.focus({ preventScroll: true });
      valueSetter.call(el, value);
      el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
      el.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
    } finally {
      state.filling = false;
    }
    return 1;
  }

  /** Fill a login (username, password, code) into one form. */
  function fillLogin(form, clickedEl, data) {
    let n = 0;
    if (data.username != null && form.username) n += setValue(form.username.el, data.username);
    let pw = form.currentPassword;
    if (!pw && form.passwords.length) {
      const clicked = modelOf(form, clickedEl);
      pw = clicked && form.passwords.includes(clicked) ? clicked : form.passwords[0];
    }
    if (pw && data.password) n += setValue(pw.el, data.password);
    if (data.totp && form.otp) n += setValue(form.otp.el, data.totp);
    return n;
  }

  function onFill(msg) {
    const dd = state.dropdown;
    if (!dd || msg.nonce !== dd.nonce) return { ok: false };
    const form = classify(dd.group);
    let n = 0;
    if (msg.mode === 'otp') {
      const target = form.otp ? form.otp.el : dd.role === 'otp' ? dd.el : null;
      n = target ? setValue(target, msg.totp) : 0;
    } else {
      n = fillLogin(form, dd.el, msg);
    }
    closeDropdown(false); // the background already dropped the nonce
    return { ok: n > 0 };
  }

  function onFillGenerated(msg) {
    const dd = state.dropdown;
    if (!dd || msg.nonce !== dd.nonce) return { ok: false };
    const form = classify(dd.group);
    let targets = form.newPasswords;
    if (!targets.length) {
      const clicked = modelOf(form, dd.el);
      targets = clicked && form.passwords.includes(clicked) ? [clicked] : [];
    }
    let n = 0;
    for (const m of targets) n += setValue(m.el, msg.password);
    const username = (form.username && form.username.el.value) || state.lastUsername || null;
    closeDropdown(false);
    return { ok: n > 0, username };
  }

  // Fill from the toolbar popup: the best login form in this (top) frame.
  function onFillTop(msg) {
    if (!isTop || location.origin !== msg.origin) return { ok: false };
    const groups = new Set();
    for (const el of state.fields.keys()) groups.add(state.fields.get(el).group);
    const active = document.activeElement;
    const order = { login: 0, change: 1, username: 2, otp: 3, signup: 4 };
    let best = null;
    let bestRank = 99;
    for (const g of groups) {
      const form = classify(g);
      if (!form.kind) continue;
      let rank = order[form.kind];
      if (active && g !== document && g.contains(active)) rank -= 0.5;
      if (rank < bestRank) {
        best = form;
        bestRank = rank;
      }
    }
    if (!best) return { ok: false };
    if (best.kind === 'otp') return { ok: setValue(best.otp.el, msg.totp) > 0 };
    return { ok: fillLogin(best, active, msg) > 0 };
  }

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    // Only our background worker (no tab) talks to us.
    if (!sender || sender.id !== chrome.runtime.id || sender.tab || !msg || typeof msg !== 'object') return;
    let out = { ok: false };
    switch (msg.kind) {
      case 'fill':
        out = onFill(msg);
        break;
      case 'fill-generated':
        out = onFillGenerated(msg);
        break;
      case 'fill-top':
        out = onFillTop(msg);
        break;
      case 'close-dropdown':
        if (state.dropdown && state.dropdown.nonce === msg.nonce) {
          const el = state.dropdown.el;
          closeDropdown(false);
          if (el.isConnected) el.focus({ preventScroll: true });
        }
        out = { ok: true };
        break;
      case 'resize-dropdown':
        if (state.dropdown && state.dropdown.nonce === msg.nonce) {
          state.dropdown.height = Math.max(40, Math.min(420, Number(msg.height) || 120));
          positionDropdown();
        }
        out = { ok: true };
        break;
      case 'show-save':
        if (isTop && S.siteOf(location.href) === msg.site && typeof msg.nonce === 'string') {
          showSave(msg.nonce);
          out = { shown: true };
        } else {
          out = { shown: false };
        }
        break;
      case 'close-save':
        if (state.save && state.save.nonce === msg.nonce) closeSave(false);
        out = { ok: true };
        break;
      case 'resize-save':
        if (state.save && state.save.nonce === msg.nonce) {
          guardedStyle(state.save, { height: `${Math.max(40, Math.min(420, Number(msg.height) || 140))}px` });
        }
        out = { ok: true };
        break;
      default:
        return;
    }
    sendResponse(out);
  });

  // ---------- save detection ----------

  function capture(group) {
    const form = classify(group);
    if (form.kind === 'username') {
      // First step of a two-step login: remember the username for the password step.
      const u = String(form.username.el.value || '').trim();
      if (u) chrome.runtime.sendMessage({ kind: 'cs:username', username: u.slice(0, 512) }).catch(() => {});
      return;
    }
    if (form.kind !== 'login' && form.kind !== 'signup' && form.kind !== 'change') return;
    const password = D.passwordForSave(form);
    if (!password || password.length > 4096) return;
    const typed = form.username ? String(form.username.el.value || '').trim() : '';
    const username = (typed || state.lastUsername || '').slice(0, 512) || null;
    // A submit button click and the form's submit event are one submission.
    const key = `${username}\n${password}`;
    const now = Date.now();
    if (state.lastCapture.key === key && now - state.lastCapture.at < 3000) return;
    state.lastCapture = { key, at: now };
    chrome.runtime.sendMessage({ kind: 'cs:submit', username, password, formKind: form.kind }).catch(() => {});
  }

  const eventTarget = (e) => (typeof e.composedPath === 'function' && e.composedPath()[0]) || e.target;

  document.addEventListener(
    'submit',
    (e) => {
      if (e.isTrusted && e.target instanceof HTMLFormElement) capture(e.target);
    },
    true,
  );

  document.addEventListener(
    'click',
    (e) => {
      if (!e.isTrusted) return;
      const t = eventTarget(e);
      if (!(t instanceof Element)) return;
      const b = t.closest('button, input[type=submit], input[type=button], input[type=image], [role=button], a');
      if (!b || state.ours.has(b)) return;
      const desc = {
        tagName: b.tagName,
        // Outside a <form>, a button submits nothing by itself: judge it by its text.
        type: b.form && typeof b.type === 'string' ? b.type : 'button',
        text: String(b.textContent || '').trim().slice(0, 60),
        value: b.value || '',
        ariaLabel: b.getAttribute('aria-label') || '',
        name: b.getAttribute('name') || '',
        id: b.id || '',
      };
      if (D.isSubmitLike(desc)) capture(b.form || b.closest('form') || document);
    },
    true,
  );

  document.addEventListener(
    'keydown',
    (e) => {
      if (!e.isTrusted) return;
      const t = eventTarget(e);
      if (e.key === 'Escape' && state.dropdown) {
        closeDropdown();
        return;
      }
      if (e.key === 'ArrowDown' && state.dropdown && t === state.dropdown.el) {
        e.preventDefault();
        state.dropdown.frame.focus();
        return;
      }
      if (e.key === 'Enter' && t instanceof HTMLInputElement && state.fields.has(t)) {
        capture(state.fields.get(t).group);
      }
    },
    true,
  );

  document.addEventListener(
    'input',
    (e) => {
      if (!e.isTrusted) return;
      const t = eventTarget(e);
      const info = t instanceof HTMLInputElement && state.fields.get(t);
      if (info && info.role === 'username') state.lastUsername = String(t.value || '').trim();
    },
    true,
  );

  // Close the dropdown on a click or focus anywhere else (clicks inside our iframe never
  // reach this document).
  document.addEventListener(
    'mousedown',
    (e) => {
      const dd = state.dropdown;
      if (!dd) return;
      const path = typeof e.composedPath === 'function' ? e.composedPath() : [e.target];
      if (path.includes(dd.frame) || path.includes(dd.el) || path.includes(state.icons.get(dd.el))) return;
      closeDropdown();
    },
    true,
  );
  document.addEventListener(
    'focusin',
    (e) => {
      const dd = state.dropdown;
      if (dd && !state.filling && e.target !== dd.el && e.target !== dd.frame) closeDropdown();
    },
    true,
  );

  addEventListener('scroll', schedulePosition, { capture: true, passive: true });
  addEventListener('resize', schedulePosition, { passive: true });

  // ---------- start ----------

  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      if (state.ours.has(m.target)) continue;
      if (m.type === 'childList') {
        const onlyOurs = [...m.addedNodes, ...m.removedNodes].every((n) => state.ours.has(n));
        if (onlyOurs && (m.addedNodes.length || m.removedNodes.length)) continue;
      }
      scheduleScan();
      return;
    }
  });
  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ['type', 'style', 'class', 'hidden', 'disabled', 'autocomplete'],
  });

  scan();

  // A login submitted on the previous page may be waiting for a "save?" answer.
  if (isTop) {
    chrome.runtime
      .sendMessage({ kind: 'cs:pending' })
      .then((res) => {
        if (res && typeof res.nonce === 'string') showSave(res.nonce);
      })
      .catch(() => {});
  }
})();
