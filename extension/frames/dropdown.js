// The suggestion list shown under a login field. Runs as an extension page inside an
// iframe, so the web page around it can't read the titles and usernames listed here.
'use strict';
(() => {
  const { h, withCode, errorText, MESSAGES } = globalThis.aikotobaUi;
  const { canAct } = globalThis.aikotobaClickGuard;
  const app = document.getElementById('app');
  const nonce = location.hash.slice(1);
  let busy = false;

  const send = (kind, extra) =>
    chrome.runtime.sendMessage({ kind, nonce, ...(extra || {}) }).catch(() => ({ error: 'unavailable' }));

  const close = () => send('dd:close');

  function reportSize() {
    send('dd:resize', { height: Math.ceil(document.body.getBoundingClientRect().height) });
  }
  new ResizeObserver(reportSize).observe(document.body);

  function showError(res) {
    const old = app.querySelector('.error');
    if (old) old.remove();
    app.append(h('p', { class: 'error', role: 'alert', text: errorText(res) }));
  }

  /** Run an action for a real, visible click; refuse otherwise. */
  async function act(fn) {
    if (busy) return;
    if (!canAct()) {
      showError({ message: 'Click again: aikotoba couldn’t confirm this list is fully visible.' });
      return;
    }
    busy = true;
    try {
      await fn();
    } finally {
      busy = false;
    }
  }

  function header(res) {
    const head = h('div', { class: 'head' }, h('span', { text: 'aikotoba' }));
    if (res.host) head.append(h('span', { text: '·' }), h('span', { class: 'host', text: res.host }));
    return head;
  }

  function render(res) {
    app.replaceChildren();
    if (!res || res.state === 'closed') {
      app.append(withCode(MESSAGES.closed));
      return;
    }
    app.append(header(res));
    switch (res.state) {
      case 'host_missing':
        app.append(withCode(MESSAGES.host_missing));
        return;
      case 'unavailable':
        app.append(withCode(MESSAGES.unavailable));
        return;
      case 'not_paired':
        app.append(withCode(MESSAGES.not_paired));
        return;
      case 'locked': {
        app.append(h('p', { class: 'msg', text: MESSAGES.locked }));
        if (res.touchId) {
          app.append(
            h(
              'div',
              { class: 'row' },
              h('button', {
                class: 'btn',
                text: 'Unlock with Touch ID',
                onclick: () =>
                  act(async () => {
                    const r = await send('dd:unlock');
                    if (r && r.ok) load();
                    else showError(r && r.error ? r : { message: MESSAGES.lockedNoTouchId });
                  }),
              }),
            ),
          );
        } else {
          app.append(withCode(MESSAGES.lockedNoTouchId));
        }
        return;
      }
      case 'ready':
        break;
      default:
        app.append(h('p', { class: 'error', text: res.message || 'Something went wrong.' }));
        return;
    }

    if (res.insecure) app.append(h('div', { class: 'warn', text: 'This page isn’t secure (http).' }));
    if (res.error) showError(res);

    const items = [];
    if (res.signup) {
      items.push(
        h('button', {
          class: 'suggest',
          text: 'Suggest a strong password',
          onclick: () =>
            act(async () => {
              const r = await send('dd:generate');
              if (!r || !r.ok) showError(r);
            }),
        }),
      );
    }
    for (const login of res.logins || []) {
      const title = h('span', { class: 'title' }, h('span', { text: login.title || login.username || 'Login' }));
      if (login.sameSite) title.append(h('span', { class: 'badge', text: 'same site' }));
      const button = h(
        'button',
        {
          class: 'item',
          role: 'option',
          onclick: () =>
            act(async () => {
              const r = await send('dd:fill', { id: login.id });
              if (!r || !r.ok) showError(r);
            }),
        },
        title,
      );
      const sub = res.field === 'otp' ? 'Fill one-time code' : login.username || 'No username';
      button.append(h('span', { class: 'sub', text: sub }));
      items.push(button);
    }
    if (res.signup && (res.logins || []).length) items.splice(1, 0, h('div', { class: 'sep' }));
    if (!(res.logins || []).length) {
      items.push(
        h('p', {
          class: 'msg',
          text: res.field === 'otp' ? 'No logins with a one-time code for this site.' : 'No logins for this site.',
        }),
      );
    }
    app.append(h('div', { class: 'list' }, items));
  }

  async function load() {
    render(await send('dd:init'));
  }

  // Keyboard: arrows move between entries, Enter/Space activate (native buttons), Escape closes.
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      close();
      return;
    }
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    const buttons = Array.from(app.querySelectorAll('button'));
    if (!buttons.length) return;
    e.preventDefault();
    const i = buttons.indexOf(document.activeElement);
    const next = e.key === 'ArrowDown' ? (i + 1) % buttons.length : (i - 1 + buttons.length) % buttons.length;
    buttons[next].focus();
  });
  // When the page moves focus here (ArrowDown in the field), start on the first entry.
  window.addEventListener('focus', () => {
    if (!app.contains(document.activeElement)) {
      const first = app.querySelector('button');
      if (first) first.focus();
    }
  });

  load();
})();
