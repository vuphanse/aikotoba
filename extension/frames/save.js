// "Save this login?" prompt, shown in the top frame of the tab. An extension page in an
// iframe: the page can't read the username shown here, and the password never comes
// here at all (it stays in the background worker).
'use strict';
(() => {
  const { h, withCode, errorText, MESSAGES } = globalThis.aikotobaUi;
  const { canAct } = globalThis.aikotobaClickGuard;
  const app = document.getElementById('app');
  const nonce = location.hash.slice(1);
  let busy = false;

  const send = (kind) => chrome.runtime.sendMessage({ kind, nonce }).catch(() => ({ error: 'unavailable' }));

  new ResizeObserver(() => {
    chrome.runtime
      .sendMessage({ kind: 'sp:resize', nonce, height: Math.ceil(document.body.getBoundingClientRect().height) })
      .catch(() => {});
  }).observe(document.body);

  function showError(res) {
    const old = app.querySelector('.error');
    if (old) old.remove();
    app.append(h('p', { class: 'error', role: 'alert', text: errorText(res) }));
  }

  async function act(fn) {
    if (busy) return;
    if (!canAct()) {
      showError({ message: 'Click again: aikotoba couldn’t confirm this prompt is fully visible.' });
      return;
    }
    busy = true;
    try {
      await fn();
    } finally {
      busy = false;
    }
  }

  function finish(text) {
    app.replaceChildren(h('p', { class: 'done', text }));
    setTimeout(() => send('sp:close'), 1500);
  }

  function buttons(res) {
    return h(
      'div',
      { class: 'row' },
      h('button', {
        class: 'btn',
        text: res.kind === 'update' ? 'Update' : 'Save',
        onclick: () =>
          act(async () => {
            const r = await send('sp:save');
            if (r && r.ok) {
              finish(r.outcome === 'updated' ? 'Password updated' : r.outcome === 'unchanged' ? 'Already saved' : 'Saved');
            } else if (r && r.error === 'locked') {
              load();
            } else {
              showError(r);
            }
          }),
      }),
      h('button', { class: 'btn secondary', text: 'Not now', onclick: () => act(() => send('sp:dismiss')) }),
      h('button', { class: 'btn link', text: 'Never for this site', onclick: () => act(() => send('sp:never')) }),
    );
  }

  function render(res) {
    app.replaceChildren();
    if (!res || res.state === 'closed') {
      send('sp:close');
      return;
    }
    if (res.state === 'unchanged') {
      finish('Already saved in aikotoba');
      return;
    }
    const host = res.host || 'this site';
    const title =
      res.kind === 'update'
        ? res.username
          ? `Update password for ${res.username} on ${host}?`
          : `Update password on ${host}?`
        : `Save login for ${host}?`;
    app.append(h('p', { class: 'title-big', text: title }));
    if (res.kind !== 'update' && res.username) app.append(h('p', { class: 'sub-line', text: res.username }));
    if (res.insecure) app.append(h('div', { class: 'warn', text: 'This page isn’t secure (http).' }));

    switch (res.state) {
      case 'ready':
        app.append(buttons(res));
        return;
      case 'locked': {
        app.append(h('p', { class: 'msg', text: 'Unlock aikotoba to save.' }));
        const row = h('div', { class: 'row' });
        if (res.touchId) {
          row.append(
            h('button', {
              class: 'btn',
              text: 'Unlock with Touch ID',
              onclick: () =>
                act(async () => {
                  const r = await send('sp:unlock');
                  if (r && r.ok) load();
                  else showError(r && r.error ? r : { message: MESSAGES.lockedNoTouchId });
                }),
            }),
          );
        } else {
          app.append(withCode(MESSAGES.lockedNoTouchId));
          row.append(h('button', { class: 'btn secondary', text: 'I’ve unlocked it', onclick: () => act(load) }));
        }
        row.append(h('button', { class: 'btn link', text: 'Not now', onclick: () => act(() => send('sp:dismiss')) }));
        app.append(row);
        return;
      }
      case 'host_missing':
        app.append(withCode(MESSAGES.host_missing));
        break;
      case 'unavailable':
        app.append(withCode(MESSAGES.unavailable));
        break;
      case 'not_paired':
        app.append(withCode(MESSAGES.not_paired));
        break;
      default:
        app.append(h('p', { class: 'error', text: res.message || 'Something went wrong.' }));
    }
    app.append(
      h('div', { class: 'row' }, h('button', { class: 'btn link', text: 'Close', onclick: () => send('sp:close') })),
    );
  }

  async function load() {
    render(await send('sp:init'));
  }

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') send('sp:dismiss');
  });

  load();
})();
