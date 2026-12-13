// Toolbar popup: status, pairing, logins for the active tab, and a password generator.
'use strict';
(() => {
  const { h, withCode, errorText, MESSAGES } = globalThis.aikotobaUi;
  const app = document.getElementById('app');
  const footer = document.getElementById('footer');
  let tabId = null;
  let pollTimer = 0;

  const send = (kind, extra) =>
    chrome.runtime.sendMessage({ kind, ...(extra || {}) }).catch(() => ({ error: 'unavailable' }));

  function showError(res) {
    const old = app.querySelector('.error');
    if (old) old.remove();
    app.append(h('p', { class: 'error', role: 'alert', text: errorText(res) }));
  }

  // ---------- pairing ----------

  function showCode(code) {
    app.replaceChildren(
      h('p', { class: 'msg', text: 'Approve this code in the aikotoba app, or run:' }),
      h('p', { class: 'msg' }, h('code', { text: `aiko browser approve ${code}` })),
      h('div', { class: 'code', text: code }),
      h('p', { class: 'sub-line', text: 'Waiting for approval…' }),
    );
  }

  function pollPairing(started) {
    clearTimeout(pollTimer);
    pollTimer = setTimeout(async () => {
      const r = await send('pp:pair_status');
      if (r && r.status === 'approved') {
        app.replaceChildren(h('p', { class: 'ok', text: 'Paired' }));
        setTimeout(load, 800);
        return;
      }
      if (r && (r.status === 'denied' || r.status === 'expired' || r.status === 'none')) {
        app.replaceChildren(
          h('p', { class: 'msg', text: r.status === 'denied' ? 'Pairing was refused.' : 'The pairing code expired.' }),
          h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Try again', onclick: pair })),
        );
        return;
      }
      if (r && r.error) {
        showError(r);
        return;
      }
      if (Date.now() - started < 5 * 60 * 1000) pollPairing(started);
      else load();
    }, 1000);
  }

  async function pair() {
    const r = await send('pp:pair');
    if (!r || !r.code) {
      showError(r);
      return;
    }
    showCode(r.code);
    pollPairing(Date.now());
  }

  // ---------- logins & generator ----------

  function loginRow(login) {
    const title = h('span', { class: 'title' }, h('span', { text: login.title || login.username || 'Login' }));
    if (login.sameSite) title.append(h('span', { class: 'badge', text: 'same site' }));
    const fill = h('button', {
      class: 'btn small',
      text: 'Fill',
      onclick: async () => {
        fill.disabled = true;
        const r = await send('pp:fill', { tabId, id: login.id });
        if (r && r.ok) window.close();
        else {
          fill.disabled = false;
          showError(r);
        }
      },
    });
    return h(
      'div',
      { class: 'login' },
      h('div', { class: 'text' }, title, h('div', { class: 'sub', text: login.username || 'No username' })),
      fill,
    );
  }

  function generator() {
    const box = h('div');
    const button = h('button', {
      class: 'btn secondary',
      text: 'Generate password',
      onclick: async () => {
        const r = await send('pp:generate', { tabId });
        if (!r || typeof r.password !== 'string') {
          showError(r);
          return;
        }
        const shown = h('div', { class: 'generated', text: r.password });
        const copy = h('button', {
          class: 'btn small',
          text: 'Copy',
          onclick: async () => {
            try {
              await navigator.clipboard.writeText(r.password);
              // Don't leave the password on screen once it's copied.
              box.replaceChildren(h('p', { class: 'ok', text: 'Copied' }));
            } catch {
              showError({ message: 'Couldn’t copy. Select the password and copy it yourself.' });
            }
          },
        });
        const bits = Number.isFinite(r.bits) ? `${Math.round(r.bits)} bits` : '';
        box.replaceChildren(shown, h('div', { class: 'row' }, copy, h('span', { class: 'sub-line', text: bits })));
      },
    });
    return h('div', {}, h('div', { class: 'row' }, button), box);
  }

  function render(res) {
    app.replaceChildren();
    if (res && res.version) footer.textContent = `aikotoba ${res.version} · Settings live in the aikotoba app`;
    switch (res && res.state) {
      case 'host_missing':
        app.append(withCode(MESSAGES.host_missing));
        return;
      case 'unavailable':
        app.append(withCode(MESSAGES.unavailable));
        return;
      case 'not_paired':
        if (res.pairingCode) {
          showCode(res.pairingCode);
          pollPairing(Date.now());
          return;
        }
        app.append(
          h('p', { class: 'msg', text: 'Pair this browser with aikotoba to fill and save logins.' }),
          h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Pair this browser', onclick: pair })),
        );
        return;
      case 'locked':
        app.append(h('p', { class: 'msg', text: MESSAGES.locked }));
        if (res.touchId) {
          app.append(
            h(
              'div',
              { class: 'row' },
              h('button', {
                class: 'btn',
                text: 'Unlock with Touch ID',
                onclick: async () => {
                  const r = await send('pp:unlock');
                  if (r && r.ok) load();
                  else showError(r && r.error ? r : { message: MESSAGES.lockedNoTouchId });
                },
              }),
            ),
          );
        } else {
          app.append(withCode(MESSAGES.lockedNoTouchId));
        }
        return;
      case 'ready':
        break;
      default:
        app.append(h('p', { class: 'error', text: (res && res.message) || 'Something went wrong.' }));
        return;
    }

    if (!res.web) {
      app.append(h('p', { class: 'msg', text: 'Unlocked. Open a website to see its logins.' }));
      return;
    }
    app.append(h('div', { class: 'head' }, h('span', { class: 'host', text: res.host })));
    if (res.insecure) app.append(h('div', { class: 'warn', text: 'This page isn’t secure (http).' }));
    if (res.error) showError(res);
    const logins = res.logins || [];
    if (logins.length) app.append(h('div', { class: 'list' }, logins.map(loginRow)));
    else app.append(h('p', { class: 'msg', text: 'No logins for this site.' }));
    app.append(h('div', { class: 'sep' }), generator());
  }

  async function load() {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      tabId = tab && Number.isInteger(tab.id) ? tab.id : null;
    } catch {
      tabId = null;
    }
    render(await send('pp:status', { tabId }));
  }

  footer.textContent = `aikotoba ${chrome.runtime.getManifest().version} · Settings live in the aikotoba app`;
  load();
})();
