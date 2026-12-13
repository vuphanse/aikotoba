import { h, s, clear, replaceChildren } from '../dom.js';
import { detailsAction } from '../lib/keys.js';
import { hostOf, openableUrl, formatBytes, formatDate, kindLabel, secretLabel } from '../lib/format.js';
import { copyField, missingFieldText } from '../lib/flows.js';
import { ensure, errorText } from '../lib/reply.js';
import { periodFor, remainingAt, ringFraction, ringDash, isUrgent, formatTotp } from '../lib/totp.js';

const REVEAL_SECONDS = 30;
const MASK = '••••••••••••';
const RING_R = 9;

export function detailsView(ctx, params = {}) {
  const id = params.id;
  const body = h('div', { class: 'details-body' }, h('div', { class: 'loading', text: 'Loading…' }));
  const el = h('section', { class: 'view details-view', attrs: { tabindex: '-1' } }, body);

  let entry = null;
  let secretNode = null;
  let revealBtn = null;
  let revealTimer = null;
  let totpTimer = null;
  let totpState = null; // {code, reported, at}
  let totpNodes = null;
  let destroyed = false;
  let confirming = false;
  let footer = null;

  async function load() {
    const reply = await ctx.call({ op: 'get', query: id });
    if (destroyed) return;
    try {
      entry = ensure(reply, 'entry').entry;
    } catch (e) {
      replaceChildren(body, h('div', { class: 'empty', text: errorText(e) }),
        h('div', { class: 'actions' }, h('button', { type: 'button', text: 'Back', on: { click: () => ctx.back() } })));
      return;
    }
    render();
    if (entry.has_totp) startTotp();
  }

  function render() {
    const e = entry;
    const rows = [];
    rows.push(h('header', { class: 'details-head' },
      h('div', { class: 'details-title-wrap' },
        h('h2', { class: 'details-title', text: e.title || '(untitled)' }),
        h('div', { class: 'details-kind', text: [kindLabel(e.kind), hostOf(e.url)].filter(Boolean).join(' · ') })),
      h('button', { type: 'button', class: 'icon-btn', text: 'Edit', title: 'Edit (⌘E)', on: { click: () => edit() } })));

    if (e.username) rows.push(fieldRow('Username', h('span', { class: 'value', text: e.username }), [copyBtn('username')]));

    if (e.has_secret) {
      secretNode = h('span', { class: 'value mono secret masked', text: MASK });
      revealBtn = h('button', { type: 'button', class: 'small', text: 'Show', attrs: { 'aria-pressed': 'false' }, on: { click: toggleReveal } });
      rows.push(fieldRow(secretLabel(e.kind), secretNode, [revealBtn, copyBtn('password')]));
    }

    if (e.has_totp) {
      const code = h('span', { class: 'value mono totp-code', text: '··· ···' });
      const circle = s('circle', { cx: 12, cy: 12, r: RING_R, class: 'ring-fg' });
      const ring = s('svg', { class: 'ring', viewBox: '0 0 24 24', width: 22, height: 22, 'aria-hidden': 'true' },
        s('circle', { cx: 12, cy: 12, r: RING_R, class: 'ring-bg' }), circle);
      const secs = h('span', { class: 'totp-secs', text: '' });
      totpNodes = { code, circle, secs, ring };
      rows.push(fieldRow('2FA code', h('span', { class: 'totp' }, code, ring, secs), [copyBtn('totp')]));
    }

    if (e.url) {
      const url = openableUrl(e.url);
      rows.push(fieldRow('Website', h('span', { class: 'value link-text', text: e.url }), [
        url ? h('button', { type: 'button', class: 'small', text: 'Open', title: 'Open (⌘O)', on: { click: () => openUrl() } }) : null,
        copyBtn('url'),
      ]));
    }

    if (e.public_key) {
      rows.push(fieldRow('Public key', h('span', { class: 'value mono pubkey', text: e.public_key }), [
        h('button', { type: 'button', class: 'small', text: 'Copy', on: { click: copyPublicKey } }),
      ]));
    }

    if (e.notes) {
      rows.push(fieldRow('Notes', h('div', { class: 'value notes', text: e.notes }), [copyBtn('notes')], 'block'));
    }

    if (Array.isArray(e.attachments) && e.attachments.length) {
      rows.push(fieldRow('Attachments', h('ul', { class: 'attachments' },
        e.attachments.map((a) => h('li', {}, h('span', { class: 'att-name', text: a.name }), h('span', { class: 'att-size', text: formatBytes(a.size) })))),
      [], 'block'));
    }

    const updated = formatDate(e.updated);
    footer = h('footer', { class: 'details-foot' });
    renderFooter(updated);
    replaceChildren(body, h('div', { class: 'fields' }, rows), footer);
  }

  function renderFooter(updated = formatDate(entry && entry.updated)) {
    if (!footer) return;
    if (confirming) {
      replaceChildren(footer,
        h('span', { class: 'confirm-text', text: `Delete “${entry.title}”? This can’t be undone.` }),
        h('div', { class: 'actions' },
          h('button', { type: 'button', text: 'Cancel', on: { click: () => { confirming = false; renderFooter(); } } }),
          h('button', { type: 'button', class: 'danger', text: 'Delete', on: { click: doDelete } })));
      const cancel = footer.querySelector('button');
      if (cancel) cancel.focus();
    } else {
      replaceChildren(footer,
        h('span', { class: 'muted', text: updated ? `Updated ${updated}` : '' }),
        h('div', { class: 'actions' },
          h('button', { type: 'button', class: 'danger-quiet', text: 'Delete…', on: { click: () => { confirming = true; renderFooter(); } } })));
    }
  }

  function fieldRow(label, valueNode, buttons, layout) {
    return h('div', { class: layout === 'block' ? 'drow drow-block' : 'drow' },
      h('div', { class: 'dlabel', text: label }),
      h('div', { class: 'dvalue' }, valueNode),
      h('div', { class: 'dactions' }, buttons));
  }

  function copyBtn(field) {
    return h('button', { type: 'button', class: 'small', text: 'Copy', on: { click: () => copy(field) } });
  }

  async function copy(field) {
    const missing = missingFieldText(entry, field);
    if (missing) return ctx.toast(missing, { error: true });
    const r = await copyField(ctx.call, entry.id, field);
    ctx.toast(r.text, { error: !r.ok });
  }

  async function copyPublicKey() {
    const ok = await ctx.api.copyText(entry.public_key);
    ctx.toast(ok ? 'Public key copied' : 'Couldn’t copy the public key', { error: !ok });
  }

  async function openUrl() {
    const url = entry && openableUrl(entry.url);
    if (!url) return ctx.toast('Only http and https addresses can be opened.', { error: true });
    try {
      await ctx.api.openUrl(url);
    } catch (e) {
      ctx.toast(errorText(e), { error: true });
    }
  }

  function toggleReveal() {
    if (!secretNode) return;
    const shown = !secretNode.classList.contains('masked');
    if (shown) return hideSecret();
    secretNode.textContent = entry.secret || '';
    secretNode.classList.remove('masked');
    revealBtn.textContent = 'Hide';
    revealBtn.setAttribute('aria-pressed', 'true');
    clearTimeout(revealTimer);
    revealTimer = setTimeout(hideSecret, REVEAL_SECONDS * 1000);
  }

  function hideSecret() {
    clearTimeout(revealTimer);
    revealTimer = null;
    if (!secretNode) return;
    secretNode.textContent = MASK;
    secretNode.classList.add('masked');
    if (revealBtn) {
      revealBtn.textContent = 'Show';
      revealBtn.setAttribute('aria-pressed', 'false');
    }
  }

  async function fetchTotp() {
    const reply = await ctx.call({ op: 'totp', query: id });
    if (destroyed) return;
    if (reply && reply.type === 'totp') {
      totpState = { code: reply.code, reported: reply.remaining_seconds, at: Date.now(), period: periodFor(reply.remaining_seconds) };
      paintTotp();
    } else if (totpNodes) {
      totpNodes.code.textContent = '—';
      totpNodes.secs.textContent = errorText(reply);
    }
  }

  function paintTotp() {
    if (!totpState || !totpNodes) return;
    const left = remainingAt(totpState.reported, totpState.at, Date.now());
    if (left <= 0) {
      totpState = null;
      fetchTotp();
      return;
    }
    totpNodes.code.textContent = formatTotp(totpState.code);
    totpNodes.secs.textContent = `${left} s`;
    const { circumference, offset } = ringDash(ringFraction(left, totpState.period), RING_R);
    totpNodes.circle.setAttribute('stroke-dasharray', circumference.toFixed(2));
    totpNodes.circle.setAttribute('stroke-dashoffset', offset.toFixed(2));
    totpNodes.ring.classList.toggle('urgent', isUrgent(left));
  }

  function startTotp() {
    fetchTotp();
    totpTimer = setInterval(paintTotp, 1000);
  }

  function edit() {
    if (entry) ctx.go('edit', { id: entry.id });
  }

  async function doDelete() {
    const reply = await ctx.call({ op: 'remove', id: entry.id });
    if (reply && reply.type === 'ok') {
      confirming = false;
      ctx.toast(`Deleted “${entry.title}”`);
      ctx.state.search.selectedId = null;
      ctx.reset('search', { restoring: true });
    } else {
      confirming = false;
      renderFooter();
      ctx.toast(errorText(reply), { error: true });
    }
  }

  function onKey(combo) {
    const action = detailsAction(combo);
    if (!action || !entry) {
      if (action === 'back') { ctx.back(); return true; }
      return false;
    }
    if (confirming && action === 'back') {
      confirming = false;
      renderFooter();
      return true;
    }
    switch (action) {
      case 'back': ctx.back(); return true;
      case 'copy-password': copy('password'); return true;
      case 'copy-username': copy('username'); return true;
      case 'copy-totp': copy('totp'); return true;
      case 'open-url': openUrl(); return true;
      case 'edit': edit(); return true;
      case 'delete': confirming = true; renderFooter(); return true;
      default: return false;
    }
  }

  // Enter on a focused button should press it, not copy the password.
  function keyFilter(combo, e) {
    const tag = e && e.target && e.target.tagName;
    if ((combo === 'Enter' || combo === 'Shift+Enter') && (tag === 'BUTTON' || tag === 'A')) return false;
    return onKey(combo);
  }

  load();

  return {
    title: 'Details',
    el,
    focus() {
      el.focus();
    },
    onKey: keyFilter,
    destroy() {
      destroyed = true;
      clearTimeout(revealTimer);
      clearInterval(totpTimer);
      if (secretNode) secretNode.textContent = '';
      entry = null;
      totpState = null;
      clear(body);
    },
  };
}
