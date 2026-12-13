import { h, replaceChildren } from '../dom.js';
import { newestPending, listSignature } from '../lib/pairing.js';
import { formatCode, formatDate } from '../lib/format.js';
import { ensure, errorText } from '../lib/reply.js';

export function pairingView(ctx, params = {}) {
  const pendingBox = h('div', { class: 'pending-list' });
  const pairedBox = h('ul', { class: 'paired-list' });
  const error = h('div', { class: 'error', attrs: { role: 'alert' } });
  const el = h('section', { class: 'view pairing-view', attrs: { tabindex: '-1' } },
    h('h2', { class: 'section-title', text: 'Requests' }),
    h('p', { class: 'hint', text: 'Approve only if the code matches the one your browser shows.' }),
    pendingBox,
    h('h2', { class: 'section-title', text: 'Paired browsers' }),
    pairedBox,
    error);

  const cards = new Map(); // code -> {el, secs}
  let pairedSig = null;
  let highlight = !!params.highlightNewest;
  let highlightCode = null;
  let timer = null;
  let destroyed = false;
  let confirmRemove = null;
  let lastPaired = [];

  async function refresh() {
    const reply = await ctx.call({ op: 'pairings' });
    if (destroyed) return;
    let r;
    try {
      r = ensure(reply, 'pairings');
    } catch (e) {
      error.textContent = errorText(e);
      return;
    }
    error.textContent = '';
    renderPending(r.pending || []);
    renderPaired(r.paired || []);
  }

  function renderPending(pending) {
    if (highlight && pending.length) {
      highlightCode = newestPending(pending);
      highlight = false;
    }
    const codes = new Set(pending.map((p) => p.code));
    for (const [code, c] of cards) {
      if (!codes.has(code)) {
        c.el.remove();
        cards.delete(code);
      }
    }
    for (const p of pending) {
      let c = cards.get(p.code);
      if (!c) {
        const secs = h('span', { class: 'muted' });
        const approve = h('button', { type: 'button', class: 'primary', text: 'Approve', on: { click: () => decide(p.code, true) } });
        const deny = h('button', { type: 'button', text: 'Deny', on: { click: () => decide(p.code, false) } });
        const card = h('div', { class: p.code === highlightCode ? 'pair-card highlight' : 'pair-card' },
          h('div', { class: 'pair-name', text: p.name || 'A browser' }),
          h('div', { class: 'pair-code mono', text: formatCode(p.code), attrs: { 'aria-label': `Code ${String(p.code).split('').join(' ')}` } }),
          h('div', { class: 'pair-foot' }, secs, h('div', { class: 'actions' }, deny, approve)));
        c = { el: card, secs };
        cards.set(p.code, c);
        pendingBox.appendChild(card);
      }
      c.secs.textContent = `Expires in ${p.seconds_left} s`;
    }
    if (pending.length === 0) {
      if (!pendingBox.querySelector('.empty')) replaceChildren(pendingBox, h('div', { class: 'empty small', text: 'No pairing requests. Start pairing from the aikotoba browser extension.' }));
    } else {
      const placeholder = pendingBox.querySelector('.empty');
      if (placeholder) placeholder.remove();
    }
  }

  function renderPaired(paired) {
    lastPaired = paired;
    const sig = listSignature(paired, 'id') + `#${confirmRemove || ''}`;
    if (sig === pairedSig) return;
    pairedSig = sig;
    if (paired.length === 0) {
      replaceChildren(pairedBox, h('li', { class: 'empty small', text: 'No browsers paired yet.' }));
      return;
    }
    replaceChildren(pairedBox, paired.map((b) => {
      const added = formatDate(b.added);
      const actions = confirmRemove === b.id
        ? [h('button', { type: 'button', text: 'Cancel', on: { click: () => { confirmRemove = null; renderPaired(lastPaired); } } }),
          h('button', { type: 'button', class: 'danger', text: 'Remove', on: { click: () => remove(b.id) } })]
        : [h('button', { type: 'button', class: 'small', text: 'Remove…', on: { click: () => { confirmRemove = b.id; renderPaired(lastPaired); } } })];
      return h('li', { class: 'paired' },
        h('div', {}, h('div', { class: 'paired-name', text: b.name || 'Browser' }), h('div', { class: 'muted', text: added ? `Paired ${added}` : '' })),
        h('div', { class: 'actions' }, actions));
    }));
  }

  async function decide(code, approve) {
    const reply = await ctx.call({ op: approve ? 'pair_approve' : 'pair_deny', code });
    if (reply && reply.type === 'ok') ctx.toast(approve ? 'Browser paired' : 'Request denied');
    else ctx.toast(errorText(reply), { error: true });
    refresh();
    ctx.refreshStatus();
  }

  async function remove(id) {
    const reply = await ctx.call({ op: 'pair_remove', id });
    confirmRemove = null;
    if (reply && reply.type === 'ok') ctx.toast('Browser removed');
    else ctx.toast(errorText(reply), { error: true });
    pairedSig = null;
    refresh();
  }

  refresh();
  timer = setInterval(() => {
    if (typeof document === 'undefined' || document.visibilityState === 'visible') refresh();
  }, 1000);

  return {
    title: 'Pairing',
    el,
    focus() {
      el.focus();
    },
    onKey(combo) {
      if (combo === 'Escape') {
        if (confirmRemove) { confirmRemove = null; renderPaired(lastPaired); return true; }
        ctx.back();
        return true;
      }
      return false;
    },
    destroy() {
      destroyed = true;
      clearInterval(timer);
      cards.clear();
    },
  };
}
