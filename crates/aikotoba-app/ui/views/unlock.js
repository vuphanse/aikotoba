import { h, flash } from '../dom.js';
import { unlock, unlockWithTouchId } from '../lib/flows.js';

export function unlockView(ctx, params = {}) {
  const password = h('input', {
    type: 'password',
    class: 'big-input',
    placeholder: 'Master password',
    attrs: { autocomplete: 'current-password', 'aria-label': 'Master password', spellcheck: 'false' },
  });
  const message = h('div', { class: 'error', attrs: { role: 'alert' } });
  const submit = h('button', { type: 'submit', class: 'primary', text: 'Unlock' });
  const touchBtn = h('button', { type: 'button', class: 'touch-id', text: 'Unlock with Touch ID', hidden: true, on: { click: () => touchId() } });
  const touchHint = h('div', { class: 'hint touch-hint', hidden: true });
  const form = h('form', { class: 'unlock-form' },
    h('div', { class: 'lock-mark', attrs: { 'aria-hidden': 'true' } }),
    h('h1', { class: 'unlock-title', text: 'aikotoba is locked' }),
    password,
    message,
    h('div', { class: 'actions center' }, submit),
    touchBtn,
    touchHint);
  const el = h('section', { class: 'view unlock-view' }, form);
  let busy = false;

  function showTouch(status) {
    const ready = !!(status && status.touch_id_ready);
    touchBtn.hidden = !ready;
    touchHint.hidden = !ready;
    touchHint.textContent = ready ? 'or press ⌘T' : '';
  }
  showTouch(ctx.status());
  ctx.refreshStatus().then(showTouch);

  async function done() {
    password.value = '';
    await ctx.afterUnlock(params.next, params.nextParams);
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (busy) return;
    if (!password.value) {
      flash(form, 'shake');
      return;
    }
    busy = true;
    submit.disabled = true;
    message.textContent = '';
    const r = await unlock(ctx.call, password.value);
    busy = false;
    submit.disabled = false;
    if (r.ok) return done();
    message.textContent = r.wrongPassword ? 'Wrong password. Try again.' : r.text;
    flash(form, 'shake');
    password.select();
  });

  async function touchId() {
    if (busy || touchBtn.hidden) return;
    busy = true;
    message.textContent = '';
    const r = await unlockWithTouchId(ctx.call);
    busy = false;
    if (r.ok) return done();
    message.textContent = r.text;
    password.focus();
  }

  return {
    title: 'Locked',
    el,
    focus() {
      password.focus();
    },
    onKey(combo) {
      if (combo === 'Mod+T') { touchId(); return true; }
      if (combo === 'Escape') { ctx.hide(); return true; }
      return false;
    },
    onStatus: showTouch,
    destroy() {
      password.value = '';
    },
  };
}
