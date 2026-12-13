import { h, field, replaceChildren } from '../dom.js';
import { checkNewPassword, MIN_MASTER_LENGTH } from '../lib/validate.js';
import { errorText } from '../lib/reply.js';

export function welcomeView(ctx, params = {}) {
  const el = h('section', { class: 'view welcome-view' });
  let phrase = null;

  const pw1 = h('input', { type: 'password', attrs: { autocomplete: 'new-password', spellcheck: 'false' } });
  const pw2 = h('input', { type: 'password', attrs: { autocomplete: 'new-password', spellcheck: 'false' } });
  const error = h('div', { class: 'error', attrs: { role: 'alert' } });
  const createBtn = h('button', { type: 'submit', class: 'primary', text: 'Create vault' });

  function renderCreate() {
    const form = h('form', { class: 'welcome-form' },
      h('h1', { text: 'Welcome to aikotoba' }),
      h('p', { class: 'lead', text: 'Your passwords stay on this Mac, encrypted with a master password only you know.' }),
      field('Master password', pw1, `At least ${MIN_MASTER_LENGTH} characters. A few unrelated words work well.`),
      field('Type it again', pw2),
      error,
      h('div', { class: 'actions' }, createBtn),
      params.path ? h('div', { class: 'hint path', text: `The vault will be saved at ${params.path}` }) : null);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const problem = checkNewPassword(pw1.value, pw2.value);
      if (problem) {
        error.textContent = problem;
        (pw1.value.length < MIN_MASTER_LENGTH ? pw1 : pw2).focus();
        return;
      }
      error.textContent = '';
      createBtn.disabled = true;
      createBtn.textContent = 'Creating…';
      try {
        const r = await ctx.api.createVault(pw1.value);
        pw1.value = '';
        pw2.value = '';
        phrase = Array.isArray(r && r.phrase) ? r.phrase : [];
        renderPhrase();
      } catch (err) {
        error.textContent = errorText(err);
        createBtn.disabled = false;
        createBtn.textContent = 'Create vault';
      }
    });
    replaceChildren(el, form);
  }

  function renderPhrase() {
    const box = h('input', { type: 'checkbox' });
    const cont = h('button', { type: 'button', class: 'primary', text: 'Continue', disabled: true });
    box.addEventListener('change', () => { cont.disabled = !box.checked; });
    cont.addEventListener('click', () => {
      if (!box.checked) return;
      phrase = null;
      ctx.refreshStatus();
      ctx.reset('search', { fresh: true });
    });
    const grid = h('ol', { class: 'phrase-grid' },
      phrase.map((w, i) => h('li', {}, h('span', { class: 'num', text: `${i + 1}` }), h('span', { class: 'word mono', text: w }))));
    replaceChildren(el, h('div', { class: 'phrase' },
      h('h1', { text: 'Your recovery phrase' }),
      h('p', { class: 'lead', text: 'If you forget the master password, these 24 words are the only way back in. Write them down on paper and keep them somewhere safe. They won’t be shown again.' }),
      grid,
      h('label', { class: 'check' }, box, ' I wrote it down'),
      h('div', { class: 'actions' }, cont)));
    box.focus();
  }

  renderCreate();

  return {
    title: 'Welcome',
    el,
    focus() {
      if (!phrase) pw1.focus();
    },
    onKey(combo) {
      if (combo === 'Escape') { ctx.hide(); return true; }
      return false;
    },
    destroy() {
      pw1.value = '';
      pw2.value = '';
      phrase = null;
      replaceChildren(el);
    },
  };
}
