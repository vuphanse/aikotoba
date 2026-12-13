import { h, field, replaceChildren, wipeInputs } from '../dom.js';
import { NEW_KINDS, fieldsForKind, validateEntry, buildNewEntry, buildChanges, isEmptyChanges } from '../lib/validate.js';
import { kindLabel, secretLabel } from '../lib/format.js';
import { ensure, errorText } from '../lib/reply.js';
import { createGenerator } from './generator.js';

/** Add (params.id absent) or edit (params.id) an entry. */
export function editView(ctx, params = {}) {
  const isNew = !params.id;
  let original = null;
  let gen = null;
  let destroyed = false;

  const form = h('form', { class: 'edit-form', attrs: { autocomplete: 'off', novalidate: true } });
  const error = h('div', { class: 'error', attrs: { role: 'alert' } });
  const el = h('section', { class: 'view edit-view' }, form);

  const inputs = {
    kind: h('select', { attrs: { 'aria-label': 'Kind' } }, NEW_KINDS.map((k) => h('option', { value: k, text: kindLabel(k) }))),
    title: h('input', { type: 'text', attrs: { spellcheck: 'false', required: true } }),
    url: h('input', { type: 'text', placeholder: 'https://example.com', attrs: { spellcheck: 'false', autocapitalize: 'off' } }),
    username: h('input', { type: 'text', attrs: { spellcheck: 'false', autocapitalize: 'off' } }),
    secret: h('input', { type: 'password', class: 'mono', attrs: { spellcheck: 'false', autocomplete: 'new-password' } }),
    totp: h('input', { type: 'text', class: 'mono', placeholder: 'Base32 secret or otpauth:// link', attrs: { spellcheck: 'false', autocapitalize: 'off' } }),
    notes: h('textarea', { rows: 4, attrs: { spellcheck: 'false' } }),
    removeTotp: h('input', { type: 'checkbox' }),
  };
  inputs.kind.value = params.kind && NEW_KINDS.includes(params.kind) ? params.kind : 'login';

  const showSecret = h('button', { type: 'button', class: 'small', text: 'Show', on: { click: () => {
    const shown = inputs.secret.type === 'text';
    inputs.secret.type = shown ? 'password' : 'text';
    showSecret.textContent = shown ? 'Show' : 'Hide';
  } } });
  const genBtn = h('button', { type: 'button', class: 'small', text: 'Generate', on: { click: () => toggleGenerator() } });
  const genSlot = h('div', { class: 'gen-slot' });

  function kind() {
    return isNew ? inputs.kind.value : (original && original.kind) || 'login';
  }

  function render() {
    const k = kind();
    const fields = fieldsForKind(k);
    const parts = [];
    if (isNew) parts.push(field('Kind', inputs.kind));
    else parts.push(h('div', { class: 'muted kind-line', text: kindLabel(k) }));
    parts.push(field('Title', inputs.title));
    if (fields.includes('url')) parts.push(field('Website', inputs.url));
    if (fields.includes('username')) parts.push(field('Username', inputs.username));
    if (fields.includes('secret')) {
      inputs.secret.id = inputs.secret.id || 'f-secret';
      parts.push(h('div', { class: 'field' },
        h('label', { attrs: { for: inputs.secret.id }, text: secretLabel(k) }),
        h('div', { class: 'input-with-buttons' }, inputs.secret, showSecret, genBtn),
        genSlot));
    }
    if (fields.includes('totp')) {
      const has = !isNew && original && original.has_totp;
      if (has) inputs.totp.placeholder = 'Leave empty to keep the current one';
      parts.push(field('2FA secret (TOTP)', inputs.totp));
      if (has) parts.push(h('label', { class: 'check' }, inputs.removeTotp, ' Remove 2FA from this item'));
    }
    if (fields.includes('notes')) parts.push(field('Notes', inputs.notes));
    parts.push(error);
    parts.push(h('div', { class: 'actions sticky-actions' },
      h('span', { class: 'muted', text: '⌘↵ to save' }),
      h('button', { type: 'button', text: 'Cancel', on: { click: () => ctx.back() } }),
      h('button', { type: 'submit', class: 'primary', text: isNew ? 'Add' : 'Save' })));
    replaceChildren(form, parts);
  }

  inputs.kind.addEventListener('change', () => {
    closeGenerator();
    render();
    inputs.title.focus();
  });

  function toggleGenerator() {
    if (gen) return closeGenerator();
    gen = createGenerator(ctx, {
      site: inputs.url.value.trim() || null,
      inline: true,
      onUse: (pw) => {
        inputs.secret.value = pw;
        closeGenerator();
        inputs.secret.focus();
      },
    });
    genSlot.appendChild(gen.el);
    genBtn.textContent = 'Close generator';
  }

  function closeGenerator() {
    if (!gen) return;
    gen.destroy();
    gen.el.remove();
    gen = null;
    genBtn.textContent = 'Generate';
  }

  function values() {
    return {
      kind: kind(),
      title: inputs.title.value,
      url: inputs.url.value,
      username: inputs.username.value,
      secret: inputs.secret.value,
      totp: inputs.totp.value,
      notes: inputs.notes.value,
      removeTotp: inputs.removeTotp.checked,
    };
  }

  let saving = false;
  async function save() {
    if (saving) return;
    const v = values();
    const problem = validateEntry(v);
    if (problem) {
      error.textContent = problem;
      inputs.title.focus();
      return;
    }
    error.textContent = '';
    saving = true;
    try {
      if (isNew) {
        const reply = ensure(await ctx.call({ op: 'add', entry: buildNewEntry(v) }), 'added');
        ctx.toast(`Added “${v.title.trim()}”`);
        ctx.state.search.selectedId = reply.id;
        ctx.go('details', { id: reply.id }, { replace: true });
      } else {
        const changes = buildChanges(original, v);
        if (isEmptyChanges(changes)) {
          ctx.back();
          return;
        }
        ensure(await ctx.call({ op: 'edit', id: original.id, changes }), 'ok');
        ctx.toast('Saved');
        ctx.back();
      }
    } catch (e) {
      error.textContent = errorText(e);
    } finally {
      saving = false;
    }
  }

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    save();
  });

  async function load() {
    if (isNew) {
      if (params.title) inputs.title.value = params.title;
      render();
      return;
    }
    const reply = await ctx.call({ op: 'get', query: params.id });
    if (destroyed) return;
    try {
      const e = ensure(reply, 'entry').entry;
      original = { ...e, notes: e.notes || '', secret: e.secret || '', url: e.url || '', username: e.username || '' };
      inputs.title.value = e.title || '';
      inputs.url.value = e.url || '';
      inputs.username.value = e.username || '';
      inputs.secret.value = e.secret || '';
      inputs.notes.value = e.notes || '';
      render();
      inputs.title.focus();
    } catch (err) {
      replaceChildren(form, h('div', { class: 'empty', text: errorText(err) }));
    }
  }

  load();

  return {
    title: isNew ? 'New item' : 'Edit',
    el,
    focus() {
      (isNew ? inputs.kind : inputs.title).focus();
    },
    onKey(combo, e) {
      if (combo === 'Mod+Enter') { save(); return true; }
      if (combo === 'Escape') {
        if (gen) { closeGenerator(); return true; }
        ctx.back();
        return true;
      }
      if (gen && gen.onKey(combo, e)) return true;
      if (combo === 'Mod+G' && kind() !== 'note' && kind() !== 'ssh') { toggleGenerator(); return true; }
      return false;
    },
    destroy() {
      destroyed = true;
      closeGenerator();
      wipeInputs(el);
      for (const i of Object.values(inputs)) if (i.tagName !== 'SELECT' && i.type !== 'checkbox') i.value = '';
      if (original) original.secret = '';
      original = null;
    },
  };
}
