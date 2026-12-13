import { h, clear, replaceChildren } from '../dom.js';
import { createSearchModel } from '../lib/searchModel.js';
import { searchAction, caretAtEnd } from '../lib/keys.js';
import { badgesFor, subtitleFor, openableUrl } from '../lib/format.js';
import { copyField, missingFieldText } from '../lib/flows.js';
import { errorText } from '../lib/reply.js';

const PAGE = 6;

export function searchView(ctx, params = {}) {
  const input = h('input', {
    class: 'search-input',
    type: 'text',
    placeholder: 'Search logins, tokens, notes…',
    attrs: { autocomplete: 'off', autocorrect: 'off', autocapitalize: 'off', spellcheck: 'false', 'aria-label': 'Search the vault', 'aria-controls': 'results', role: 'combobox', 'aria-expanded': 'true' },
  });
  const list = h('ul', { class: 'results', id: 'results', attrs: { role: 'listbox', 'aria-label': 'Results' } });
  const empty = h('div', { class: 'empty', attrs: { role: 'status' } });
  const footer = h('div', { class: 'keyhints', attrs: { 'aria-hidden': 'true' } },
    hint('↵', 'copy password'), hint('⇧↵', 'username'), hint('⌘T', '2FA'), hint('⌘O', 'open'), hint('→', 'details'));
  const el = h('section', { class: 'view search-view' },
    h('div', { class: 'search-bar' }, input),
    list, empty, footer);

  const model = createSearchModel(ctx.call, { onChange: render });
  // params.restoring is set by the app when coming back to this view.
  if (!params.restoring) {
    if (params.fresh) ctx.state.search.query = '';
    if (params.query != null) ctx.state.search.query = String(params.query);
    ctx.state.search.selectedId = null;
  }
  input.value = ctx.state.search.query || '';
  model.state.query = input.value;

  input.addEventListener('input', () => {
    ctx.state.search.query = input.value;
    model.setQuery(input.value);
  });

  function render(state) {
    clear(list);
    state.results.forEach((entry, i) => {
      const selected = i === state.index;
      const badges = badgesFor(entry).map((b) => h('span', { class: `badge badge-${b.tone}`, text: b.text }));
      const li = h('li', {
        class: selected ? 'row selected' : 'row',
        id: `row-${i}`,
        attrs: { role: 'option', 'aria-selected': selected ? 'true' : 'false' },
        on: {
          mousedown: (e) => e.preventDefault(), // keep focus in the search box
          click: () => {
            model.select(i);
            openDetails();
          },
          mousemove: () => model.select(i),
        },
      },
      h('div', { class: 'row-main' },
        h('div', { class: 'row-title', text: entry.title || '(untitled)' }),
        h('div', { class: 'row-sub', text: subtitleFor(entry) })),
      h('div', { class: 'badges' }, badges));
      list.appendChild(li);
    });
    if (state.index >= 0) {
      input.setAttribute('aria-activedescendant', `row-${state.index}`);
      const row = list.children[state.index];
      if (row && row.scrollIntoView) row.scrollIntoView({ block: 'nearest' });
    } else {
      input.removeAttribute('aria-activedescendant');
    }
    if (state.error) {
      empty.textContent = errorText(state.error);
      empty.hidden = false;
    } else if (state.loaded && state.results.length === 0) {
      empty.textContent = state.query ? `Nothing matches “${state.query}”.` : 'The vault is empty. Press ⌘N to add a login.';
      empty.hidden = false;
    } else {
      empty.hidden = true;
    }
  }

  async function current() {
    await model.flush();
    return model.selected();
  }

  async function copy(field, { hideAfter = false } = {}) {
    const entry = await current();
    const missing = missingFieldText(entry, field);
    if (missing) return ctx.toast(missing, { error: true });
    const r = await copyField(ctx.call, entry.id, field);
    ctx.toast(r.text, { error: !r.ok });
    if (r.ok && hideAfter) ctx.hide();
  }

  async function openUrl() {
    const entry = await current();
    const missing = missingFieldText(entry, 'url');
    if (missing) return ctx.toast(missing, { error: true });
    const url = openableUrl(entry.url);
    if (!url) return ctx.toast('Only http and https addresses can be opened.', { error: true });
    try {
      await ctx.api.openUrl(url);
      ctx.hide();
    } catch (e) {
      ctx.toast(errorText(e), { error: true });
    }
  }

  async function openDetails() {
    const entry = await current();
    if (!entry) return;
    ctx.state.search.selectedId = entry.id;
    ctx.go('details', { id: entry.id });
  }

  function onKey(combo, e) {
    const action = searchAction(combo);
    if (!action) return false;
    const inInput = e && e.target === input;
    switch (action) {
      case 'down': model.move(1); return true;
      case 'up': model.move(-1); return true;
      case 'page-down': model.move(PAGE); return true;
      case 'page-up': model.move(-PAGE); return true;
      case 'copy-password': copy('password', { hideAfter: true }); return true;
      case 'copy-username': copy('username'); return true;
      case 'copy-totp': copy('totp'); return true;
      case 'open-url': openUrl(); return true;
      case 'details':
        if (combo === 'ArrowRight' && inInput && !caretAtEnd(input)) return false;
        openDetails();
        return true;
      case 'escape':
        if (input.value) {
          input.value = '';
          ctx.state.search.query = '';
          model.setQuery('');
          model.flush();
        } else {
          ctx.hide();
        }
        return true;
      default:
        return false;
    }
  }

  model.refresh({ keepSelection: false }).then(() => {
    const want = ctx.state.search.selectedId;
    if (want) {
      const i = model.state.results.findIndex((r) => r.id === want);
      if (i >= 0) model.select(i);
    }
  });

  return {
    title: 'Search',
    el,
    focus() {
      input.focus();
      input.select();
    },
    onKey,
    /** Called when the window comes back, so entries added elsewhere show up. */
    refresh() {
      return model.refresh({ keepSelection: true });
    },
    /** Called by the app when the shortcut opens quick search again. */
    reset() {
      input.value = '';
      ctx.state.search.query = '';
      model.setQuery('');
      model.flush();
      input.focus();
    },
    destroy() {
      model.dispose();
      replaceChildren(list);
    },
  };
}

function hint(key, text) {
  return h('span', { class: 'keyhint' }, h('kbd', { text: key }), ` ${text}`);
}
