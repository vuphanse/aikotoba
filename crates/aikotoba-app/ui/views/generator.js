import { h, replaceChildren } from '../dom.js';
import { defaultSpec, siteSpec, normalizeSpec, validateSpec, LIMITS } from '../lib/generator.js';
import { strengthOf, entropyText, hostOf } from '../lib/format.js';
import { generate } from '../lib/flows.js';
import { errorText } from '../lib/reply.js';

/**
 * The password generator, used as a view and inline in the edit form.
 * opts.site: a URL/domain (adds a "Site" tab, selected first).
 * opts.onUse(password): shows a "Use" button.
 */
export function createGenerator(ctx, opts = {}) {
  const site = opts.site ? siteSpec(opts.site) : null;
  const specs = { random: defaultSpec('random'), passphrase: defaultSpec('passphrase'), pin: defaultSpec('pin') };
  if (site) specs.site = site;
  const tabs = [
    site ? { mode: 'site', label: hostOf(site.site) || 'Site' } : null,
    { mode: 'random', label: 'Random' },
    { mode: 'passphrase', label: 'Passphrase' },
    { mode: 'pin', label: 'PIN' },
  ].filter(Boolean);
  let mode = tabs[0].mode;
  let current = null; // {password, bits}
  let seq = 0;
  let destroyed = false;

  const tabBar = h('div', { class: 'tabs', attrs: { role: 'tablist' } });
  const options = h('div', { class: 'gen-options' });
  const output = h('output', { class: 'gen-output mono', attrs: { 'aria-live': 'polite' } });
  const meterFill = h('div', { class: 'meter-fill' });
  const meter = h('div', { class: 'meter', attrs: { 'aria-hidden': 'true' } }, meterFill);
  const strength = h('div', { class: 'gen-strength' });
  const error = h('div', { class: 'error', attrs: { role: 'alert' } });

  const regenBtn = h('button', { type: 'button', text: 'Regenerate', title: 'Regenerate (⌘R)', on: { click: () => regenerate() } });
  const copyBtn = h('button', { type: 'button', text: 'Copy', title: 'Copy (⌘C)', on: { click: () => copy() } });
  const useBtn = opts.onUse
    ? h('button', { type: 'button', class: 'primary', text: 'Use password', on: { click: () => current && opts.onUse(current.password) } })
    : null;

  const el = h('div', { class: opts.inline ? 'generator inline' : 'generator' },
    tabBar,
    h('div', { class: 'gen-result' }, output, h('div', { class: 'gen-meta' }, meter, strength)),
    options,
    error,
    h('div', { class: 'actions' }, regenBtn, copyBtn, useBtn));

  function renderTabs() {
    replaceChildren(tabBar, tabs.map((t) => h('button', {
      type: 'button',
      class: t.mode === mode ? 'tab active' : 'tab',
      text: t.label,
      attrs: { role: 'tab', 'aria-selected': t.mode === mode ? 'true' : 'false' },
      on: { click: () => { mode = t.mode; renderTabs(); renderOptions(); regenerate(); } },
    })));
  }

  function numberRow(label, key, limits) {
    const spec = specs[mode];
    const range = h('input', { type: 'range', min: limits.min, max: limits.max, value: spec[key], attrs: { 'aria-label': label } });
    const num = h('input', { type: 'number', class: 'num', min: limits.min, max: limits.max, value: spec[key], attrs: { 'aria-label': label } });
    const set = (v) => {
      specs[mode] = normalizeSpec({ ...specs[mode], [key]: v });
      range.value = specs[mode][key];
      num.value = specs[mode][key];
      regenerate();
    };
    range.addEventListener('input', () => set(range.value));
    num.addEventListener('change', () => set(num.value));
    return h('div', { class: 'opt-row' }, h('span', { class: 'opt-label', text: label }), range, num);
  }

  function check(label, key) {
    const box = h('input', { type: 'checkbox', checked: !!specs[mode][key] });
    box.addEventListener('change', () => {
      specs[mode] = { ...specs[mode], [key]: box.checked };
      regenerate();
    });
    return h('label', { class: 'check' }, box, ` ${label}`);
  }

  function renderOptions() {
    const spec = specs[mode];
    if (mode === 'site') {
      replaceChildren(options, h('div', { class: 'hint', text: `Follows the password rules known for ${spec.site}; otherwise a 20-character password.` }));
    } else if (mode === 'random') {
      replaceChildren(options,
        numberRow('Length', 'length', LIMITS.random),
        h('div', { class: 'checks' },
          check('a–z', 'lowercase'), check('A–Z', 'uppercase'), check('0–9', 'digits'), check('!#$', 'symbols'),
          check('Avoid look-alikes', 'avoid_ambiguous')));
    } else if (mode === 'passphrase') {
      const sep = h('input', { type: 'text', class: 'sep', value: spec.separator, maxLength: 3, attrs: { 'aria-label': 'Separator', spellcheck: 'false' } });
      sep.addEventListener('input', () => {
        specs.passphrase = { ...specs.passphrase, separator: sep.value };
        regenerate();
      });
      replaceChildren(options,
        numberRow('Words', 'words', LIMITS.passphrase),
        h('div', { class: 'checks' },
          h('label', { class: 'check' }, 'Separator ', sep),
          check('Capitalize', 'capitalize'), check('Add a digit', 'add_digit')));
    } else {
      replaceChildren(options, numberRow('Digits', 'length', LIMITS.pin));
    }
  }

  async function regenerate() {
    const spec = mode === 'site' ? specs.site : normalizeSpec(specs[mode]);
    const problem = validateSpec(spec);
    error.textContent = problem || '';
    if (problem) return;
    const token = ++seq;
    try {
      const r = await generate(ctx.call, spec);
      if (destroyed || token !== seq) return;
      current = r;
      output.textContent = r.password;
      const st = strengthOf(r.bits);
      strength.textContent = entropyText(r.bits);
      meter.className = `meter level-${st.level}`;
      meterFill.style.width = `${Math.min(100, Math.round((Number(r.bits) || 0) / 1.28))}%`;
    } catch (e) {
      if (destroyed || token !== seq) return;
      error.textContent = errorText(e);
    }
  }

  async function copy() {
    if (!current) return;
    const ok = await ctx.api.copyText(current.password);
    ctx.toast(ok ? 'Password copied (not cleared automatically)' : 'Couldn’t copy', { error: !ok });
  }

  renderTabs();
  renderOptions();
  regenerate();

  return {
    el,
    regenerate,
    copy,
    /** Key handling while the generator is shown. */
    onKey(combo, e) {
      if (combo === 'Mod+R') { regenerate(); return true; }
      if (combo === 'Mod+C') {
        const sel = typeof window !== 'undefined' && window.getSelection ? String(window.getSelection()) : '';
        const inField = e && e.target && (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA');
        if (sel || inField) return false;
        copy();
        return true;
      }
      return false;
    },
    destroy() {
      destroyed = true;
      current = null;
      output.textContent = '';
    },
  };
}

export function generatorView(ctx) {
  const gen = createGenerator(ctx, {});
  const el = h('section', { class: 'view generator-view', attrs: { tabindex: '-1' } }, gen.el);
  return {
    title: 'Generator',
    el,
    focus() {
      const first = el.querySelector('.tab.active') || el;
      first.focus();
    },
    onKey(combo, e) {
      if (combo === 'Escape') { ctx.back(); return true; }
      return gen.onKey(combo, e);
    },
    destroy() {
      gen.destroy();
    },
  };
}
