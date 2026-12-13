// Tiny DOM builder. Text always goes in with textContent; never innerHTML.

const SVG_NS = 'http://www.w3.org/2000/svg';

/**
 * h('button', {class: 'primary', text: 'Save', on: {click}, attrs: {type: 'button'}}, ...children)
 * Children may be nodes, strings (as text), arrays, or null/false (skipped).
 */
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  applyProps(el, props);
  append(el, children);
  return el;
}

export function s(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) el.setAttribute(k, String(v));
  append(el, children);
  return el;
}

function applyProps(el, props) {
  if (!props) return;
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = Array.isArray(v) ? v.filter(Boolean).join(' ') : v;
    else if (k === 'text') el.textContent = String(v);
    else if (k === 'on') for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    else if (k === 'attrs') for (const [a, av] of Object.entries(v)) { if (av != null && av !== false) el.setAttribute(a, av === true ? '' : String(av)); }
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else el[k] = v; // value, checked, type, disabled, placeholder, id, ...
  }
}

export function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
  }
  return el;
}

export function clear(el) {
  while (el && el.firstChild) el.removeChild(el.firstChild);
}

/** Replace children in one go. */
export function replaceChildren(el, ...children) {
  clear(el);
  append(el, children);
}

/** Restart a CSS animation class (e.g. "shake"). */
export function flash(el, cls) {
  el.classList.remove(cls);
  void el.offsetWidth;
  el.classList.add(cls);
  el.addEventListener('animationend', () => el.classList.remove(cls), { once: true });
}

/** A labelled field row. */
export function field(labelText, control, hint) {
  const id = control.id || `f-${Math.random().toString(36).slice(2, 9)}`;
  control.id = id;
  return h('div', { class: 'field' },
    h('label', { attrs: { for: id }, text: labelText }),
    control,
    hint ? h('div', { class: 'hint', text: hint }) : null);
}

/** Wipe values of every input/textarea under root (used on lock). */
export function wipeInputs(root) {
  if (!root) return;
  for (const el of root.querySelectorAll('input, textarea')) {
    if (el.type === 'checkbox' || el.type === 'radio') continue;
    el.value = '';
  }
}
