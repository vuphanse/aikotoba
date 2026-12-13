// A very small DOM, enough to render the views in Node for smoke tests.

class Node {
  constructor() {
    this.childNodes = [];
    this.parentNode = null;
  }
  get firstChild() { return this.childNodes[0] || null; }
  appendChild(c) {
    if (c.parentNode) c.parentNode.removeChild(c);
    c.parentNode = this;
    this.childNodes.push(c);
    return c;
  }
  append(...cs) { for (const c of cs) this.appendChild(typeof c === 'string' ? new Text(c) : c); }
  removeChild(c) {
    const i = this.childNodes.indexOf(c);
    if (i >= 0) this.childNodes.splice(i, 1);
    c.parentNode = null;
    return c;
  }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  contains(n) {
    for (let x = n; x; x = x.parentNode) if (x === this) return true;
    return false;
  }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(''); }
  set textContent(v) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    if (v !== '' && v != null) this.appendChild(new Text(String(v)));
  }
}

class Text extends Node {
  constructor(t) { super(); this.nodeType = 3; this.data = t; }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
}

class ClassList {
  constructor(el) { this.el = el; }
  get set() { return new Set(this.el.className.split(/\s+/).filter(Boolean)); }
  write(s) { this.el.className = [...s].join(' '); }
  add(...c) { const s = this.set; c.forEach((x) => s.add(x)); this.write(s); }
  remove(...c) { const s = this.set; c.forEach((x) => s.delete(x)); this.write(s); }
  contains(c) { return this.set.has(c); }
  toggle(c, force) {
    const on = force === undefined ? !this.contains(c) : !!force;
    if (on) this.add(c); else this.remove(c);
    return on;
  }
}

export class Element extends Node {
  constructor(tag) {
    super();
    this.nodeType = 1;
    this.tagName = tag.toUpperCase();
    this.className = '';
    this.attributes = {};
    this.dataset = {};
    this.style = {};
    this.listeners = {};
    this.classList = new ClassList(this);
    this.value = '';
    this.hidden = false;
    this.disabled = false;
    this.offsetWidth = 0;
    this.selectionStart = 0;
    this.selectionEnd = 0;
  }
  get children() { return this.childNodes.filter((c) => c.nodeType === 1); }
  setAttribute(k, v) { this.attributes[k] = String(v); if (k === 'id') this.id = String(v); if (k === 'class') this.className = String(v); }
  getAttribute(k) { return k in this.attributes ? this.attributes[k] : null; }
  removeAttribute(k) { delete this.attributes[k]; }
  addEventListener(t, fn) { (this.listeners[t] ||= []).push(fn); }
  removeEventListener(t, fn) { this.listeners[t] = (this.listeners[t] || []).filter((f) => f !== fn); }
  dispatch(type, extra = {}) {
    const ev = { type, target: this, preventDefault() { this.defaultPrevented = true; }, stopPropagation() {}, ...extra };
    for (const fn of [...(this.listeners[type] || [])]) fn(ev);
    return ev;
  }
  click() {
    if (this.disabled) return;
    this.dispatch('click');
    if (this.tagName === 'BUTTON' && this.type === 'submit') {
      let f = this.parentNode;
      while (f && f.tagName !== 'FORM') f = f.parentNode;
      if (f) f.dispatch('submit');
    }
  }
  focus() { globalThis.document.activeElement = this; }
  select() { this.selectionStart = 0; this.selectionEnd = String(this.value).length; }
  scrollIntoView() {}
  matches(sel) {
    return sel.split(',').some((part) => {
      const p = part.trim();
      const m = p.match(/^([a-z0-9]*)((?:\.[\w-]+)*)$/i);
      if (!m) return false;
      if (m[1] && m[1].toUpperCase() !== this.tagName) return false;
      const classes = m[2].split('.').filter(Boolean);
      return classes.every((c) => this.classList.contains(c));
    });
  }
  querySelectorAll(sel) {
    const out = [];
    const walk = (n) => {
      for (const c of n.children) {
        if (c.matches(sel)) out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

export function installDom() {
  const body = new Element('body');
  const doc = {
    body,
    activeElement: body,
    visibilityState: 'visible',
    createElement: (t) => new Element(t),
    createElementNS: (_ns, t) => new Element(t),
    createTextNode: (t) => new Text(t),
    addEventListener() {},
    execCommand: () => true,
  };
  globalThis.document = doc;
  globalThis.window = { getSelection: () => '', addEventListener() {} };
  return doc;
}

/** All text under a node. */
export function textOf(n) {
  return n.textContent;
}

/** Every element under root, depth first. */
export function allElements(root) {
  const out = [];
  const rec = (n) => { for (const c of n.children) { out.push(c); rec(c); } };
  rec(root);
  return out;
}

/** First element (optionally of a tag) whose text is exactly `text`. */
export function byText(root, text, tag) {
  return allElements(root).find((e) => (!tag || e.tagName === tag.toUpperCase()) && e.textContent === text) || null;
}
