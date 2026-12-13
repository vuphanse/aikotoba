// Router, shared state, header, status polling and Tauri events.
import { defaultApi } from './api.js';
import { h, clear, replaceChildren } from './dom.js';
import { comboOf, globalAction } from './lib/keys.js';
import { formatSeconds } from './lib/format.js';
import { errorText } from './lib/reply.js';
import { welcomeView } from './views/welcome.js';
import { unlockView } from './views/unlock.js';
import { searchView } from './views/search.js';
import { detailsView } from './views/details.js';
import { editView } from './views/edit.js';
import { generatorView } from './views/generator.js';
import { pairingView } from './views/pairing.js';
import { settingsView } from './views/settings.js';

const VIEWS = {
  welcome: welcomeView,
  unlock: unlockView,
  search: searchView,
  details: detailsView,
  edit: editView,
  generator: generatorView,
  pairing: pairingView,
  settings: settingsView,
};
const LOCKED_VIEWS = new Set(['welcome', 'unlock']);
const POLL_MS = 2000;

const api = defaultApi();
const viewRoot = document.getElementById('view');
const titleEl = document.getElementById('view-title');
const countdownEl = document.getElementById('countdown');
const pairBadge = document.getElementById('pair-badge');
const lockBtn = document.getElementById('lock-btn');
const menuBtn = document.getElementById('menu-btn');
const menuEl = document.getElementById('menu');
const backBtn = document.getElementById('back-btn');
const toastEl = document.getElementById('toast');

let current = null; // {name, params, view}
let stack = [];
let lastStatus = null;
let statusAt = 0;
let lockingNow = false;

const ctx = {
  api,
  state: { search: { query: '', selectedId: null } },
  call,
  go,
  back,
  reset,
  toast,
  hide,
  status: () => lastStatus,
  refreshStatus,
  afterUnlock,
};

// ---------- agent calls ----------

async function call(request) {
  const reply = await api.call(request);
  if (reply && reply.type === 'error' && reply.code === 'locked' && request.op !== 'unlock') {
    onLocked();
  }
  return reply;
}

async function refreshStatus() {
  const reply = await api.call({ op: 'status' });
  if (!reply || reply.type !== 'status') return lastStatus;
  lastStatus = reply;
  statusAt = Date.now();
  paintHeader();
  if (reply.locked && current && !LOCKED_VIEWS.has(current.name)) onLocked();
  if (current && current.view.onStatus) current.view.onStatus(reply);
  return reply;
}

// ---------- routing ----------

function render(name, params) {
  const make = VIEWS[name];
  if (!make) throw new Error(`no view ${name}`);
  if (current) destroyCurrent();
  closeMenu();
  const view = make(ctx, params || {});
  current = { name, params: params || {}, view };
  replaceChildren(viewRoot, view.el);
  viewRoot.scrollTop = 0;
  document.body.dataset.view = name;
  document.body.classList.toggle('is-locked', LOCKED_VIEWS.has(name));
  titleEl.textContent = view.title || '';
  backBtn.hidden = stack.length === 0 || LOCKED_VIEWS.has(name);
  paintHeader();
  queueMicrotask(() => view.focus && view.focus());
}

function destroyCurrent() {
  try {
    if (current.view.destroy) current.view.destroy();
  } finally {
    clear(viewRoot);
    current = null;
  }
}

/** Open a view. opts.replace: don't keep the current one in the back stack. */
function go(name, params = {}, opts = {}) {
  if (current && !opts.replace && !LOCKED_VIEWS.has(current.name)) {
    stack.push({ name: current.name, params: current.params });
    if (stack.length > 20) stack.shift();
  }
  render(name, params);
}

function back() {
  const prev = stack.pop();
  if (prev) render(prev.name, { ...prev.params, restoring: true });
  else render('search', { restoring: true });
}

function reset(name, params = {}) {
  stack = [];
  render(name, params);
}

async function afterUnlock(next, nextParams) {
  await refreshStatus();
  reset(next && VIEWS[next] && !LOCKED_VIEWS.has(next) ? next : 'search', nextParams || { fresh: true });
}

function onLocked() {
  if (lockingNow) return;
  if (current && current.name === 'unlock') return;
  if (current && current.name === 'welcome') return;
  lockingNow = true;
  try {
    ctx.state.search = { query: '', selectedId: null };
    stack = [];
    hideToast();
    reset('unlock');
  } finally {
    lockingNow = false;
  }
}

async function lockNow() {
  await api.call({ op: 'lock' });
  onLocked();
  refreshStatus();
}

async function hide() {
  closeMenu();
  try {
    await api.hideWindow();
  } catch {
    // ignore: not running in Tauri
  }
}

// ---------- header ----------

function secondsLeft() {
  if (!lastStatus || lastStatus.locked || lastStatus.seconds_until_lock == null) return null;
  const elapsed = Math.floor((Date.now() - statusAt) / 1000);
  return Math.max(0, lastStatus.seconds_until_lock - elapsed);
}

function paintHeader() {
  const locked = !current || LOCKED_VIEWS.has(current.name);
  const left = locked ? null : secondsLeft();
  countdownEl.hidden = left == null;
  if (left != null) {
    countdownEl.textContent = `Locks in ${formatSeconds(left)}`;
    countdownEl.classList.toggle('soon', left <= 30);
  }
  const pending = (!locked && lastStatus && lastStatus.pending_pairings) || 0;
  pairBadge.hidden = pending === 0 || (current && current.name === 'pairing');
  pairBadge.textContent = pending === 1 ? '1 pairing request' : `${pending} pairing requests`;
}

function toggleMenu() {
  if (menuEl.hidden) openMenu();
  else closeMenu();
}

function openMenu() {
  const item = (label, keys, fn) => h('button', {
    type: 'button',
    class: 'menu-item',
    attrs: { role: 'menuitem' },
    on: { click: () => { closeMenu(); fn(); } },
  }, h('span', { text: label }), keys ? h('kbd', { text: keys }) : null);
  replaceChildren(menuEl,
    item('Search', '⌘K', () => reset('search', { restoring: true })),
    item('New item', '⌘N', () => go('edit', {})),
    item('Generator', '⌘G', () => go('generator')),
    item('Pairing', '⌘P', () => go('pairing')),
    item('Settings', '⌘,', () => go('settings')),
    h('hr'),
    item('Lock', '⌘L', () => lockNow()),
    item('Hide window', '⌘W', () => hide()));
  menuEl.hidden = false;
  menuBtn.setAttribute('aria-expanded', 'true');
  const first = menuEl.querySelector('button');
  if (first) first.focus();
}

function closeMenu() {
  if (menuEl.hidden) return;
  menuEl.hidden = true;
  menuBtn.setAttribute('aria-expanded', 'false');
  clear(menuEl);
}

// ---------- toast ----------

let toastTimer = null;
function toast(text, { error = false } = {}) {
  toastEl.textContent = text;
  toastEl.classList.toggle('error', !!error);
  toastEl.hidden = false;
  toastEl.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(hideToast, error ? 4000 : 2600);
}

function hideToast() {
  clearTimeout(toastTimer);
  toastEl.classList.remove('show');
  toastEl.hidden = true;
  toastEl.textContent = '';
}

// ---------- keyboard ----------

function runGlobal(action) {
  switch (action) {
    case 'lock': lockNow(); break;
    case 'settings': if (current.name !== 'settings') go('settings'); break;
    case 'add': go('edit', {}); break;
    case 'generator': if (current.name !== 'generator') go('generator'); break;
    case 'pairing': if (current.name !== 'pairing') go('pairing'); break;
    case 'search': reset('search', { restoring: true }); break;
    case 'hide': hide(); break;
    default: break;
  }
}

document.addEventListener('keydown', (e) => {
  if (e.isComposing) return;
  const combo = comboOf(e);
  if (!combo || !current) return;
  if (!menuEl.hidden) {
    if (combo === 'Escape') {
      e.preventDefault();
      closeMenu();
      menuBtn.focus();
      return;
    }
    if (combo === 'ArrowDown' || combo === 'ArrowUp') {
      e.preventDefault();
      const items = [...menuEl.querySelectorAll('button')];
      const i = items.indexOf(document.activeElement);
      const next = items[(i + (combo === 'ArrowDown' ? 1 : items.length - 1)) % items.length];
      if (next) next.focus();
      return;
    }
    return;
  }
  if (current.view.onKey && current.view.onKey(combo, e)) {
    e.preventDefault();
    return;
  }
  if (!LOCKED_VIEWS.has(current.name)) {
    const action = globalAction(combo);
    if (action) {
      e.preventDefault();
      runGlobal(action);
      return;
    }
  }
  if (combo === 'Escape') {
    e.preventDefault();
    if (LOCKED_VIEWS.has(current.name) || current.name === 'search') hide();
    else back();
  }
});

document.addEventListener('click', (e) => {
  if (!menuEl.hidden && !menuEl.contains(e.target) && e.target !== menuBtn) closeMenu();
});

lockBtn.addEventListener('click', () => lockNow());
menuBtn.addEventListener('click', (e) => { e.stopPropagation(); toggleMenu(); });
backBtn.addEventListener('click', () => back());
pairBadge.addEventListener('click', () => go('pairing'));

// ---------- polling ----------

setInterval(() => {
  if (document.visibilityState === 'visible') refreshStatus();
}, POLL_MS);
setInterval(() => {
  if (document.visibilityState === 'visible') paintHeader();
}, 1000);
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible') refreshStatus();
});
window.addEventListener('focus', () => {
  refreshStatus();
  if (current && current.view.refresh) current.view.refresh();
  if (current && current.view.focus && document.activeElement === document.body) current.view.focus();
});

// ---------- Tauri events ----------

async function onShowView(which) {
  const s = await refreshStatus();
  if (s && !s.vault_exists) {
    if (!current || current.name !== 'welcome') reset('welcome', { path: s.vault });
    return;
  }
  const locked = !s || s.locked;
  if (which === 'pairing') {
    if (locked) reset('unlock', { next: 'pairing', nextParams: { highlightNewest: true } });
    else if (current && current.name === 'pairing') render('pairing', { highlightNewest: true });
    else go('pairing', { highlightNewest: true });
    return;
  }
  if (which === 'unlock') {
    if (locked) reset('unlock');
    else reset('search', { fresh: true });
    return;
  }
  // "search" (the global shortcut): fresh query, focused box.
  if (locked) {
    reset('unlock', { next: 'search' });
  } else if (current && current.name === 'search' && current.view.reset) {
    stack = [];
    current.view.reset();
  } else {
    reset('search', { fresh: true });
  }
}

async function start() {
  try {
    await api.listen('show-view', (payload) => onShowView(payload));
    await api.listen('locked', () => onLocked());
  } catch (e) {
    console.warn('event listen failed', e);
  }
  let info = null;
  try {
    info = await api.vaultInfo();
  } catch (e) {
    toast(errorText(e), { error: true });
  }
  if (info && info.exists === false) {
    reset('welcome', { path: info.path });
    return;
  }
  const s = await refreshStatus();
  reset(s && !s.locked ? 'search' : 'unlock', { fresh: true });
}

start();
