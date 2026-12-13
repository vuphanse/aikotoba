import { h, field, replaceChildren, wipeInputs } from '../dom.js';
import { parseSettingsForm, prettyAccelerator } from '../lib/settings.js';
import { checkNewPassword, MIN_MASTER_LENGTH } from '../lib/validate.js';
import { summarizeImport, needsPolicy, hasWork, POLICIES } from '../lib/importer.js';
import { summarizeAudit } from '../lib/audit.js';
import { saveSettings, importDryRun, importForReal } from '../lib/flows.js';
import { ensure, errorText } from '../lib/reply.js';

export function settingsView(ctx) {
  const el = h('section', { class: 'view settings-view', attrs: { tabindex: '-1' } });
  let destroyed = false;
  const status = () => ctx.status() || {};

  // ---------- general ----------
  const autoLock = h('input', { type: 'number', class: 'num', min: 0, max: 1440, attrs: { inputmode: 'numeric' } });
  const clip = h('input', { type: 'number', class: 'num', min: 0, max: 3600, attrs: { inputmode: 'numeric' } });
  const hotkey = h('input', { type: 'text', class: 'mono', attrs: { spellcheck: 'false', autocapitalize: 'off' } });
  const hotkeyPretty = h('span', { class: 'kbd-pretty' });
  const lockOnSleep = h('input', { type: 'checkbox' });
  const generalMsg = h('div', { class: 'form-msg', attrs: { role: 'status' } });
  hotkey.addEventListener('input', () => { hotkeyPretty.textContent = prettyAccelerator(hotkey.value); });

  const general = h('form', { class: 'card' },
    h('h2', { class: 'section-title', text: 'General' }),
    h('div', { class: 'inline-fields' },
      field('Lock after (minutes)', autoLock, '0 = never'),
      field('Clear clipboard after (seconds)', clip, '0 = never')),
    field('Quick search shortcut', hotkey, 'Tauri accelerator syntax, like CommandOrControl+Shift+Space. Modifiers: CommandOrControl, Control, Alt, Shift.'),
    h('div', { class: 'hint' }, 'Shown as ', hotkeyPretty),
    h('label', { class: 'check' }, lockOnSleep, ' Lock when the Mac sleeps or the screen locks'),
    generalMsg,
    h('div', { class: 'actions' }, h('button', { type: 'submit', class: 'primary', text: 'Save' })));

  function fill(settings) {
    autoLock.value = settings.auto_lock_minutes;
    clip.value = settings.clipboard_clear_seconds;
    hotkey.value = settings.hotkey || '';
    hotkeyPretty.textContent = prettyAccelerator(hotkey.value);
    lockOnSleep.checked = !!settings.lock_on_sleep;
  }

  general.addEventListener('submit', async (e) => {
    e.preventDefault();
    const parsed = parseSettingsForm({ autoLockMinutes: autoLock.value, clipboardClearSeconds: clip.value, hotkey: hotkey.value, lockOnSleep: lockOnSleep.checked });
    if (parsed.error) {
      say(generalMsg, parsed.error, true);
      ({ autoLockMinutes: autoLock, clipboardClearSeconds: clip, hotkey })[parsed.field]?.focus();
      return;
    }
    try {
      const saved = await saveSettings(ctx.call, parsed.settings);
      if (saved) fill(saved);
      say(generalMsg, 'Saved.');
      ctx.refreshStatus();
    } catch (err) {
      say(generalMsg, errorText(err), true);
    }
  });

  // ---------- Touch ID ----------
  const touchBox = h('input', { type: 'checkbox' });
  const touchMsg = h('div', { class: 'form-msg', attrs: { role: 'status' } });
  const touch = h('div', { class: 'card', hidden: true },
    h('h2', { class: 'section-title', text: 'Touch ID' }),
    h('label', { class: 'check' }, touchBox, ' Unlock with Touch ID'),
    h('div', { class: 'hint', text: 'The master password is still needed after the app restarts and at least once every 14 days.' }),
    touchMsg);
  touchBox.addEventListener('change', async () => {
    const want = touchBox.checked;
    touchBox.disabled = true;
    const reply = await ctx.call({ op: want ? 'touch_id_enable' : 'touch_id_disable' });
    touchBox.disabled = false;
    if (reply && reply.type === 'ok') {
      say(touchMsg, want ? 'Touch ID is on.' : 'Touch ID is off.');
    } else {
      touchBox.checked = !want;
      say(touchMsg, errorText(reply), true);
    }
    const s = await ctx.refreshStatus();
    if (s) touchBox.checked = !!s.touch_id_enabled;
  });

  function fillTouch(s) {
    touch.hidden = !s.touch_id_available;
    touchBox.checked = !!s.touch_id_enabled;
  }

  // ---------- master password ----------
  const cur = h('input', { type: 'password', attrs: { autocomplete: 'current-password' } });
  const new1 = h('input', { type: 'password', attrs: { autocomplete: 'new-password' } });
  const new2 = h('input', { type: 'password', attrs: { autocomplete: 'new-password' } });
  const pwMsg = h('div', { class: 'form-msg', attrs: { role: 'status' } });
  const pwForm = h('form', { class: 'card' },
    h('h2', { class: 'section-title', text: 'Master password' }),
    field('Current password', cur),
    field('New password', new1, `At least ${MIN_MASTER_LENGTH} characters.`),
    field('New password again', new2),
    pwMsg,
    h('div', { class: 'actions' }, h('button', { type: 'submit', text: 'Change password' })));
  pwForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!cur.value) return say(pwMsg, 'Enter the current password.', true);
    const problem = checkNewPassword(new1.value, new2.value);
    if (problem) return say(pwMsg, problem, true);
    const reply = await ctx.call({ op: 'change_password', current_password: cur.value, new_password: new1.value });
    if (reply && reply.type === 'ok') {
      wipeInputs(pwForm);
      say(pwMsg, 'Master password changed.');
    } else {
      say(pwMsg, reply && reply.code === 'wrong_password' ? 'The current password is wrong.' : errorText(reply), true);
    }
  });

  // ---------- import ----------
  const importBody = h('div', { class: 'import-body' });
  const importCard = h('div', { class: 'card' },
    h('h2', { class: 'section-title', text: 'Import from Google Password Manager' }),
    h('p', { class: 'hint', text: 'In Google Password Manager, open Settings and choose Export passwords. Then pick the CSV file here. Nothing is imported until you confirm.' }),
    importBody);

  function importStart(message) {
    replaceChildren(importBody,
      message ? h('div', { class: 'form-msg', text: message }) : null,
      h('div', { class: 'actions' }, h('button', { type: 'button', text: 'Choose CSV…', on: { click: pickAndPreview } })));
  }

  async function pickAndPreview() {
    let path;
    try {
      path = await ctx.api.pickCsv();
    } catch (e) {
      return importStart(errorText(e));
    }
    if (!path) return;
    replaceChildren(importBody, h('div', { class: 'muted', text: 'Reading…' }));
    let answer;
    try {
      answer = await importDryRun(ctx.api.importGoogle, path);
    } catch (e) {
      return importStart(errorText(e));
    }
    if (destroyed) return;
    const sum = summarizeImport(answer, { dryRun: true });
    if (!sum.ok) return importStart(sum.error);
    showPreview(path, sum);
  }

  function showPreview(path, sum) {
    const lines = sum.lines.map((l) => h('p', { text: l }));
    const conflictList = sum.conflicts.length
      ? h('ul', { class: 'conflicts' }, sum.conflicts.map((c) => h('li', { text: c })))
      : null;
    let policy = 'keep-both';
    const policyBox = needsPolicy(sum)
      ? h('fieldset', { class: 'policy' },
        h('legend', { text: 'When the password differs' }),
        POLICIES.map((p) => {
          const radio = h('input', { type: 'radio', name: 'import-policy', value: p.value, checked: p.value === policy });
          radio.addEventListener('change', () => { if (radio.checked) policy = p.value; });
          return h('label', { class: 'check radio' }, radio, h('span', {}, ` ${p.label}`, h('span', { class: 'hint inline', text: ` ${p.hint}` })));
        }))
      : null;
    const del = h('input', { type: 'checkbox', checked: true });
    const go = h('button', { type: 'button', class: 'primary', text: 'Import', disabled: !hasWork(sum) });
    const cancel = h('button', { type: 'button', text: 'Cancel', on: { click: () => importStart() } });
    go.addEventListener('click', async () => {
      go.disabled = true;
      go.textContent = 'Importing…';
      let answer;
      try {
        answer = await importForReal(ctx.api.importGoogle, path, policy, del.checked);
      } catch (e) {
        return importStart(errorText(e));
      }
      const done = summarizeImport(answer, { dryRun: false });
      importStart(done.ok ? `${done.lines.join(' ')}${del.checked ? ' The CSV was deleted.' : ''}` : done.error);
      ctx.refreshStatus();
    });
    replaceChildren(importBody,
      h('div', { class: 'import-summary' }, lines, conflictList),
      policyBox,
      h('label', { class: 'check' }, del, ' Delete the CSV afterwards'),
      h('div', { class: 'hint', text: 'The CSV holds your passwords in plain text.' }),
      h('div', { class: 'actions' }, cancel, go));
  }

  // ---------- audit ----------
  const auditBody = h('div', { class: 'audit-body' });
  const auditCard = h('div', { class: 'card' },
    h('h2', { class: 'section-title', text: 'Password audit' }),
    h('p', { class: 'hint', text: 'Finds reused, weak and duplicate passwords. Nothing leaves this Mac.' }),
    auditBody);

  function auditStart(msg) {
    replaceChildren(auditBody,
      msg ? h('div', { class: 'form-msg error', text: msg }) : null,
      h('div', { class: 'actions' }, h('button', { type: 'button', text: 'Run audit', on: { click: runAudit } })));
  }

  async function runAudit() {
    replaceChildren(auditBody, h('div', { class: 'muted', text: 'Checking…' }));
    let r;
    try {
      r = ensure(await ctx.call({ op: 'audit' }), 'audit');
    } catch (e) {
      return auditStart(errorText(e));
    }
    if (destroyed) return;
    const sum = summarizeAudit(r);
    replaceChildren(auditBody,
      h('p', { text: sum.headline }),
      sum.groups.map((g) => h('div', { class: `audit-group audit-${g.kind}` },
        h('div', { class: 'audit-title', text: g.title }),
        h('ul', {}, g.items.map((it) => h('li', {}, h('button', {
          type: 'button',
          class: 'link',
          text: it.label,
          on: { click: () => ctx.reset('search', { query: it.query }) },
        })))))),
      h('div', { class: 'actions' }, h('button', { type: 'button', class: 'small', text: 'Run again', on: { click: runAudit } })));
  }

  // ---------- SSH ----------
  const sshBody = h('div', { class: 'ssh-body' });
  const sshCard = h('div', { class: 'card' },
    h('h2', { class: 'section-title', text: 'SSH keys' }),
    sshBody,
    h('p', { class: 'hint' }, 'Add keys with ', h('code', { text: 'aiko ssh add' }), '. ', h('code', { text: 'SSH_AUTH_SOCK' }), ' is shown by ', h('code', { text: 'aiko ssh env' }), '.'));

  async function loadSsh() {
    const reply = await ctx.call({ op: 'ssh_keys' });
    if (destroyed) return;
    let r;
    try {
      r = ensure(reply, 'ssh_keys');
    } catch (e) {
      replaceChildren(sshBody, h('div', { class: 'muted', text: errorText(e) }));
      return;
    }
    if (!r.keys || r.keys.length === 0) {
      replaceChildren(sshBody, h('div', { class: 'muted', text: 'No SSH keys yet.' }));
      return;
    }
    replaceChildren(sshBody, h('ul', { class: 'ssh-list' }, r.keys.map((k) => h('li', {},
      h('div', { class: 'ssh-main' },
        h('div', { class: 'ssh-title', text: k.title }),
        h('div', { class: 'mono small muted', text: k.fingerprint })),
      h('button', { type: 'button', class: 'small', text: 'Copy public key', on: { click: async () => {
        const ok = await ctx.api.copyText(k.public_key);
        ctx.toast(ok ? 'Public key copied' : 'Couldn’t copy', { error: !ok });
      } } })))));
  }

  // ---------- about ----------
  const aboutText = h('div', { class: 'muted' });
  const about = h('div', { class: 'card' },
    h('h2', { class: 'section-title', text: 'About' }),
    aboutText,
    h('div', { class: 'actions' }, h('button', { type: 'button', class: 'danger-quiet', text: 'Quit aikotoba', on: { click: () => ctx.api.quit() } })));

  function fillAbout(s) {
    const parts = [];
    if (s.version) parts.push(`aikotoba ${s.version}`);
    if (s.protocol != null) parts.push(`protocol ${s.protocol}`);
    if (s.entries != null) parts.push(`${s.entries} ${s.entries === 1 ? 'item' : 'items'}`);
    replaceChildren(aboutText, h('div', { text: parts.join(' · ') }), s.vault ? h('div', { class: 'small path', text: s.vault }) : null);
  }

  el.append(general, touch, pwForm, importCard, auditCard, sshCard, about);
  importStart();
  auditStart();
  fillTouch(status());
  fillAbout(status());

  (async () => {
    try {
      const r = ensure(await ctx.call({ op: 'get_settings' }), 'settings');
      if (!destroyed) fill(r.settings);
    } catch (e) {
      say(generalMsg, errorText(e), true);
    }
    const s = await ctx.refreshStatus();
    if (s && !destroyed) {
      fillTouch(s);
      fillAbout(s);
    }
    loadSsh();
  })();

  return {
    title: 'Settings',
    el,
    focus() {
      el.focus();
    },
    onKey(combo) {
      if (combo === 'Escape') { ctx.back(); return true; }
      return false;
    },
    onStatus(s) {
      fillAbout(s);
    },
    destroy() {
      destroyed = true;
      wipeInputs(el);
    },
  };
}

function say(node, text, isError = false) {
  node.textContent = text;
  node.classList.toggle('error', !!isError);
}
