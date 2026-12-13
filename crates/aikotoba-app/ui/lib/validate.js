// Validation and request building for the vault and entry forms.

export const MIN_MASTER_LENGTH = 12;

/** Error text for a new master password typed twice, or null. */
export function checkNewPassword(password, confirm) {
  const p = String(password ?? '');
  if ([...p].length < MIN_MASTER_LENGTH) return `Use at least ${MIN_MASTER_LENGTH} characters.`;
  if (p !== String(confirm ?? '')) return 'The two passwords don’t match.';
  return null;
}

/** Kinds that can be created from the app (SSH keys come from `aiko ssh add`). */
export const NEW_KINDS = ['login', 'token', 'note'];

const FIELDS = {
  login: ['title', 'url', 'username', 'secret', 'totp', 'notes'],
  token: ['title', 'url', 'username', 'secret', 'notes'],
  note: ['title', 'notes'],
  ssh: ['title', 'notes'],
};

export function fieldsForKind(kind) {
  return FIELDS[kind] || FIELDS.login;
}

const trimmed = new Set(['title', 'url', 'username', 'totp']);

function clean(field, value) {
  const s = value == null ? '' : String(value);
  return trimmed.has(field) ? s.trim() : s;
}

/** Error text for an entry form, or null. */
export function validateEntry(form) {
  if (!clean('title', form && form.title)) return 'Give it a title.';
  return null;
}

/** `entry` for {op:"add"}: only the kind's fields; empty ones are left out. */
export function buildNewEntry(form) {
  const kind = FIELDS[form.kind] ? form.kind : 'login';
  const entry = { kind };
  for (const f of fieldsForKind(kind)) {
    const v = clean(f, form[f]);
    if (f === 'title' || v !== '') entry[f] = v;
  }
  return entry;
}

/**
 * `changes` for {op:"edit"}: only fields that differ from `original`; "" clears.
 * The TOTP secret is never read back, so an empty TOTP field means "unchanged"
 * unless form.removeTotp is set.
 */
export function buildChanges(original, form) {
  const kind = original.kind || 'login';
  const changes = {};
  for (const f of fieldsForKind(kind)) {
    if (f === 'totp') {
      const v = clean('totp', form.totp);
      if (v) changes.totp = v;
      else if (form.removeTotp && original.has_totp) changes.totp = '';
      continue;
    }
    const before = clean(f, original[f]);
    const after = clean(f, form[f]);
    if (before !== after) changes[f] = after;
  }
  return changes;
}

export function isEmptyChanges(changes) {
  return Object.keys(changes).length === 0;
}
