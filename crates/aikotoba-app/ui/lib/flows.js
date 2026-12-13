// Small flows shared by views, written against call(request) so tests can fake it.
import { ensure, errorText } from './reply.js';

const FIELD_WORD = { password: 'Password', username: 'Username', url: 'URL', notes: 'Notes', totp: 'Code' };

/** Toast text for a `copied` reply. */
export function copiedText(field, reply) {
  const word = FIELD_WORD[field] || 'Copied';
  const secs = Number(reply && reply.clear_after_seconds) || 0;
  return secs > 0 ? `${word} copied, clears in ${secs} s` : `${word} copied`;
}

/** Copy a field of an entry through the agent. Returns {ok, text}. */
export async function copyField(call, query, field) {
  const reply = await call({ op: 'copy', query, field });
  if (reply && reply.type === 'copied') return { ok: true, text: copiedText(field, reply) };
  return { ok: false, text: errorText(reply), code: reply && reply.code };
}

/** What to say when an entry has nothing to copy for a field, or null if it has. */
export function missingFieldText(entry, field) {
  if (!entry) return 'Nothing selected.';
  if (field === 'password' && !entry.has_secret) return `“${entry.title}” has no password.`;
  if (field === 'username' && !entry.username) return `“${entry.title}” has no username.`;
  if (field === 'totp' && !entry.has_totp) return `“${entry.title}” has no 2FA code.`;
  if (field === 'url' && !entry.url) return `“${entry.title}” has no URL.`;
  return null;
}

/** Unlock and report {ok} or {ok:false, wrongPassword, text}. Accepts ok or status replies. */
export async function unlock(call, password) {
  const reply = await call({ op: 'unlock', password });
  if (reply && (reply.type === 'ok' || (reply.type === 'status' && !reply.locked))) return { ok: true };
  return { ok: false, wrongPassword: reply && reply.code === 'wrong_password', text: errorText(reply) };
}

export async function unlockWithTouchId(call) {
  const reply = await call({ op: 'unlock_with_touch_id' });
  if (reply && (reply.type === 'ok' || (reply.type === 'status' && !reply.locked))) return { ok: true };
  return { ok: false, text: errorText(reply) };
}

/** Read settings; set_settings may answer ok, then re-read. */
export async function saveSettings(call, settings) {
  const reply = await call({ op: 'set_settings', settings });
  if (reply && reply.type === 'settings') return reply.settings;
  if (reply && reply.type === 'ok') {
    const again = ensure(await call({ op: 'get_settings' }), 'settings');
    return again.settings;
  }
  ensure(reply, 'settings');
  return null;
}

/** Generate a password. Returns {password, bits}. Throws ReplyError. */
export async function generate(call, spec) {
  const reply = ensure(await call({ op: 'generate', spec }), 'generated');
  return { password: reply.password, bits: reply.bits };
}

/**
 * Google import, dry run first. importGoogle(args) is api.importGoogle.
 * The dry run uses policy "skip" so conflicts are listed and not counted as added.
 */
export async function importDryRun(importGoogle, path) {
  return importGoogle({ path, policy: 'skip', dryRun: true, deleteFile: false });
}

export async function importForReal(importGoogle, path, policy, deleteFile) {
  return importGoogle({ path, policy, dryRun: false, deleteFile: !!deleteFile });
}
