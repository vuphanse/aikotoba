import { parseLabel } from './audit.js';

// Text for the Google Password Manager import (import_google results).
// The `imported` reply is {type:"imported", added, duplicates, replaced, empty, conflicts:[label]}.

function count(v) {
  if (Array.isArray(v)) return v.length;
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

function plural(n, one, many) {
  return `${n} ${n === 1 ? one : many}`;
}

export const POLICIES = [
  { value: 'keep-both', label: 'Keep both', hint: 'Add the CSV version as a second item marked “(imported)”.' },
  { value: 'skip', label: 'Keep mine', hint: 'Leave the vault’s password as it is.' },
  { value: 'replace', label: 'Use the CSV’s', hint: 'Replace the vault’s password with the CSV’s.' },
];

/**
 * Summarize an import_google answer. The dry run is made with policy "skip" so that
 * `added` counts only new logins and `conflicts` lists the ones with a different password.
 */
export function summarizeImport(answer, { dryRun = false } = {}) {
  if (!answer || typeof answer !== 'object') return { ok: false, error: 'No answer from the import.' };
  const r = answer.result;
  if (!r || r.type === 'error') {
    return { ok: false, error: (r && r.message) || 'The import failed.', code: r && r.code };
  }
  const conflicts = (Array.isArray(r.conflicts) ? r.conflicts : []).map((l) => parseLabel(l).display);
  const s = {
    ok: true,
    read: count(answer.read),
    skippedRows: count(answer.skipped),
    added: count(r.added),
    duplicates: count(r.duplicates),
    replaced: count(r.replaced),
    empty: count(r.empty),
    conflicts,
  };
  const lines = [];
  const notes = [];
  if (s.skippedRows) notes.push(`${plural(s.skippedRows, 'row', 'rows')} skipped`);
  if (s.empty) notes.push(`${plural(s.empty, 'row', 'rows')} without a password`);
  lines.push(`Read ${plural(s.read, 'login', 'logins')} from the CSV${notes.length ? ` (${notes.join(', ')})` : ''}.`);
  if (dryRun) {
    const k = conflicts.length;
    lines.push(`${s.added} would be added, ${s.duplicates} already there, ${k} with a different password${k ? ':' : '.'}`);
  } else {
    const parts = [`${plural(s.added, 'item', 'items')} added`];
    if (s.replaced) parts.push(`${s.replaced} replaced`);
    if (s.duplicates) parts.push(`${s.duplicates} already there`);
    if (conflicts.length && !s.replaced) parts.push(`${conflicts.length} with a different password`);
    lines.push(`Done: ${parts.join(', ')}.`);
  }
  s.lines = lines;
  return s;
}

/** Whether the policy choice matters for this dry run. */
export function needsPolicy(summary) {
  return !!(summary && summary.ok && summary.conflicts.length > 0);
}

/** Whether there is anything to import at all. */
export function hasWork(summary) {
  return !!(summary && summary.ok && (summary.added > 0 || summary.conflicts.length > 0));
}
