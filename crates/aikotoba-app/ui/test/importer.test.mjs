import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizeImport, needsPolicy, hasWork } from '../lib/importer.js';

const imported = (o) => ({ type: 'imported', added: 0, duplicates: 0, replaced: 0, empty: 0, conflicts: [], ...o });

test('dry run summary text', () => {
  const s = summarizeImport({ read: 12, skipped: 1, result: imported({ added: 7, duplicates: 3, empty: 1, conflicts: ['0a1b2c3d  GitHub (vu)', 'Bank (me)'] }) }, { dryRun: true });
  assert.equal(s.ok, true);
  assert.deepEqual(s.lines, [
    'Read 12 logins from the CSV (1 row skipped, 1 row without a password).',
    '7 would be added, 3 already there, 2 with a different password:',
  ]);
  assert.deepEqual(s.conflicts, ['GitHub (vu)', 'Bank (me)']);
  assert.equal(needsPolicy(s), true);
  assert.equal(hasWork(s), true);
});

test('dry run with nothing new', () => {
  const s = summarizeImport({ read: 1, skipped: 0, result: imported({ duplicates: 1 }) }, { dryRun: true });
  assert.equal(s.lines[1], '0 would be added, 1 already there, 0 with a different password.');
  assert.equal(needsPolicy(s), false);
  assert.equal(hasWork(s), false);
});

test('real import summary', () => {
  const s = summarizeImport({ read: 5, skipped: 0, result: imported({ added: 4, replaced: 1, duplicates: 0 }) });
  assert.equal(s.lines[1], 'Done: 4 items added, 1 replaced.');
  const t = summarizeImport({ read: 2, skipped: 0, result: imported({ added: 1, conflicts: ['x (y)'] }) });
  assert.equal(t.lines[1], 'Done: 1 item added, 1 with a different password.');
});

test('errors come through', () => {
  const s = summarizeImport({ read: 0, skipped: 0, result: { type: 'error', code: 'locked', message: 'the vault is locked' } });
  assert.equal(s.ok, false);
  assert.equal(s.code, 'locked');
  assert.equal(summarizeImport(null).ok, false);
});
