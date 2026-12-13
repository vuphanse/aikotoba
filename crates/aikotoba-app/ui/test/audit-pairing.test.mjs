import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizeAudit, parseLabel } from '../lib/audit.js';
import { newestPending, listSignature } from '../lib/pairing.js';

test('parseLabel reads the agent’s "<id>  title (user)" labels', () => {
  assert.deepEqual(parseLabel('0a1b2c3d  GitHub (vu)'), { id: '0a1b2c3d', title: 'GitHub', username: 'vu', display: 'GitHub (vu)' });
  assert.deepEqual(parseLabel('deadbeef  Wifi'), { id: 'deadbeef', title: 'Wifi', username: null, display: 'Wifi' });
  assert.deepEqual(parseLabel('Bank (me)'), { id: null, title: 'Bank', username: 'me', display: 'Bank (me)' });
});

test('audit groups', () => {
  const s = summarizeAudit({
    type: 'audit',
    checked: 9,
    reused: [['00000001  A (x)', '00000002  B (x)']],
    weak: [['00000003  C', 41.7]],
    duplicates: [['00000004  D (y)', '00000005  D (y)']],
  });
  assert.equal(s.headline, 'Checked 9 passwords.');
  assert.deepEqual(s.groups.map((g) => g.kind), ['reused', 'weak', 'duplicate']);
  assert.deepEqual(s.groups[0].items[0], { label: 'A (x)', query: 'A', id: '00000001' });
  assert.equal(s.groups[1].items[0].label, 'C, 42 bits');
  assert.equal(s.groups[1].items[0].query, 'C');
  assert.match(summarizeAudit({ checked: 1, reused: [], weak: [], duplicates: [] }).headline, /nothing to fix/);
});

test('newest pending pairing is the one with the most time left', () => {
  assert.equal(newestPending([]), null);
  assert.equal(newestPending([{ code: '111111', seconds_left: 40 }, { code: '222222', seconds_left: 118 }, { code: '333333', seconds_left: 3 }]), '222222');
  assert.equal(listSignature([{ id: 'a' }, { id: 'b' }], 'id'), 'a|b');
});
