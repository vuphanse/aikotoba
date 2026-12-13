import test from 'node:test';
import assert from 'node:assert/strict';
import { createSearchModel } from '../lib/searchModel.js';
import { fakeAgent, fakeTimers } from './fakes.mjs';

const tick = () => new Promise((r) => setImmediate(r));

test('initial refresh lists everything and selects the first row', async () => {
  const agent = fakeAgent();
  const m = createSearchModel(agent.call, { timers: fakeTimers() });
  await m.refresh();
  assert.equal(m.state.results.length, 3);
  assert.equal(m.state.index, 0);
  assert.equal(m.selected().title, 'GitHub');
  assert.deepEqual(agent.requests[0], { op: 'list', query: '' });
});

test('typing is debounced to one list call', async () => {
  const agent = fakeAgent();
  const timers = fakeTimers();
  let changes = 0;
  const m = createSearchModel(agent.call, { timers, delay: 80, onChange: () => changes++ });
  m.setQuery('g');
  m.setQuery('gm');
  m.setQuery('gma');
  assert.equal(agent.requests.length, 0);
  timers.advance(79);
  assert.equal(agent.requests.length, 0);
  timers.advance(1);
  await tick();
  assert.deepEqual(agent.requests, [{ op: 'list', query: 'gma' }]);
  assert.equal(m.state.results.length, 1);
  assert.equal(m.selected().title, 'Gmail');
  assert.equal(changes, 1);
});

test('stale answers are dropped', async () => {
  let releaseFirst;
  const gate = new Promise((r) => { releaseFirst = r; });
  const agent = fakeAgent({ delays: { list: (req) => (req.query === 'slow' ? gate : null) } });
  const m = createSearchModel(agent.call, { timers: fakeTimers() });
  m.state.query = 'slow';
  const first = m.refresh();
  m.state.query = 'wifi';
  await m.refresh();
  releaseFirst();
  await first;
  assert.equal(m.state.query, 'wifi');
  assert.deepEqual(m.state.results.map((e) => e.title), ['Wifi']);
});

test('flush runs a pending search right away (Enter right after typing)', async () => {
  const agent = fakeAgent();
  const timers = fakeTimers();
  const m = createSearchModel(agent.call, { timers });
  await m.refresh();
  m.setQuery('wifi');
  assert.equal(m.pending(), true);
  await m.flush();
  assert.equal(m.pending(), false);
  assert.equal(m.selected().title, 'Wifi');
  assert.equal(timers.count(), 0);
});

test('moving the selection clamps at the ends', async () => {
  const m = createSearchModel(fakeAgent().call, { timers: fakeTimers() });
  await m.refresh();
  m.move(1);
  m.move(1);
  m.move(1);
  assert.equal(m.state.index, 2);
  m.move(-10);
  assert.equal(m.state.index, 0);
  m.select(1);
  assert.equal(m.selected().title, 'Gmail');
  m.select(9);
  assert.equal(m.state.index, 1);
});

test('keepSelection keeps the same entry after a refresh', async () => {
  const m = createSearchModel(fakeAgent().call, { timers: fakeTimers() });
  await m.refresh();
  m.select(2);
  await m.refresh({ keepSelection: true });
  assert.equal(m.selected().title, 'Wifi');
  await m.refresh();
  assert.equal(m.state.index, 0);
});

test('errors are kept and the list is emptied', async () => {
  const m = createSearchModel(fakeAgent({ locked: true }).call, { timers: fakeTimers() });
  await m.refresh();
  assert.equal(m.state.error.code, 'locked');
  assert.equal(m.state.results.length, 0);
  assert.equal(m.selected(), null);
});

test('dispose ignores answers that arrive later', async () => {
  let release;
  const gate = new Promise((r) => { release = r; });
  const m = createSearchModel(fakeAgent({ delays: { list: () => gate } }).call, { timers: fakeTimers() });
  const p = m.refresh();
  m.dispose();
  release();
  await p;
  assert.equal(m.state.loaded, false);
});
