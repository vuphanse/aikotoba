// State of the search view, separate from the DOM so it can be tested with a fake agent.
import { debounce, createSequencer } from './debounce.js';
import { moveIndex } from './keys.js';

/**
 * call(request) -> Promise<reply>. onChange(state) runs after every change.
 * timers: {setTimeout, clearTimeout} (fake ones in tests).
 */
export function createSearchModel(call, { delay = 80, timers = globalThis, onChange = () => {} } = {}) {
  const state = { query: '', results: [], index: -1, loaded: false, error: null };
  const seq = createSequencer();
  let disposed = false;

  async function refresh({ keepSelection = false } = {}) {
    const token = seq.next();
    const query = state.query;
    const previousId = keepSelection && state.index >= 0 ? state.results[state.index]?.id : null;
    const reply = await call({ op: 'list', query });
    if (disposed || !seq.isCurrent(token)) return;
    if (reply && reply.type === 'entries') {
      state.results = Array.isArray(reply.entries) ? reply.entries : [];
      state.error = null;
      let index = state.results.length ? 0 : -1;
      if (previousId) {
        const found = state.results.findIndex((e) => e.id === previousId);
        if (found >= 0) index = found;
      }
      state.index = index;
    } else {
      state.results = [];
      state.index = -1;
      state.error = reply || { type: 'error', code: 'internal', message: 'No reply' };
    }
    state.loaded = true;
    onChange(state);
  }

  const debounced = debounce(() => refresh(), delay, timers);

  return {
    state,
    refresh,
    setQuery(q) {
      state.query = String(q ?? '');
      debounced();
    },
    /** Run any pending search now (e.g. Enter right after typing). */
    flush() {
      if (debounced.pending()) {
        debounced.cancel();
        return refresh();
      }
      return Promise.resolve();
    },
    pending: () => debounced.pending(),
    move(delta) {
      const next = moveIndex(state.index, delta, state.results.length);
      if (next !== state.index) {
        state.index = next;
        onChange(state);
      }
    },
    select(i) {
      if (i >= 0 && i < state.results.length && i !== state.index) {
        state.index = i;
        onChange(state);
      }
    },
    selected() {
      return state.index >= 0 ? state.results[state.index] || null : null;
    },
    dispose() {
      disposed = true;
      debounced.cancel();
      seq.invalidate();
    },
  };
}
