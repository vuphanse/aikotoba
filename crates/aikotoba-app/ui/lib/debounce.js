// Debounce and a sequencer for dropping stale async answers.

export function debounce(fn, ms, timers = globalThis) {
  let handle = null;
  let lastArgs = [];
  const run = () => {
    handle = null;
    fn(...lastArgs);
  };
  const debounced = (...args) => {
    lastArgs = args;
    if (handle !== null) timers.clearTimeout(handle);
    handle = timers.setTimeout(run, ms);
  };
  debounced.cancel = () => {
    if (handle !== null) timers.clearTimeout(handle);
    handle = null;
  };
  debounced.flush = () => {
    if (handle !== null) {
      timers.clearTimeout(handle);
      run();
    }
  };
  debounced.pending = () => handle !== null;
  return debounced;
}

/** next() hands out a token; isCurrent(token) is true only for the newest one. */
export function createSequencer() {
  let n = 0;
  return {
    next: () => ++n,
    isCurrent: (token) => token === n,
    invalidate: () => {
      n += 1;
    },
  };
}
