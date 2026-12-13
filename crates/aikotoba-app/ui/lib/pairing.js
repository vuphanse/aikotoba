// Pairing view helpers.

/** Code of the newest pending request (the one with the most time left), or null. */
export function newestPending(pending) {
  if (!Array.isArray(pending) || pending.length === 0) return null;
  let best = pending[0];
  for (const p of pending) if ((p.seconds_left || 0) > (best.seconds_left || 0)) best = p;
  return best.code;
}

/** Signature for deciding whether a list needs rebuilding. */
export function listSignature(items, key) {
  return (items || []).map((i) => i[key]).join('|');
}
