// TOTP countdown math for the details view.

/** Period guess from the remaining seconds reported by the agent (30 s unless longer). */
export function periodFor(remaining) {
  const r = Number(remaining) || 0;
  return r > 30 ? 60 : 30;
}

/** Seconds left now, given the value reported at startedAt (ms). */
export function remainingAt(reported, startedAt, now) {
  const elapsed = Math.floor((now - startedAt) / 1000);
  return Math.max(0, (Number(reported) || 0) - elapsed);
}

/** Fraction of the period left, clamped to [0, 1]. */
export function ringFraction(remaining, period) {
  if (!period) return 0;
  return Math.min(1, Math.max(0, remaining / period));
}

/** stroke-dasharray/offset for an SVG circle of radius r showing that fraction. */
export function ringDash(fraction, r) {
  const circumference = 2 * Math.PI * r;
  return { circumference, offset: circumference * (1 - Math.min(1, Math.max(0, fraction))) };
}

export function isUrgent(remaining) {
  return remaining <= 5;
}

/** "123456" -> "123 456"; other lengths unchanged. */
export function formatTotp(code) {
  const s = String(code ?? '');
  if (s.length === 6) return `${s.slice(0, 3)} ${s.slice(3)}`;
  if (s.length === 8) return `${s.slice(0, 4)} ${s.slice(4)}`;
  return s;
}
