// Generator specs and their limits.
import { hostOf } from './format.js';

export const DEFAULT_SPECS = Object.freeze({
  random: { mode: 'random', length: 20, lowercase: true, uppercase: true, digits: true, symbols: true, avoid_ambiguous: false },
  passphrase: { mode: 'passphrase', words: 5, separator: '-', capitalize: false, add_digit: false },
  pin: { mode: 'pin', length: 6 },
});

export const LIMITS = Object.freeze({
  random: { min: 8, max: 128 },
  passphrase: { min: 3, max: 20 },
  pin: { min: 4, max: 16 },
});

export function defaultSpec(mode) {
  return { ...(DEFAULT_SPECS[mode] || DEFAULT_SPECS.random) };
}

/** {mode:"site"} spec for a URL or domain, or null when it has no host. */
export function siteSpec(url) {
  const host = hostOf(url);
  return host ? { mode: 'site', site: host } : null;
}

function clampInt(v, { min, max }) {
  const n = Math.round(Number(v));
  if (!Number.isFinite(n)) return min;
  return Math.min(max, Math.max(min, n));
}

/** Clamp numbers into range; returns a new spec. */
export function normalizeSpec(spec) {
  const s = { ...spec };
  if (s.mode === 'random') s.length = clampInt(s.length, LIMITS.random);
  if (s.mode === 'passphrase') {
    s.words = clampInt(s.words, LIMITS.passphrase);
    s.separator = String(s.separator ?? '');
  }
  if (s.mode === 'pin') s.length = clampInt(s.length, LIMITS.pin);
  return s;
}

/** Error text, or null. */
export function validateSpec(spec) {
  if (!spec || !spec.mode) return 'Choose a kind of password.';
  if (spec.mode === 'random' && !(spec.lowercase || spec.uppercase || spec.digits || spec.symbols)) {
    return 'Pick at least one kind of character.';
  }
  if (spec.mode === 'site' && !spec.site) return 'No site to generate for.';
  return null;
}
