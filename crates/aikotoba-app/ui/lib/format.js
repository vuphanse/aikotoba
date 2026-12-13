// Small pure formatting helpers. No DOM here, so Node can test them.

/** Host of a URL without "www.", or "" when there is none. Accepts bare domains. */
export function hostOf(url) {
  if (url == null) return '';
  let s = String(url).trim();
  if (!s) return '';
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
  try {
    const host = new URL(s).hostname;
    return host.replace(/^www\./i, '');
  } catch {
    return '';
  }
}

/** A URL that may be opened with open_url (http/https only), or null. */
export function openableUrl(url) {
  if (url == null) return null;
  let s = String(url).trim();
  if (!s) return null;
  if (!/^[a-z][a-z0-9+.-]*:/i.test(s)) s = 'https://' + s;
  try {
    const u = new URL(s);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    if (!u.hostname) return null;
    return u.href;
  } catch {
    return null;
  }
}

/** Strength word for an entropy estimate: weak < 60, good < 80, strong >= 80. */
export function strengthOf(bits) {
  const b = Number(bits) || 0;
  if (b < 60) return { word: 'weak', level: 0 };
  if (b < 80) return { word: 'good', level: 1 };
  return { word: 'strong', level: 2 };
}

export function entropyText(bits) {
  const b = Math.round(Number(bits) || 0);
  return `${b} bits · ${strengthOf(bits).word}`;
}

/** "45 s", "4:05", "1:02:03"; "" for null/undefined. */
export function formatSeconds(total) {
  if (total == null || !Number.isFinite(Number(total))) return '';
  const t = Math.max(0, Math.floor(Number(total)));
  if (t < 60) return `${t} s`;
  const h = Math.floor(t / 3600);
  const m = Math.floor((t % 3600) / 60);
  const s = t % 60;
  const pad = (n) => String(n).padStart(2, '0');
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${m}:${pad(s)}`;
}

export function formatBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(v < 10 * 1024 ? 1 : 0)} KB`;
  return `${(v / (1024 * 1024)).toFixed(1)} MB`;
}

/** Unix seconds (or ms, or ISO string) to a Date, or null. */
export function toDate(value) {
  if (value == null || value === '') return null;
  if (typeof value === 'number') {
    const ms = value < 1e12 ? value * 1000 : value;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function formatDate(value) {
  const d = toDate(value);
  if (!d || d.getTime() === 0) return '';
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

/** Group a code for reading aloud: "123456" -> "123 456", "12345678" -> "1234 5678". */
export function formatCode(code) {
  const s = String(code ?? '').replace(/\s+/g, '');
  if (s.length === 6) return `${s.slice(0, 3)} ${s.slice(3)}`;
  if (s.length > 4) return s.match(/.{1,4}/g).join(' ');
  return s;
}

const KIND_LABEL = { login: 'Login', token: 'Token', note: 'Note', ssh: 'SSH key' };
export function kindLabel(kind) {
  return KIND_LABEL[kind] || 'Item';
}

/** Badges for a result row. */
export function badgesFor(entry) {
  const out = [];
  if (!entry) return out;
  if (entry.kind === 'ssh') out.push({ text: 'ssh', tone: 'ssh' });
  if (entry.kind === 'token') out.push({ text: 'token', tone: 'token' });
  if (entry.kind === 'note') out.push({ text: 'note', tone: 'note' });
  if (entry.has_totp) out.push({ text: '2FA', tone: 'totp' });
  const n = Array.isArray(entry.attachments) ? entry.attachments.length : 0;
  if (n > 0) out.push({ text: n === 1 ? '1 file' : `${n} files`, tone: 'file' });
  return out;
}

/** Second line of a result row: "username · host". */
export function subtitleFor(entry) {
  if (!entry) return '';
  const parts = [];
  if (entry.username) parts.push(entry.username);
  const host = hostOf(entry.url);
  if (host) parts.push(host);
  return parts.join(' · ');
}

/** The word used for an entry's secret. */
export function secretLabel(kind) {
  if (kind === 'token') return 'Token';
  if (kind === 'ssh') return 'Private key';
  return 'Password';
}
