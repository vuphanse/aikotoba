// Turn an audit reply into display groups.

export function summarizeAudit(reply) {
  const groups = [];
  const reused = Array.isArray(reply.reused) ? reply.reused : [];
  const weak = Array.isArray(reply.weak) ? reply.weak : [];
  const dups = Array.isArray(reply.duplicates) ? reply.duplicates : [];
  const item = (l) => {
    const p = parseLabel(l);
    return { label: p.display, query: p.title || p.display, id: p.id };
  };
  reused.forEach((labels, i) => {
    groups.push({ kind: 'reused', title: `Same password (${labels.length})`, key: `r${i}`, items: labels.map(item) });
  });
  if (weak.length) {
    groups.push({
      kind: 'weak',
      title: `Weak passwords (${weak.length})`,
      key: 'weak',
      items: weak.map(([label, bits]) => {
        const it = item(label);
        return { ...it, label: `${it.label}, ${Math.round(Number(bits) || 0)} bits` };
      }),
    });
  }
  dups.forEach((labels, i) => {
    groups.push({ kind: 'duplicate', title: `Duplicates (${labels.length})`, key: `d${i}`, items: labels.map(item) });
  });
  const problems = reused.length + weak.length + dups.length;
  const checked = Number(reply.checked) || 0;
  const headline = problems === 0
    ? `Checked ${checked} ${checked === 1 ? 'password' : 'passwords'}: nothing to fix.`
    : `Checked ${checked} ${checked === 1 ? 'password' : 'passwords'}.`;
  return { checked, headline, groups };
}

/**
 * The agent labels entries as "<id prefix>  title (username)" or "<id prefix>  title".
 * Returns {id, title, username, display}; tolerates labels without the id prefix.
 */
export function parseLabel(label) {
  let s = String(label ?? '').trim();
  let id = null;
  const idm = s.match(/^([0-9a-f]{4,})\s{2,}(.*)$/i);
  if (idm) {
    id = idm[1];
    s = idm[2];
  }
  let title = s;
  let username = null;
  const um = s.match(/^(.*?)\s+\(([^()]*)\)$/);
  if (um && um[1]) {
    title = um[1];
    username = um[2];
  }
  return { id, title, username, display: s };
}
