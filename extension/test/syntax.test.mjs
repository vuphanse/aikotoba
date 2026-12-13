import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readdirSync, statSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { root } from './helpers.mjs';

function jsFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = path.join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name !== 'test' && name !== 'node_modules') out.push(...jsFiles(p));
    } else if (name.endsWith('.js')) out.push(p);
  }
  return out;
}

for (const file of jsFiles(root)) {
  test(`node --check ${path.relative(root, file)}`, () => {
    const r = spawnSync(process.execPath, ['--check', file], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
  });
}

test('manifest refers to files that exist and keeps the fixed key', () => {
  const m = JSON.parse(readFileSync(path.join(root, 'manifest.json'), 'utf8'));
  assert.equal(m.manifest_version, 3);
  assert.equal(m.key, readFileSync(path.join(root, '.manifest-key'), 'utf8').trim());
  const files = [
    m.background.service_worker,
    m.action.default_popup,
    ...Object.values(m.icons),
    ...m.content_scripts.flatMap((c) => c.js),
    ...m.web_accessible_resources.flatMap((w) => w.resources),
  ];
  for (const f of files) assert.ok(statSync(path.join(root, f)).isFile(), f);
  assert.deepEqual([...m.permissions].sort(), ['activeTab', 'nativeMessaging', 'storage']);
});

test('no innerHTML, eval or remote code in extension scripts', () => {
  for (const file of jsFiles(root)) {
    const src = readFileSync(file, 'utf8');
    assert.doesNotMatch(src, /\.innerHTML\s*=|outerHTML\s*=|insertAdjacentHTML|\beval\(|new Function\(|https?:\/\/(?!www\.w3\.org)/, file);
  }
});
