// Every .js file under ui/ must parse as an ES module.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

function jsFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...jsFiles(p));
    else if (name.endsWith('.js') || name.endsWith('.mjs')) out.push(p);
  }
  return out;
}

for (const file of jsFiles(root)) {
  test(`parses: ${file.slice(root.length + 1)}`, () => {
    const r = spawnSync(process.execPath, ['--input-type=module', '--check'], { input: readFileSync(file) });
    assert.equal(r.status, 0, r.stderr.toString());
  });
}

test('no innerHTML, eval or inline handlers', () => {
  for (const file of jsFiles(root)) {
    if (file.includes(`${join('ui', 'test')}`)) continue;
    const src = readFileSync(file, 'utf8');
    assert.doesNotMatch(src, /\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML|\beval\(|new Function\(/, file);
  }
  const html = readFileSync(join(root, 'index.html'), 'utf8');
  assert.doesNotMatch(html, /\sstyle=|\son[a-z]+=|<script(?![^>]*\bsrc=)/i);
});
