import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

export const require = createRequire(import.meta.url);
export const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const lib = (name) => require(path.join(root, 'lib', name));

/** A fake <input> description, as the content script builds them. */
export function field(props) {
  return { tagName: 'INPUT', type: 'text', name: '', id: '', autocomplete: '', placeholder: '', inputMode: '', maxLength: -1, visible: true, disabled: false, value: '', ...props };
}
