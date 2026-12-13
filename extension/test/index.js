// `node --test test/` runs this directory as one module (Node resolves it to index.js),
// so load every *.test.mjs file here. When the test runner finds this file by itself
// (plain `node --test`), it runs the other files directly and this one does nothing.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

if (path.basename(process.argv[1] || '') !== 'index.js') {
  for (const name of fs.readdirSync(__dirname).sort()) {
    if (name.endsWith('.test.mjs')) import(pathToFileURL(path.join(__dirname, name)).href);
  }
}
