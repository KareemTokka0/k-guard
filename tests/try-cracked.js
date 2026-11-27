'use strict';
// Manual check: list cracked games/programs found under the given folders.
const path = require('path');
process.env.KG_DATA = path.join(require('os').tmpdir(), 'kguard-test-data');
const { findCracked, programSignals } = require('../engine/lib/cracked');
const roots = process.argv.slice(2);
const t = Date.now();
const r = findCracked(roots);
console.log(`${r.length} found in ${Date.now() - t} ms`);
for (const f of r) console.log(`- ${f.folder}\n    ${f.reasons.map((x) => x.code).join(', ')}`);
