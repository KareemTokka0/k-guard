'use strict';
// Quick manual check: build the fixtures and print the verdict for each one.
process.env.KG_DATA = require('path').join(require('os').tmpdir(), 'kguard-test-data');
const { build } = require('./fixtures');
const { analyzeArchive } = require('../engine/lib/archive');
const { urgent } = require('../engine/lib/ps');

(async () => {
  const f = build();
  for (const file of [f.lureZip, f.tamZip, f.dblZip, f.cleanZip, f.photoZip, ...process.argv.slice(2)]) {
    const r = await analyzeArchive(file, { checkSignatures: true, worker: urgent });
    console.log(`\n${r.name}: ${r.verdict} (score ${r.score}, ${r.entries} files, ${r.engine})`);
    for (const s of r.signals) console.log(`  ${s.weight > 0 ? '+' : ''}${s.weight} ${s.code}${s.detail ? ' [' + s.detail + ']' : ''}`);
  }
  urgent.stop();
})().catch((e) => { console.error(e); process.exit(1); });
