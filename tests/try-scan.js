'use strict';
// Manual check: run the security check-up on this PC and print the findings.
process.env.KG_DATA = require('path').join(require('os').tmpdir(), 'kguard-test-data');
const scan = require('../engine/lib/scan');
const { slow, urgent } = require('../engine/lib/ps');
(async () => {
  const t = Date.now();
  const r = await scan.run({ extraFolders: process.argv.slice(2) });
  console.log(`score ${r.score}/100, ${r.findings.length} findings, ${Date.now() - t} ms`);
  for (const f of r.findings) console.log(`[${f.severity}] ${f.title}${f.detail ? '\n    ' + f.detail.replace(/\n/g, '\n    ') : ''}`);
  slow.stop(); urgent.stop();
})().catch((e) => { console.error(e); process.exit(1); });
