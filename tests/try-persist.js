'use strict';
// Manual check: classify every auto-start entry on this PC and print the ones that are not plain "info".
process.env.KG_DATA = require('path').join(require('os').tmpdir(), 'kguard-test-data');
const persist = require('../engine/lib/persist');
const { slow, urgent } = require('../engine/lib/ps');
(async () => {
  const t = Date.now();
  const found = await persist.scanAll();
  console.log(`scanned in ${Date.now() - t} ms, ${found.length} flagged`);
  for (const f of found) console.log(`[${f.severity}] ${f.kind} ${f.name}\n    ${f.command || f.location || ''}\n    - ${f.reasons.join('\n    - ')}`);
  slow.stop(); urgent.stop();
})().catch((e) => { console.error(e); process.exit(1); });
