'use strict';
// Explorer's "افحص بـ K Guard": asks the running agent to have Defender scan the clicked file, folder or drive,
// then asks it to show its window on the scan page. It runs nothing from the path itself.
const fs = require('fs');
const path = require('path');
const http = require('http');

const target = process.argv[2] || '';
const PORT = 17660;
const tokenFile = path.join(process.env.LOCALAPPDATA || '', 'K Guard', 'dashboard-token.txt');
let token = ''; try { token = fs.readFileSync(tokenFile, 'utf8').trim(); } catch { process.exit(1); }

function call(name, args) {
  return new Promise((resolve) => {
    const body = JSON.stringify({ name, args });
    const req = http.request({ host: '127.0.0.1', port: PORT, path: '/api/action', method: 'POST', headers: { 'Content-Type': 'application/json', 'x-kg-token': token, 'Content-Length': Buffer.byteLength(body) } }, (res) => { res.resume(); res.on('end', resolve); });
    req.on('error', resolve);
    req.end(body);
  });
}
(async () => {
  await call('mp-scan', { type: 'custom', path: target });
  await call('open-window', { page: 'scan' }); // the agent opens K Guard's own window (one window only)
  setTimeout(() => process.exit(0), 100);
})();
