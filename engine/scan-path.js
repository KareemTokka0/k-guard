'use strict';
// Explorer's "افحص بـ K Guard": asks the running agent to have Defender scan the clicked file, folder or drive,
// then opens the dashboard on the scan page. It runs nothing from the path itself.
const fs = require('fs');
const path = require('path');
const http = require('http');
const { spawn } = require('child_process');

const target = process.argv[2] || '';
const PORT = 17660;
const tokenFile = path.join(process.env.LOCALAPPDATA || '', 'K Guard', 'dashboard-token.txt');
let token = ''; try { token = fs.readFileSync(tokenFile, 'utf8').trim(); } catch { process.exit(1); }

const body = JSON.stringify({ name: 'mp-scan', args: { type: 'custom', path: target } });
const req = http.request({ host: '127.0.0.1', port: PORT, path: '/api/action', method: 'POST', headers: { 'Content-Type': 'application/json', 'x-kg-token': token, 'Content-Length': Buffer.byteLength(body) } }, (res) => {
  res.resume();
  res.on('end', open);
});
req.on('error', () => process.exit(1));
req.end(body);

function open() {
  const url = `http://127.0.0.1:${PORT}/#t=${token}&p=scan`;
  const edge = ['C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', 'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe'].find((p) => fs.existsSync(p));
  const child = edge ? spawn(edge, [`--app=${url}`, '--window-size=1180,820', '--disable-features=Translate', '--lang=ar'], { detached: true, stdio: 'ignore' }) : spawn('cmd.exe', ['/c', 'start', '', url], { detached: true, stdio: 'ignore', windowsHide: true });
  child.unref();
  setTimeout(() => process.exit(0), 200);
}
