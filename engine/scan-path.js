'use strict';
// Explorer's "افحص بـ K Guard" (files, folders, drives): asks the running agent to have Defender scan what was
// clicked, then to show K Guard's window on the scan page, where the progress is; a notification gives the result.
// Started by Explorer through "conhost.exe --headless", so no console window appears. It runs nothing from the path.
const fs = require('fs');
const path = require('path');
const http = require('http');
const { spawn } = require('child_process');

// A drive arrives as "C:\" in quotes, and Windows reads \" as a literal quote: argv then holds C:" instead.
function targetOf(argv) {
  let t = String(argv.slice(2).join(' ') || '').trim().replace(/^"/, '').replace(/"$/, '').trim();
  if (/^[a-z]:$/i.test(t)) t += '\\';
  return t;
}

const PORT = 17660;
const tokenFile = path.join(process.env.LOCALAPPDATA || '', 'K Guard', 'dashboard-token.txt');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const token = () => { try { return fs.readFileSync(tokenFile, 'utf8').trim(); } catch { return ''; } };

function call(name, args) {
  return new Promise((resolve) => {
    const tk = token(); if (!tk) return resolve(null);
    const body = JSON.stringify({ name, args });
    const req = http.request({ host: '127.0.0.1', port: PORT, path: '/api/action', method: 'POST', timeout: 10000, headers: { 'Content-Type': 'application/json', 'x-kg-token': tk, 'Content-Length': Buffer.byteLength(body) } }, (res) => {
      res.resume(); res.on('end', () => resolve(res.statusCode)); // any answer: the agent is there (even "path missing")
    });
    req.on('error', () => resolve(null)); req.on('timeout', () => { req.destroy(); resolve(null); });
    req.end(body);
  });
}

async function main() {
  const target = targetOf(process.argv);
  if (!/^[a-z]:\\/i.test(target)) return;
  let ok = await call('mp-scan', { type: 'custom', path: target, source: 'explorer' });
  if (ok === null) {
    // K Guard is not running in this session (closed, or just signed in): start it from its Start menu shortcut
    // and try again for up to half a minute.
    const lnk = path.join(process.env.ProgramData || 'C:\\ProgramData', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'K Guard.lnk');
    if (fs.existsSync(lnk)) { const c = spawn('explorer.exe', [lnk], { detached: true, stdio: 'ignore', windowsHide: true }); c.on('error', () => {}); c.unref(); }
    for (let i = 0; i < 30 && ok === null; i++) { await sleep(1000); ok = await call('mp-scan', { type: 'custom', path: target, source: 'explorer' }); }
  }
  if (ok !== null) await call('open-window', { page: 'scan' }); // the agent opens K Guard's own window (one only)
}

if (require.main === module) main().finally(() => setTimeout(() => process.exit(0), 100));
module.exports = { targetOf };
