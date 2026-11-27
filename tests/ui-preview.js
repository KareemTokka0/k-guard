'use strict';
// Dashboard preview for development: serves ui/ on 127.0.0.1:17670 with the real vault, breach and LAN-scan
// modules and a fake status, but starts no guard (no process watcher, no dialogs), so it can run next to the
// installed K Guard. Data goes to a temp folder. Usage: bin\node.exe tests\ui-preview.js  then open
// http://127.0.0.1:17670/#t=preview
const path = require('path');
const os = require('os');
const fs = require('fs');
const http = require('http');
process.env.KG_DATA = process.env.KG_DATA || fs.mkdtempSync(path.join(os.tmpdir(), 'kguard-ui-'));
const LIB = path.join(__dirname, '..', 'engine', 'lib');
const vault = require(path.join(LIB, 'vault'));
const breach = require(path.join(LIB, 'breach'));
const lanscan = require(path.join(LIB, 'lanscan'));
const updater = require(path.join(LIB, 'updater'));
if (process.env.KG_FAST_KDF) vault.setKdfCost(2 ** 12);
const UI = path.join(__dirname, '..', 'ui');
const PORT = Number(process.env.KG_PREVIEW_PORT || 17670);
let lastLan = null;
const blocked = [{ name: 'K Guard block: stealer.exe', program: 'C:\\Users\\demo\\AppData\\Roaming\\x\\stealer.exe', description: 'EXFIL_DOMAIN: api.telegram.org', enabled: 'True' }];
const fakeStatus = { version: '0.2.0-preview', started: new Date().toISOString(), mode: 'strict', procMode: 'trace', alerts: 0, trusted: 0, systemService: { alive: true }, hardened: true, lastScan: { time: new Date().toISOString(), score: 92, findings: [] }, quarantine: [], watching: ['C:\\Users\\demo\\Downloads'], protectFolders: [] };

async function action(name, a = {}) {
  switch (name) {
    case 'vault-status': return vault.status();
    case 'vault-create': return vault.create(String(a.master || '')).then((r) => ({ ...r, session: 'p'.repeat(64) }));
    case 'vault-unlock': return vault.unlock(String(a.master || '')).then((r) => (r.ok ? { ...r, session: 'p'.repeat(64) } : r));
    case 'vault-lock': return vault.lock('user');
    case 'vault-list': return vault.list();
    case 'vault-get': return vault.get(String(a.id || ''));
    case 'vault-add': return vault.add(a.entry || {});
    case 'vault-update': return vault.update(String(a.id || ''), a.patch || {});
    case 'vault-remove': return vault.remove(String(a.id || ''));
    case 'vault-generate': return { password: vault.generate({ length: Number(a.length) || 20 }) };
    case 'vault-import': return vault.importChromeCsv(String(a.csv || ''));
    case 'vault-breach': return breach.checkVault(vault.session());
    case 'vault-audit': { const s = vault.session(); if (!s) throw new Error('vault-locked'); return breach.weakAndReused(s.secrets()); }
    case 'browser-lockdown': return { ok: true, preview: true };
    case 'lan-scan': lastLan = await lanscan.run({ timeoutMs: 60000 }); return lastLan;
    case 'lan-last': return lastLan;
    case 'net-status': return { stats: { time: new Date().toISOString(), seenPrograms: 2, kills: 1 }, blocked, programs: [{ path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', signature: 'Valid', signer: 'Google LLC', names: ['www.google.com'], last: new Date().toISOString() }, { path: blocked[0].program, signature: 'NotSigned', names: ['api.telegram.org'], action: 'kill+block', last: new Date().toISOString() }] };
    case 'net-unblock': return { ok: false, declined: true };
    case 'scan': return fakeStatus.lastScan;
    case 'updates': return updater.last();
    case 'updates-check': return updater.check();
    case 'update-app': return { ok: false, code: 'preview' }; // never installs anything from the preview
    default: return { ok: true };
  }
}

http.createServer(async (req, res) => {
  const send = (c, b, t = 'application/json; charset=utf-8') => { res.writeHead(c, { 'Content-Type': t, 'Cache-Control': 'no-store' }); res.end(typeof b === 'string' || Buffer.isBuffer(b) ? b : JSON.stringify(b)); };
  const url = new URL(req.url, 'http://127.0.0.1');
  if (url.pathname.startsWith('/api/')) {
    try {
      if (url.pathname === '/api/status') return send(200, fakeStatus);
      if (url.pathname === '/api/events') return send(200, []);
      let body = ''; for await (const c of req) body += c;
      const { name, args } = JSON.parse(body || '{}');
      return send(200, await action(name, args));
    } catch (e) { return send(500, { error: e.message }); }
  }
  const file = path.normalize(path.join(UI, url.pathname === '/' ? 'index.html' : url.pathname));
  if (!file.startsWith(UI)) return send(403, 'no', 'text/plain');
  fs.readFile(file, (err, d) => err ? send(404, 'nf', 'text/plain') : send(200, d, { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' }[path.extname(file)] || 'application/octet-stream'));
}).listen(PORT, '127.0.0.1', () => console.log(`preview on http://127.0.0.1:${PORT}/#t=preview  data ${process.env.KG_DATA}`));
