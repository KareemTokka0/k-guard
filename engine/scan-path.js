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

// -> { status, error } when the agent answered, null when nothing listens (not running).
function call(name, args) {
  return new Promise((resolve) => {
    const tk = token();
    const body = JSON.stringify({ name, args });
    const req = http.request({ host: '127.0.0.1', port: PORT, path: '/api/action', method: 'POST', timeout: 10000, headers: { 'Content-Type': 'application/json', 'x-kg-token': tk, 'Content-Length': Buffer.byteLength(body) } }, (res) => {
      let out = ''; res.on('data', (d) => { if (out.length < 4096) out += d; });
      res.on('end', () => { let error = null; try { error = JSON.parse(out).error || null; } catch { } resolve({ status: res.statusCode, error }); });
    });
    req.on('error', () => resolve(null)); req.on('timeout', () => { req.destroy(); resolve(null); });
    req.end(body);
  });
}

// Something went wrong: say so in a notification (never fail without a word).
const MESSAGES = {
  down: 'K Guard مش شغال دلوقتي، فالفحص ما بدأش. افتح K Guard من قايمة Start وجرّب تاني.',
  token: 'K Guard رفض الطلب (مفتاح الصفحة اتغيّر). اقفل K Guard وافتحه تاني من قايمة Start وجرّب تاني.',
  'scan-missing': 'الملف أو الفولدر ده مش موجود (يمكن اتمسح أو اتنقل).',
  'scan-path': 'K Guard مقدرش يقرا المسار ده.',
  'scan-busy': 'فيه فحوصات كتير مستنية. استنى اللي شغال يخلص وجرّب تاني.'
};
function notify(code, target) {
  const body = (MESSAGES[code] || 'الفحص ما بدأش: ' + code) + (target ? '\n' + target : '');
  const ps = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const script = path.join(__dirname, 'ps', 'toast.ps1');
  return new Promise((resolve) => {
    const c = spawn(ps, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', script, '-Title', 'افحص بـ K Guard: الفحص ما بدأش', '-Body', body], { stdio: 'ignore', windowsHide: true });
    c.on('error', () => resolve()); c.on('exit', () => resolve());
  });
}

async function main(argv = process.argv, deps = {}) {
  const send = deps.call || call; const wait = deps.sleep || sleep; const tell = deps.notify || notify; const startAgent = deps.startAgent || (() => {
    // K Guard is not running in this session (closed, or just signed in): start it from its Start menu shortcut.
    const lnk = path.join(process.env.ProgramData || 'C:\\ProgramData', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'K Guard.lnk');
    if (fs.existsSync(lnk)) { const c = spawn('explorer.exe', [lnk], { detached: true, stdio: 'ignore', windowsHide: true }); c.on('error', () => {}); c.unref(); }
  });
  const target = targetOf(argv);
  if (!/^[a-z]:\\/i.test(target)) { await tell('scan-path', target); return 'scan-path'; }
  const ask = () => send('mp-scan', { type: 'custom', path: target, source: 'explorer' });
  let r = await ask();
  if (r === null) {
    startAgent();
    for (let i = 0; i < 30 && r === null; i++) { await wait(1000); r = await ask(); }
  }
  // 401: the agent was just restarted and wrote a new key a moment ago; read it again a few times.
  for (let i = 0; i < 3 && r && r.status === 401; i++) { await wait(1500); r = await ask(); }
  const fail = r === null ? 'down' : r.status === 401 ? 'token' : r.status >= 300 ? (r.error || 'error ' + r.status) : null;
  if (fail) { await tell(fail, target); return fail; }
  await send('open-window', { page: 'scan' }); // the agent opens K Guard's own window (one only)
  return 'started';
}

if (require.main === module) main().finally(() => setTimeout(() => process.exit(0), 100));
module.exports = { targetOf, main };
