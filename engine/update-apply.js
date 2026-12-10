'use strict';
// K Guard self-update, last step. Started by the SYSTEM service (engine/lib/selfupdate.js) in its own scheduled task
// "K Guard\Update", from the NEW version's staged copy:
//   <root>\versions\<to>\bin\node.exe <root>\versions\<to>\engine\update-apply.js --root .. --data .. --staged .. --from .. --to ..
// Every file in the staged copy was already checked against the signed manifest. This script:
//   1. copies the staged folders next to the live ones (engine.new, ui.new...) while K Guard keeps running,
//   2. stops K Guard (its tasks and processes), renames live -> versions\rollback-<from>, *.new -> live (seconds),
//   3. starts K Guard and waits until the service, and the agent if someone is signed in, run the new version,
//   4. if they do not, puts the old folders back, starts the old version, and marks the new one as bad (it is not
//      tried again; a later release is).
// No window, no prompt: it runs as SYSTEM. It writes its steps to system-events.jsonl like the service does.
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const arg = (n) => { const i = process.argv.indexOf('--' + n); return i > 0 ? process.argv[i + 1] : null; };
const ROOT = arg('root'); const DATA = arg('data'); const STAGED = arg('staged'); const FROM = arg('from'); const TO = arg('to');
const lower = (s) => String(s || '').toLowerCase();
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const readJson = (f, fb) => { try { return JSON.parse(fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, '')); } catch { return fb; } };
const writeJson = (f, v) => { const t = f + '.tmp'; fs.writeFileSync(t, JSON.stringify(v, null, 2)); fs.renameSync(t, f); };
const PS = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
// Tests run this against a temporary folder with stand-in task and process control.
const TEST = process.env.KG_UPDATE_TEST === '1' && !/^[a-z]:\\program files\\/i.test(String(ROOT || ''));

function log(severity, data) {
  const ev = { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 5), time: new Date().toISOString(), source: 'system', type: 'update', severity, from: FROM, to: TO, ...data };
  try { fs.appendFileSync(path.join(DATA, 'system-events.jsonl'), JSON.stringify(ev) + '\n'); } catch { }
}
function sh(cmd, args, timeout = 60000) {
  try { return { code: 0, out: execFileSync(cmd, args, { windowsHide: true, timeout, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }) }; } catch (e) { return { code: typeof e.status === 'number' ? e.status : 1, out: String(e.stdout || '') + String(e.stderr || '') }; }
}
function retry(fn, what) {
  let last;
  for (let i = 0; i < 24; i++) { try { return fn(); } catch (e) { last = e; sleep(500); } } // Defender or a closing process may hold a file for a moment
  throw new Error(`${what}: ${last && last.message}`);
}

// ---------- K Guard's tasks and processes ----------
function stopAll() {
  if (TEST) { fs.appendFileSync(path.join(DATA, 'test-tasks.log'), 'stop\n'); return; }
  for (const t of ['Agent', 'System']) { sh('schtasks.exe', ['/Change', '/TN', `K Guard\\${t}`, '/DISABLE']); sh('schtasks.exe', ['/End', '/TN', `K Guard\\${t}`]); }
  for (let round = 0; round < 4; round++) {
    let ids = [];
    try { ids = JSON.parse(sh(PS, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(STAGED, 'engine', 'ps', 'kguard-procs.ps1'), '-Root', ROOT], 90000).out.trim() || '[]'); } catch { }
    ids = (Array.isArray(ids) ? ids : [ids]).filter((p) => Number.isInteger(p) && p > 4 && p !== process.pid);
    if (!ids.length) return;
    for (const p of ids) { try { process.kill(p); } catch { } }
    sleep(1500);
  }
}
function startAll() {
  if (TEST) {
    // Stand-in for the service starting: it reports the version of the code now in place, unless that code is
    // marked broken (engine\broken), like a version that crashes at start.
    fs.appendFileSync(path.join(DATA, 'test-tasks.log'), 'start\n');
    if (!fs.existsSync(path.join(ROOT, 'engine', 'broken'))) {
      const v = (/VERSION = '([^']+)'/.exec(fs.readFileSync(path.join(ROOT, 'engine', 'lib', 'core.js'), 'utf8')) || [])[1];
      writeJson(path.join(DATA, 'service-version.json'), { version: v, pid: 0, time: new Date().toISOString() });
    }
    return;
  }
  for (const t of ['System', 'Agent']) sh('schtasks.exe', ['/Change', '/TN', `K Guard\\${t}`, '/ENABLE']);
  sh('schtasks.exe', ['/Run', '/TN', 'K Guard\\System']);
  sh('schtasks.exe', ['/Run', '/TN', 'K Guard\\Agent']);
}
function signedIn() {
  if (TEST) return !!process.env.KG_UPDATE_TEST_USER;
  return /explorer\.exe/i.test(sh('tasklist.exe', ['/FI', 'IMAGENAME eq explorer.exe', '/FO', 'CSV', '/NH']).out);
}

// Is the new version running? The service writes service-version.json when it starts; the agent writes its
// heartbeat (with its version) every 30 seconds in the signed-in user's data folder.
function healthy(since) {
  const svcWait = TEST ? Number(process.env.KG_UPDATE_TEST_WAIT || 3000) : 150000;
  let svc = false;
  for (let t = 0; t < svcWait && !svc; t += 1000) {
    const v = readJson(path.join(DATA, 'service-version.json'), null);
    svc = !!(v && v.version === TO && Date.parse(v.time) >= since);
    if (!svc) sleep(1000);
  }
  if (!svc) return { ok: false, why: 'service did not start' };
  const inst = readJson(path.join(DATA, 'install.json'), {}) || {};
  if (!inst.localAppData || !signedIn()) return { ok: true, agent: 'nobody signed in' };
  const hbFile = path.join(inst.localAppData, 'K Guard', 'agent-heartbeat.json');
  const agentWait = TEST ? Number(process.env.KG_UPDATE_TEST_WAIT || 3000) : 6 * 60000;
  for (let t = 0; t < agentWait; t += 1000) {
    const hb = readJson(hbFile, null);
    if (hb && hb.version === TO && Date.parse(hb.time) >= since) return { ok: true, agent: 'running' };
    // A run on demand of the per-user task sometimes does not reach the desktop the first time: ask again.
    if (!TEST && t && t % 60000 === 0) sh('schtasks.exe', ['/Run', '/TN', 'K Guard\\Agent']);
    sleep(1000);
  }
  return { ok: false, why: 'agent did not start' };
}

function main() {
  if (!ROOT || !DATA || !STAGED || !TO || !FROM) throw new Error('missing arguments');
  // Only from the staged copy of the version it installs, inside this install's versions folder.
  if (lower(path.resolve(STAGED)) !== lower(path.join(ROOT, 'versions', TO)) || lower(path.resolve(__dirname, '..')) !== lower(path.resolve(STAGED))) throw new Error('not started from the staged copy');
  const manifest = readJson(path.join(STAGED, 'kguard-update.json'), null);
  if (!manifest || manifest.version !== TO) throw new Error('staged copy has no manifest for ' + TO);
  const statePath = path.join(DATA, 'update-state.json');
  const state = readJson(statePath, {}) || {};
  const items = [...new Set(Object.keys(manifest.files).map((rel) => rel.split('/')[0]))];
  const backup = path.join(ROOT, 'versions', 'rollback-' + FROM);
  log('info', { action: 'apply-start', items });

  // 1. copies next to the live folders, while K Guard still runs
  for (const it of items) {
    const tmp = path.join(ROOT, it + '.new');
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.cpSync(path.join(STAGED, it), tmp, { recursive: true });
  }
  fs.rmSync(backup, { recursive: true, force: true });
  fs.mkdirSync(backup, { recursive: true });

  // 2. swap
  const since = Date.now();
  stopAll();
  const moved = []; const placed = [];
  let result;
  try {
    for (const it of items) {
      const live = path.join(ROOT, it);
      if (fs.existsSync(live)) { retry(() => fs.renameSync(live, path.join(backup, it)), 'move ' + it); moved.push(it); }
      retry(() => fs.renameSync(path.join(ROOT, it + '.new'), live), 'place ' + it); placed.push(it);
    }
    const inst = readJson(path.join(DATA, 'install.json'), null);
    if (inst) { inst.version = TO; inst.updated = new Date().toISOString(); try { writeJson(path.join(DATA, 'install.json'), inst); } catch { } }
    startAll();
    result = healthy(since);
  } catch (e) { result = { ok: false, why: e.message }; }

  if (result.ok) {
    if (!TEST) {
      const key = 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\K Guard';
      if (sh('reg.exe', ['query', key]).code === 0) sh('reg.exe', ['add', key, '/v', 'DisplayVersion', '/t', 'REG_SZ', '/d', TO, '/f']);
    }
    state.applying = null; state.installed = TO; state.updatedAt = new Date().toISOString(); state.last = 'updated';
    try { writeJson(statePath, state); } catch { }
    log('info', { action: 'updated', agent: result.agent, reasons: [{ code: 'UPDATED', ar: `K Guard اتحدّث من ${FROM} لـ ${TO} لوحده، بعد ما اتأكد إن التحديث موقّع بمفتاح K Guard` }] });
    return 0;
  }

  // 3. back to the old version
  log('warn', { action: 'apply-failed', why: result.why });
  try {
    stopAll();
    for (const it of placed) { const live = path.join(ROOT, it); try { retry(() => fs.rmSync(live, { recursive: true, force: true }), 'remove ' + it); } catch { } }
    for (const it of moved) retry(() => fs.renameSync(path.join(backup, it), path.join(ROOT, it)), 'restore ' + it);
    const inst = readJson(path.join(DATA, 'install.json'), null);
    if (inst) { inst.version = FROM; try { writeJson(path.join(DATA, 'install.json'), inst); } catch { } }
  } catch (e) { log('error', { action: 'rollback-error', message: e.message }); }
  startAll();
  for (const it of items) fs.rmSync(path.join(ROOT, it + '.new'), { recursive: true, force: true });
  state.applying = null; state.bad = [...new Set([...(state.bad || []), TO])].slice(-20); state.last = 'rolled-back'; state.error = result.why;
  try { writeJson(statePath, state); } catch { }
  log('warn', { action: 'rolled-back', why: result.why, reasons: [{ code: 'UPDATE_ROLLED_BACK', ar: `تحديث K Guard لـ ${TO} ما اشتغلش كويس (${result.why})، فرجع لوحده لـ ${FROM}. مفيش حاجة مطلوبة منك.` }] });
  return 2;
}

if (require.main === module) {
  let code = 1;
  try { code = main(); } catch (e) { log('error', { action: 'apply-error', message: e.message }); }
  process.exit(code);
}
module.exports = { main };
