'use strict';
// Camera and microphone guard. Windows records every desktop program that turns the camera or microphone on
// (Settings > Privacy keeps it in HKCU ...\CapabilityAccessManager\ConsentStore). Every few seconds this reads that
// record; when a program starts using one, it is judged once per use:
//   unsigned program in a user-writable folder (AppData, Downloads, Temp...)  -> spyware/RAT behaviour: killed (strict)
//   any other unsigned program                                                -> danger alert
//   signed program in a user-writable folder (per-user Zoom, Teams...)       -> noted, one notification the first time
//   signed program installed in Program Files / Windows                      -> noted silently
const path = require('path');
const { record, state, saveState, settings, bus, lower } = require('./core');
const exceptions = require('./exceptions');

const USER_WRITABLE = /^[a-z]:\\users\\[^\\]+\\(appdata\\(roaming|locallow|local(?!\\programs\\))|downloads|desktop|documents|music|videos|pictures|onedrive[^\\]*)\\|^[a-z]:\\users\\public\\|^c:\\programdata\\(?!microsoft\\)|^[a-z]:\\\$recycle\.bin\\|^c:\\windows\\temp\\/i;
const INSTALLED = /^[a-z]:\\(windows|program files|program files \(x86\))\\|^[a-z]:\\users\\[^\\]+\\appdata\\local\\programs\\/i;
const AR = { webcam: 'الكاميرا', microphone: 'المايك' };

// FILETIME strings -> is it in use right now? (stop 0, or a start after the last stop)
function inUse(e) {
  try { const s = BigInt(e.start || '0'); const t = BigInt(e.stop || '0'); return s > 0n && (t === 0n || s > t); } catch { return false; }
}

// Pure rule. sig: { status, signer } from the worker.
// No answer about the signature (busy worker, timeout) is not "unsigned": judge again on the next look.
function judge(p, sig, mode) {
  if (!sig || !sig.status || sig.status === 'Unknown') return 'retry';
  const valid = sig && sig.status === 'Valid';
  const userDir = USER_WRITABLE.test(p);
  if (!valid && userDir) return mode === 'audit' ? 'danger' : 'kill';
  if (!valid && !INSTALLED.test(p)) return 'danger';
  if (!valid) return 'warn';
  if (userDir) return 'notice';
  return 'quiet';
}

function createCamGuard(worker) {
  const active = new Map(); // cap|path -> started (FILETIME string)
  let first = true;
  if (!state.camSeen || typeof state.camSeen !== 'object') state.camSeen = {};

  async function onStart(e) {
    const key = e.cap + '|' + lower(e.path);
    const firstEver = !state.camSeen[key];
    let sig = null; try { sig = await worker.call('sig', { path: e.path }, 15000); } catch { }
    const verdict = exceptions.has('cam', { path: e.path }) ? 'quiet' : judge(e.path, sig, settings.mode);
    if (verdict === 'retry') return false;
    if (firstEver) { state.camSeen[key] = new Date().toISOString(); saveState(); }
    const name = path.win32.basename(e.path);
    const base = { cap: e.cap, process: e.path, signature: sig && sig.status, signer: sig && sig.signer, firstEver };
    if (verdict === 'kill') {
      let killed = [];
      try { for (const pid of [].concat(await worker.call('pidsByPath', { path: e.path }, 8000) || [])) killed = killed.concat([].concat(await worker.call('kill', { pid, tree: true }, 8000) || [])); } catch { }
      const ar = `برنامج مش موقّع (${name}) من فولدر المستخدم شغّل ${AR[e.cap]} من غير ما تعرف. ده أسلوب برامج التجسس والتحكم عن بعد، فـ K Guard قفله`;
      const ev = record('privacy', 'critical', { action: 'killed', ...base, killed, reasons: [{ code: 'SPY_' + e.cap.toUpperCase(), ar }] });
      bus.emit('alert', { kind: 'privacy', event: ev, title: `K Guard قفل برنامج بيتجسس عليك بـ${AR[e.cap]}`, body: ar });
    } else if (verdict === 'danger' && firstEver) {
      const ar = `برنامج مش موقّع (${name}) شغّل ${AR[e.cap]}. لو إنت اللي فتحته عادي، لو لأ اقفله فورًا`;
      const ev = record('privacy', 'danger', { action: 'unsigned-use', ...base, reasons: [{ code: 'UNSIGNED_' + e.cap.toUpperCase(), ar }] });
      bus.emit('alert', { kind: 'privacy', event: ev, title: `برنامج مش معروف شغّل ${AR[e.cap]}`, body: ar });
    } else if (verdict === 'notice' && firstEver) {
      const ar = `${name} (${(sig && sig.signer) || 'موقّع'}) شغّل ${AR[e.cap]} لأول مرة`;
      const ev = record('privacy', 'warn', { action: 'first-use', ...base, reasons: [{ code: 'FIRST_USE', ar }] });
      bus.emit('alert', { kind: 'privacy', event: ev, title: `${name} شغّل ${AR[e.cap]}`, body: ar });
    } else {
      record('privacy', verdict === 'danger' ? 'warn' : 'info', { action: 'used', ...base });
    }
    return true;
  }

  let running = false;
  async function tick() {
    if (running) return;
    running = true;
    try { await look(); } finally { running = false; }
  }
  async function look() {
    let list; try { list = [].concat(await worker.call('capuse', {}, 10000) || []); } catch { return; }
    const now = new Set();
    for (const e of list) {
      if (!e || !e.path || !inUse(e)) continue;
      const key = e.cap + '|' + lower(e.path);
      now.add(key);
      if (active.get(key) === e.start) continue; // same session, already judged
      active.set(key, e.start);
      // At start-up, programs already using the camera are only noted, unless they look like spyware.
      if (first) { let sig = null; try { sig = await worker.call('sig', { path: e.path }, 15000); } catch { } const v = judge(e.path, sig, settings.mode); if (v === 'retry') { active.delete(key); continue; } if (v !== 'kill' && v !== 'danger') continue; }
      const done = await onStart(e).catch((err) => { record('engine', 'warn', { message: 'camguard: ' + err.message }); return true; });
      if (!done) active.delete(key); // signature unknown: look again next tick
    }
    for (const k of [...active.keys()]) if (!now.has(k)) active.delete(k);
    first = false;
  }

  let timer = null;
  return {
    tick,
    start() { if (!timer) { tick().catch(() => {}); timer = setInterval(() => tick().catch(() => {}), 5000); } },
    stop() { clearInterval(timer); timer = null; if (worker.stop) worker.stop(); }
  };
}

module.exports = { createCamGuard, judge, inUse, USER_WRITABLE };
