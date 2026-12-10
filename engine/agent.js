'use strict';
// K Guard agent: runs in the signed-in user's session. Starts every guard, shows alerts, serves the dashboard.
require('./lib/envguard'); // first: the installed copy ignores KG_* environment variables
const fs = require('fs');
const path = require('path');
const http = require('http');
const crypto = require('crypto');
const { spawn } = require('child_process');
const core = require('./lib/core');
const { VERSION, ROOT, DATA_DIR, record, recentEvents, bus, settings, saveSettings, state, readJson, writeJson, lower } = core;
const ps = require('./lib/ps');
const procguard = require('./lib/procguard');
const filewatch = require('./lib/filewatch');
const persist = require('./lib/persist');
const scan = require('./lib/scan');
const quarantine = require('./lib/quarantine');
const decide = require('./lib/decide');
const vault = require('./lib/vault');
const breach = require('./lib/breach');
const lanscan = require('./lib/lanscan');
const firewall = require('./lib/firewall').createFirewall();
const camguard = require('./lib/camguard').createCamGuard(new ps.Worker()); // own worker: ps.slow can be busy for minutes
const updater = require('./lib/updater');
const browsers = require('./lib/browsers');
const exceptions = require('./lib/exceptions');
const uninstaller = require('./lib/uninstall');
const requests = require('./lib/requests');
let picking = false;
let unPrograms = []; const unScans = new Map(); // keyPath -> last leftover scan (clean only removes what it found)
// Settings the dashboard may change without an administrator: only ones that make protection stronger or are
// neutral. Turning a guard off or loosening it goes through elevate.ps1 (UAC) instead.
const SAFE_SETTINGS = {
  gameModeAuto: 'bool', usbDefenderScan: 'bool', notifyInfo: 'bool', updatesAuto: 'bool',
  updIgnore: 'list', extraScanFolders: 'list', watchDownloads: 'list',
  // Choices from a fixed list (none of them loosens protection).
  notifyLevel: ['all', 'critical'], scheduledScan: ['off', 'daily', 'weekly'], scanHour: [0, 2, 4, 9, 12, 14, 18, 21], decisionTimeout: [60, 120, 300]
};
function pickSettings() {
  return { mode: settings.mode, decisionTimeout: settings.decisionTimeout, allowDelay: settings.allowDelay, quarantineCritical: settings.quarantineCritical !== false, removeMaliciousPersistence: settings.removeMaliciousPersistence !== false, gameModeAuto: settings.gameModeAuto !== false, usbDefenderScan: settings.usbDefenderScan !== false, updatesAuto: settings.updatesAuto !== false, updIgnore: settings.updIgnore || [], watchDownloads: settings.watchDownloads || [], extraScanFolders: settings.extraScanFolders || [], protectFolders: settings.protectFolders || [], keptCracked: settings.keptCracked || [], notifyLevel: settings.notifyLevel || 'all', scheduledScan: settings.scheduledScan || 'weekly', scanHour: settings.scanHour == null ? 14 : settings.scanHour, lastScheduledScan: state.lastScheduledScan || null };
}
function setSettings(patch) {
  const out = {};
  for (const [k, v] of Object.entries(patch)) {
    const t = SAFE_SETTINGS[k]; if (!t) throw new Error('setting-needs-admin:' + k);
    if (Array.isArray(t)) { if (!t.includes(v)) throw new Error('bad-value:' + k); out[k] = v; continue; }
    if (t === 'bool') out[k] = !!v;
    else if (t === 'list') {
      const list = (Array.isArray(v) ? v : []).map((x) => String(x).trim()).filter(Boolean).slice(0, 50);
      if (k === 'watchDownloads') {
        // Adding watched folders is free; removing one (watching less) is not allowed from here.
        const cur = (settings.watchDownloads || []).map(lower);
        if (cur.some((c) => !list.map(lower).includes(c))) throw new Error('setting-needs-admin:' + k);
        if (list.some((d) => !/^[a-z]:\\/i.test(d) || !fs.existsSync(d))) throw new Error('bad-path');
      }
      out[k] = list;
    }
  }
  saveSettings(out);
  if ('watchDownloads' in out) { try { filewatch.stop(); filewatch.start(); } catch { } }
  return pickSettings();
}
// Values of a registry key (data column of `reg query`), [] when the key or value is missing.
function regValues(key, name) {
  try {
    const out = require('child_process').execFileSync('reg.exe', ['query', key].concat(name ? ['/v', name] : []), { encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] });
    return out.split(/\r?\n/).map((l) => /^\s+\S+\s+REG_\w+\s+(.*)$/.exec(l)).filter(Boolean).map((m) => m[1].trim());
  } catch { return []; }
}
const gamemodeLib = require('./lib/gamemode');
const { createUsbGuard } = require('./lib/usbguard');
const scanner = require('./lib/mpscan').createScanner({ worker: new ps.Worker(), log: record }); // own worker: scans block for hours
const gm = gamemodeLib.createGameMode({ worker: ps.urgent, settings, save: saveSettings, log: record, onEnd: (held) => { const s = gamemodeLib.summary(held); if (s) toastNow(s.title, s.body); } });
const usb = createUsbGuard({ worker: ps.urgent, log: record, alert: (a) => bus.emit('alert', a), scanDrive: (root) => (settings.usbDefenderScan === false ? Promise.resolve(null) : scanner.start('custom', root, 'usb').done.then((r) => r.threats)) });
// Waits while a game is in front (update checks and the check-up use CPU and disk).
const whenFree = (fn) => { if (gm.active()) setTimeout(() => whenFree(fn), 10 * 60000); else fn().catch(() => {}); };

const PORT = Number(process.env.KG_PORT || 17660);
const TOKEN_FILE = path.join(DATA_DIR, 'dashboard-token.txt');
const TOKEN = (() => { try { const t = fs.readFileSync(TOKEN_FILE, 'utf8').trim(); if (t.length >= 32) return t; } catch { } const t = crypto.randomBytes(24).toString('hex'); fs.writeFileSync(TOKEN_FILE, t); return t; })();
const SYS_EVENTS = path.join(process.env.ProgramData || 'C:\\ProgramData', 'K Guard', 'system-events.jsonl');
const started = new Date().toISOString();
let lastScan = readJson(path.join(DATA_DIR, 'last-scan.json'), null);
let procMode = null;
let lastLan = readJson(path.join(DATA_DIR, 'last-lan-scan.json'), null);

// ---------- alerts: Windows notifications for everything that needs attention ----------
const toastNow = (title, body) => ps.urgent.call('toast', { title, body: String(body || '').slice(0, 220) }, 15000).catch(() => {});
bus.on('alert', (a) => {
  state.alerts = (state.alerts || 0) + 1; core.saveState();
  if (gm.active()) return gm.hold({ kind: a.kind || 'alert', title: a.title, body: a.body });
  // "Dangerous only": an attack stopped, a password/data theft, malware found. Everything else stays in the log.
  if (settings.notifyLevel === 'critical' && !['credential', 'ransomware', 'network', 'defender', 'usb', 'browser', 'privacy'].includes(a.kind)) return;
  toastNow(a.title, a.body);
});
decide.setSpawnHook((pid) => procguard.addOwnPid(pid));
decide.setElevator((script, args) => runElevated(script, args));
decide.setHoldHook((alert) => { if (!gm.active()) return false; gm.hold({ kind: 'question', title: alert.title, name: alert.name, file: alert.file }); return true; });

// ---------- system service events (written by the SYSTEM task) ----------
const SYS_TITLES = { credential: 'K Guard منع سرقة باسوردات', defender: 'Defender لقى برنامج خبيث', ransomware: 'K Guard وقّف برنامج فدية', network: 'K Guard قطع برنامج بيسرّب بيانات' };
let sysPos = 0;
function tailSystemEvents() {
  try {
    const st = fs.statSync(SYS_EVENTS);
    if (sysPos === 0) sysPos = st.size; // only new ones
    if (st.size < sysPos) sysPos = 0;
    if (st.size === sysPos) return;
    const fd = fs.openSync(SYS_EVENTS, 'r'); const buf = Buffer.alloc(st.size - sysPos); fs.readSync(fd, buf, 0, buf.length, sysPos); fs.closeSync(fd);
    sysPos = st.size;
    for (const line of buf.toString('utf8').split('\n')) {
      let ev; try { ev = JSON.parse(line); } catch { continue; }
      record(ev.type, ev.severity, { ...ev, fromSystem: true });
      if (ev.selfTest) continue; // the installer's own credential test: logged, never a notification
      if (ev.type === 'update' && ev.action === 'updated') { bus.emit('alert', { kind: 'update', title: `K Guard اتحدّث لـ ${ev.to}`, body: 'التحديث اتسطّب لوحده واتأكدنا إنه بتوقيعنا. مفيش حاجة مطلوبة منك.' }); continue; }
      if (ev.severity === 'critical' || ev.severity === 'danger') bus.emit('alert', { kind: ev.type, title: SYS_TITLES[ev.type] || 'K Guard رجّع الحماية', body: ((ev.reasons || [])[0] || {}).ar || ev.action });
      // A K Downloader installer Windows had blocked was verified against GitHub: tell the user to run it again.
      else if (ev.type === 'kfamily' && ev.severity === 'warn') bus.emit('alert', { kind: 'kfamily', title: 'K Downloader: النسخة الرسمية اتأكدت', body: ((ev.reasons || [])[0] || {}).ar || '' });
    }
  } catch { /* the system service is not installed yet */ }
}

// ---------- Defender's own findings, in Arabic ----------
// The Defender log is readable without admin rights, so detections and blocks show up even before the system
// service is installed.
function watchDefender() {
  const child = spawn(ps.PS, ps.psArgs('watch-events.ps1'), { windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] });
  procguard.addOwnPid(child.pid);
  let buf = '';
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buf += chunk; let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
      let m; try { m = JSON.parse(line); } catch { continue; }
      if (m.type !== 'event' || !/Defender/.test(m.log)) continue;
      const d = m.data || {};
      if (m.id === 1116 || m.id === 1117) {
        const ev = record('defender', 'critical', { action: m.id === 1116 ? 'detected' : 'acted', threat: d['Threat Name'], path: d.Path, process: d['Process Name'], actionName: d['Action Name'], reasons: [{ code: 'DEFENDER_DETECTION', ar: `Defender لقى برنامج خبيث (${d['Threat Name'] || 'مش معروف'})${m.id === 1117 ? ' وتعامل معاه: ' + (d['Action Name'] || '') : ''}` }] });
        if (m.id === 1116) bus.emit('alert', { kind: 'defender', event: ev, title: 'Defender لقى برنامج خبيث', body: `${d['Threat Name'] || ''}\n${String(d.Path || '').split(';')[0]}` });
      } else if (m.id === 1121 || m.id === 1123) {
        // 1121: Path = blocked file. 1123: Path = the protected file, Process Name = the program that was stopped.
        const file = (m.id === 1123 ? d['Process Name'] : d.Path) || '';
        record('defender', 'warn', { action: m.id === 1121 ? 'asr-block' : 'cfa-block', path: file, target: m.id === 1123 ? d.Path : d['Process Name'], reasons: [{ code: m.id === 1121 ? 'ASR_BLOCK' : 'CFA_BLOCK', ar: m.id === 1121 ? `قاعدة حماية متقدمة منعت ${file.split('\\').pop()}` : `${file.split('\\').pop()} اتمنع من تعديل ملفات في فولدر محمي` }] });
      }
    }
  });
  child.on('exit', () => { if (!stopping) setTimeout(watchDefender, 5000); });
}

// ---------- actions the dashboard can ask for ----------
// K Vault session secret. The dashboard token is in a user-readable file, so any program running as the user could
// call the API. Reading or changing vault entries also needs this secret, which exists only in this process and in
// the page that typed the master password (a JS variable, never stored). A new unlock makes a new one.
let vaultSession = null;
function newVaultSession() { vaultSession = crypto.randomBytes(32).toString('hex'); return vaultSession; }
const VAULT_GUARDED = new Set(['vault-list', 'vault-get', 'vault-add', 'vault-update', 'vault-remove', 'vault-import', 'vault-autolock', 'vault-breach', 'vault-audit']);
function vaultSessionOk(s) {
  if (!vaultSession || typeof s !== 'string' || s.length !== vaultSession.length) return false;
  return crypto.timingSafeEqual(Buffer.from(s), Buffer.from(vaultSession));
}

async function action(name, args = {}) {
  if (VAULT_GUARDED.has(name)) {
    if (!vault.isUnlocked()) vaultSession = null;
    if (!vaultSessionOk(args && args.s)) {
      if (vault.isUnlocked()) record('vault', 'warn', { action: 'session-refused', what: name, reasons: [{ code: 'VAULT_SESSION', ar: 'طلب لقراءة الخزنة من غير الصفحة اللي فتحتها، واترفض' }] });
      throw new Error('vault-locked');
    }
  }
  switch (name) {
    case 'scan': lastScan = await scan.run({ extraFolders: settings.extraScanFolders || [] }); return lastScan;
    case 'disable-wsh': await ps.slow.call('disableWsh'); record('fix', 'info', { action: 'wsh-disabled-user' }); return { ok: true };
    case 'update-sigs': return { code: await ps.slow.call('updateSigs', {}, 300000) };
    case 'quarantine-files': {
      const out = [];
      for (const f of (args.files || []).slice(0, 50)) { const r = await quarantine.put(f, 'user-request'); if (r) out.push(r.id); }
      return { quarantined: out };
    }
    case 'restore': {
      // One administrator prompt both confirms and writes a "file" exception, or the guard would quarantine it again.
      const m = quarantine.list().find((x) => x.id === args.id);
      if (!m) return { ok: false, reason: 'missing' };
      const r = await runElevated('elevate', ['-Action', 'AddException', '-Kind', 'file', '-File', m.original].concat(m.sha256 ? ['-Hash', m.sha256] : []).concat(['-Note', 'restored']));
      if (r.code !== 0) return { ok: false, reason: r.declined ? 'declined' : 'failed', declined: r.declined };
      return { ok: true, meta: quarantine.restore(args.id) };
    }
    case 'exceptions': {
      const sysDir = path.dirname(SYS_EVENTS);
      let blocked = []; try { blocked = await firewall.listBlocked(); } catch { }
      return { list: exceptions.list(), kinds: exceptions.KINDS, defender: readJson(path.join(sysDir, 'defender-lists.json'), null), blocked, extensions: readJson(path.join(sysDir, 'trusted-extensions.json'), []) };
    }
    case 'exception-add': {
      const kind = String(args.kind || ''); const file = String(args.file || '').trim().replace(/^"(.*)"$/, '$1');
      if (!exceptions.KINDS[kind]) throw new Error('bad-kind');
      if (!/^[a-z]:\\[^\r\n\0"]+$/i.test(file)) throw new Error('bad-path');
      if (kind !== 'file' && !fs.existsSync(file)) throw new Error('missing');
      const r = await runElevated('elevate', ['-Action', 'AddException', '-Kind', kind, '-File', file, '-Note', 'dashboard']);
      if (r.code === 0) record('settings', 'warn', { action: 'exception-added', kind, path: file, reasons: [{ code: 'USER_EXCEPTION', ar: `إنت عملت استثناء (${exceptions.KINDS[kind]}) بموافقة مدير` }] });
      return { ok: r.code === 0, declined: r.declined, error: r.code !== 0 && !r.declined && r.report ? (r.report.steps.find((s) => s.status === 'failed') || {}).detail : null };
    }
    case 'exception-remove': {
      const id = String(args.id || ''); if (!/^[0-9a-f]{6,40}$/i.test(id)) throw new Error('bad-id');
      const r = await strengthen('exception-remove', { id }, ['-Action', 'RemoveException', '-File', id]);
      if (r.code === 0) record('settings', 'info', { action: 'exception-removed', id });
      return { ok: r.code === 0, declined: r.declined };
    }
    case 'defender-allow-remove': {
      const kind = args.kind === 'cfa' ? 'cfa' : args.kind === 'asr' ? 'asr' : null; const file = String(args.file || '');
      if (!kind || !/^[a-z]:\\/i.test(file)) throw new Error('bad-args');
      const r = await strengthen('defender-allow-remove', { kind, file }, ['-Action', 'RemoveDefenderAllow', '-Kind', kind, '-File', file]);
      return { ok: r.code === 0, declined: r.declined };
    }
    // ---- complete uninstaller (engine/lib/uninstall.js) ----
    case 'apps-list': {
      unPrograms = await uninstaller.list();
      return unPrograms.filter((p) => !p.hidden).map((p) => ({ key: p.keyPath, name: p.name, publisher: p.publisher, version: p.version, size: p.sizeKB, installDate: p.installDate, uninstallString: p.uninstallString || p.quietUninstallString || '', protected: !!p.protected, protectedReason: p.protectedReason }))
        .sort((a, b) => String(a.name).localeCompare(String(b.name)));
    }
    case 'app-uninstall': {
      if (!unPrograms.length) unPrograms = await uninstaller.list();
      const app = unPrograms.find((p) => p.keyPath === args.key); if (!app) throw new Error('app-missing');
      const r = await uninstaller.uninstall(app, { force: !!args.force, programs: unPrograms });
      if (r.refused) throw new Error('refused:' + r.refused);
      if (r.cancelled) return { cancelled: true, vendor: r.vendor, leftovers: [] };
      unScans.set(app.keyPath, r.leftovers);
      record('uninstall', 'info', { action: 'vendor-done', name: app.name, code: r.vendor && r.vendor.code, forced: !!args.force, leftovers: (r.leftovers.items || []).length });
      return { vendor: { ok: !!(r.vendor && (r.vendor.ok || r.vendor.skipped)), skipped: !!(r.vendor && r.vendor.skipped), code: r.vendor && r.vendor.code }, leftovers: (r.leftovers.items || []).map((x) => ({ id: x.id, kind: x.kind, path: x.display || x.path, size: x.size, confidence: x.confidence, why: x.why, checked: x.checked })) };
    }
    case 'app-clean': {
      const app = unPrograms.find((p) => p.keyPath === args.key); const scanRes = unScans.get(args.key);
      if (!app || !scanRes) throw new Error('scan-first');
      const ids = new Set((args.ids || []).map(String));
      const picked = (scanRes.items || []).filter((x) => ids.has(String(x.id))); // only what the scan found, never paths from the page
      const r = await uninstaller.clean(app, picked, { runElevated, scanResult: scanRes, programs: unPrograms });
      const c = (r.report && r.report.counts) || {};
      record('uninstall', r.ok || r.partial ? 'info' : 'warn', { action: 'cleaned', name: app.name, removed: c.ok, failed: (c.failed || 0) + (c.locked || 0), backup: r.backup });
      if (r.ok || r.partial) unScans.delete(args.key);
      return { ok: !!(r.ok || r.partial), declined: r.declined, removed: c.ok || 0, failed: (c.failed || 0) + (c.locked || 0), error: r.error || r.refused || null };
    }
    case 'uninstall-backups': return uninstaller.listBackups().map((b) => ({ id: b.dir, app: b.app && (b.app.name || b.app), time: b.created, count: b.count, restored: b.restored }));
    case 'uninstall-restore': return uninstaller.restore(String(args.id || ''), { runElevated });
    case 'protect-folder-add': case 'protect-folder-remove': {
      const dir = String(args.folder || '').trim().replace(/^"(.*)"$/, '$1').replace(/\\+$/, '');
      if (!/^[a-z]:\\[^\r\n\0"]+$/i.test(dir)) throw new Error('bad-path');
      const adding = name === 'protect-folder-add';
      if (adding && !(fs.existsSync(dir) && fs.statSync(dir).isDirectory())) throw new Error('missing');
      // Adding a folder strengthens (the service does it, no prompt); removing one weakens (Windows asks).
      const r = adding ? await strengthen('protect-folder-add', { folder: dir }, ['-Action', 'AddProtectedFolder', '-File', dir]) : await runElevated('elevate', ['-Action', 'RemoveProtectedFolder', '-File', dir]);
      const failed = r.report && (r.report.steps.find((s) => s.status === 'failed') || {}).detail;
      if (r.code === 0) {
        saveSettings({ protectFolders: protectedFolders() });
        record('settings', adding ? 'info' : 'warn', { action: adding ? 'protect-folder-added' : 'protect-folder-removed', path: dir, reasons: adding ? [] : [{ code: 'USER_UNPROTECT', ar: `إنت شيلت الحماية من الفدية عن ${dir} (بموافقة مدير)` }] });
      }
      return { ok: r.code === 0, declined: r.declined, error: r.code !== 0 && !r.declined ? (/system folder|whole drive/.test(failed || '') ? 'system' : failed || 'failed') : null, folders: protectedFolders() };
    }
    case 'pick': {
      // Windows' own folder / file chooser; one at a time.
      if (picking) return { busy: true };
      picking = true;
      try {
        const mode = args.mode === 'file' ? 'file' : 'folder';
        const title = String(args.title || 'K Guard').replace(/[\r\n"`$]/g, ' ').slice(0, 120);
        const out = await new Promise((resolve) => {
          const c = spawn(ps.PS, ['-STA', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', path.join(ROOT, 'engine', 'ps', 'pick.ps1'), '-Mode', mode, '-Title', title], { windowsHide: true });
          procguard.addOwnPid(c.pid);
          let s = ''; c.stdout.setEncoding('utf8'); c.stdout.on('data', (d) => { s += d; });
          c.on('exit', () => resolve(s.trim())); c.on('error', () => resolve(''));
        });
        return { path: /^[a-z]:\\/i.test(out) ? out : null };
      } finally { picking = false; }
    }
    case 'export-events': return { events: recentEvents(20000), exported: new Date().toISOString(), version: VERSION };
    case 'open-window': openDashboard(args.page === 'scan' ? 'scan' : ''); return { ok: true };
    case 'settings-get': return pickSettings();
    case 'settings-set': return setSettings(args || {});
    case 'delete-quarantined': { if (!(await decide.confirmElevated())) return { ok: false, declined: true }; quarantine.remove(args.id); return { ok: true }; } // evidence: only with an admin's OK
    case 'harden': return (await viaService('harden', {})) || runElevated('harden', ['-Mode', 'Apply', '-UserHome', process.env.USERPROFILE, '-LocalAppData', process.env.LOCALAPPDATA, '-ProtectFolders', (settings.protectFolders || []).join('|')]);
    case 'unharden': return runElevated('harden', ['-Mode', 'Restore', '-UserHome', process.env.USERPROFILE, '-LocalAppData', process.env.LOCALAPPDATA]);
    case 'set-mode': {
      if (args.mode !== 'audit' && args.mode !== 'strict') return { ok: false };
      if (args.mode === settings.mode) return { ok: true, mode: settings.mode };
      if (core.INSTALLED) {
        // The mode lives in an admin-only file, so both directions need Windows' approval.
        const r = args.mode === 'strict' ? await strengthen('set-mode', { mode: 'strict' }, ['-Action', 'SetMode', '-Mode', 'strict']) : await runElevated('elevate', ['-Action', 'SetMode', '-Mode', args.mode]);
        if (r.code !== 0) return { ok: false, declined: r.declined };
      } else {
        if (args.mode === 'audit' && !(await decide.confirmElevated())) return { ok: false };
        saveSettings({ mode: args.mode });
      }
      record('settings', 'warn', { mode: args.mode });
      await new Promise((r) => setTimeout(r, 5100)); // policy cache
      return { ok: true, mode: settings.mode };
    }
    // ----- K Vault (password manager). Passwords never go to record() or a log; errors are short codes. -----
    case 'vault-status': return vault.status();
    case 'vault-create': { const r = await vault.create(String(args.master || '')); if (r.ok) r.session = newVaultSession(); return r; }
    case 'vault-unlock': { const r = await vault.unlock(String(args.master || '')); if (r.ok) r.session = newVaultSession(); return r; }
    case 'vault-lock': vaultSession = null; return vault.lock('user');
    case 'vault-list': return vault.list();
    case 'vault-get': return vault.get(String(args.id || ''));
    case 'vault-add': return vault.add(args.entry || {});
    case 'vault-update': return vault.update(String(args.id || ''), args.patch || {});
    case 'vault-remove': return vault.remove(String(args.id || ''));
    case 'vault-generate': return { password: vault.generate({ length: Number(args.length) || 20, symbols: args.symbols !== false }) };
    case 'vault-import': return vault.importChromeCsv(String(args.csv || ''));
    case 'vault-autolock': return { minutes: vault.setAutoLock(args.minutes) };
    case 'vault-change-master': return vault.changeMaster(String(args.old || ''), String(args.master || ''));
    case 'vault-breach': return breach.checkVault(vault.session());
    case 'vault-audit': {
      const s = vault.session(); if (!s) throw new Error('vault-locked');
      return breach.weakAndReused(s.secrets());
    }
    case 'browser-lockdown': { const r = await strengthen('browser-lockdown', {}, ['-Action', 'BrowserLockdown']); return { ok: r.code === 0, declined: r.declined }; }
    // ----- network -----
    case 'lan-scan': lastLan = await lanscan.run({ timeoutMs: 60000 }); try { writeJson(path.join(DATA_DIR, 'last-lan-scan.json'), lastLan); } catch { } return lastLan;
    case 'lan-last': return lastLan;
    case 'dns-quad9': return action('harden');
    case 'updates': return updater.last();
    case 'updates-check': return updater.check();
    case 'update-app': return updater.update(String(args.id || ''));
    case 'net-status': {
      const dir = path.dirname(SYS_EVENTS);
      const seen = readJson(path.join(dir, 'netguard-seen.json'), {});
      const programs = Object.values((seen && seen.programs) || {}).sort((a, b) => String(b.last).localeCompare(String(a.last))).slice(0, 150);
      return { stats: readJson(path.join(dir, 'netguard-stats.json'), null), programs, blocked: await firewall.listBlocked() };
    }
    case 'net-unblock': {
      const file = String(args.file || '');
      const listed = (await firewall.listBlocked()).some((r) => lower(r.program || '') === lower(file));
      if (!listed) return { ok: false, reason: 'not-blocked' };
      const r = await runElevated('elevate', ['-Action', 'Unblock', '-File', file]);
      if (r.code === 0) record('settings', 'warn', { action: 'user-unblocked-net', path: file, reasons: [{ code: 'USER_UNBLOCKED', ar: 'إنت فتحت النت للبرنامج ده بموافقة ويندوز' }] });
      return { ok: r.code === 0, declined: r.declined };
    }
    case 'browser-status': {
      const shield = regValues('HKLM\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist').some((v) => v.startsWith(browsers.UBOL_CHROME + ';'));
      const lockdown = regValues('HKLM\\SOFTWARE\\Policies\\Google\\Chrome', 'PasswordManagerEnabled').some((v) => /^0x0$/i.test(v));
      const extensions = await kfamilyExtensions(browsers.listExtensions());
      const shortcuts = await browsers.checkShortcuts(ps.urgent).catch(() => []);
      const ublock = extensions.find((x) => x.id === browsers.UBOL_CHROME) || null;
      return { shield, lockdown, ublockInstalled: !!ublock || shield, extensions: extensions.filter((x) => x.id !== browsers.UBOL_CHROME), shortcuts, time: new Date().toISOString() };
    }
    case 'browser-shield': {
      const r = args.on === false ? await runElevated('elevate', ['-Action', 'BrowserShieldOff']) : await strengthen('browser-shield', { on: true }, ['-Action', 'BrowserShield']);
      if (r.code === 0) record('settings', 'info', { action: args.on === false ? 'browser-shield-off' : 'browser-shield-on' });
      return { ok: r.code === 0, declined: r.declined };
    }
    case 'trust-extension': {
      const id = String(args.id || '');
      if (!/^[a-p]{32}$/.test(id)) throw new Error('bad-id');
      const r = await runElevated('elevate', ['-Action', 'TrustExtension', '-File', id]);
      if (r.code === 0) record('settings', 'warn', { action: 'user-trusted-extension', id, reasons: [{ code: 'USER_TRUST', ar: 'إنت قلت إن الإضافة دي بتاعتك (بموافقة مدير)' }] });
      return { ok: r.code === 0, declined: r.declined };
    }
    case 'game-mode': return gm.setManual(args.minutes);
    case 'game-auto': return gm.setAuto(args.on);
    case 'game-status': return gm.status();
    case 'mp-scan': {
      const fromMenu = args.source === 'explorer';
      const r = scanner.start(String(args.type || ''), args.path, fromMenu ? 'explorer' : 'dashboard');
      if (r.done) r.done.then((x) => {
        const name = x.path ? (path.basename(x.path.replace(/\\+$/, '')) || x.path) : '';
        if (x.threats.length) bus.emit('alert', { kind: 'defender', title: 'الفحص لقى برامج خبيثة', body: `${x.threats.length} حاجة: ${x.threats[0].threat || ''}${x.threats[0].done ? '، و Defender اتعامل معاها' : ''}` });
        // Asked for from the right-click menu: the person is waiting for an answer, so say it even when all is well.
        else if (fromMenu && x.status === 'done') bus.emit('alert', { kind: 'defender', title: 'الفحص خلص: مفيش حاجة خطر', body: `Defender فحص ${name} في ${x.seconds < 60 ? x.seconds + ' ثانية' : Math.round(x.seconds / 60) + ' دقيقة'} وملقاش أي برنامج خبيث.` });
        else if (fromMenu) bus.emit('alert', { kind: 'defender', title: 'الفحص موقفش صح', body: `Defender مقدرش يكمّل فحص ${name}. جرّب تاني من صفحة الفحص في K Guard.` });
      });
      delete r.done; return r;
    }
    case 'mp-status': return scanner.status();
    case 'mp-info': return ps.slow.call('mpstatus', {}, 30000);
    case 'usb-list': return usb.results();
    case 'usb-recheck': return usb.recheck(args.drive);
    case 'usb-clean': {
      const r = usb.get(args.drive);
      if (!r) throw new Error('usb-missing');
      const moved = [];
      for (const f of r.clean.quarantine) { const q = await quarantine.put(f, 'usb:' + ((r.findings.find((x) => x.file === f) || {}).code || 'worm')); if (q) moved.push(q.name); }
      let shown = []; if (r.clean.unhide.length) { try { const u = await ps.urgent.call('unhide', { paths: r.clean.unhide }, 30000); shown = Array.isArray(u) ? u : u ? [u] : []; } catch { } }
      record('usb', 'info', { action: 'cleaned', drive: r.drive, quarantined: moved.length, unhidden: shown.length });
      const after = await usb.recheck(r.drive);
      return { ok: true, quarantined: moved, unhidden: shown, after };
    }
    case 'stats': return weekStats();
    case 'events': return recentEvents(args.limit || 200);
    case 'allow-blocked': {
      // Let one program that Windows blocked (ASR rule or protected folder) run, after UAC. Only a program that
      // really appears in a recent block event can be allowed, so the dashboard cannot be used to allow anything else.
      const kind = args.kind === 'cfa' ? 'cfa' : 'asr';
      const seen = recentEvents(1000).some((e) => e.type === 'defender' && e.action === kind + '-block' && lower(e.path || '') === lower(String(args.file || '')));
      if (!seen) return { ok: false, reason: 'not-blocked' };
      const r = await runElevated('elevate', ['-Action', 'AllowFile', '-Kind', kind, '-File', args.file]);
      if (r.code === 0) record('settings', 'warn', { action: 'user-allowed-' + kind, path: args.file, reasons: [{ code: 'USER_ALLOWED', ar: 'إنت سمحت للبرنامج ده بموافقة ويندوز. K Guard لسه بيراقب أي حاجة يعملها' }] });
      return { ok: r.code === 0, declined: r.declined };
    }
    default: throw new Error('unknown action');
  }
}

// Strengthening actions go to the SYSTEM service (no prompt); without an answering service (older install, stopped)
// they fall back to the administrator prompt. Weakening actions never come here: they call runElevated directly.
async function viaService(name, args) {
  const r = await requests.send(name, args).catch(() => null);
  if (!r) return null;
  record('fix', r.code === 0 ? 'info' : 'warn', { action: 'service-' + name, code: r.code, error: r.error || undefined, failed: r.report && Array.isArray(r.report.steps) ? r.report.steps.filter((s) => s.status === 'failed') : null });
  return { code: r.code, declined: false, report: r.report, viaService: true };
}
async function strengthen(name, args, elevateArgs) { return (await viaService(name, args)) || runElevated('elevate', elevateArgs); }

// Runs a K Guard script as administrator (Windows asks the user). Returns the JSON report it wrote.
function runElevated(script, args) {
  const report = path.join(DATA_DIR, `elevated-${script}-${Date.now()}.json`);
  const file = path.join(ROOT, 'engine', 'ps', script + '.ps1');
  const q = (s) => "'" + String(s).replace(/['‘-‛]/g, (c) => c + c) + "'";
  const argList = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', file, ...args, '-Report', report].map((a) => q(/\s/.test(a) ? `"${a}"` : a)).join(',');
  const cmd = `try { $p = Start-Process -FilePath powershell.exe -ArgumentList ${argList} -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ErrorAction Stop; exit $p.ExitCode } catch { exit 99 }`;
  return new Promise((resolve) => {
    const child = spawn(ps.PS, ['-NoProfile', '-NonInteractive', '-Command', cmd], { windowsHide: true });
    child.on('exit', (code) => {
      const r = readJson(report, null);
      try { fs.rmSync(report, { force: true }); } catch { }
      record('fix', code === 0 ? 'info' : 'warn', { action: 'elevated-' + script, args: args.filter((a) => !a.includes('\\')), code, failed: r ? r.steps.filter((s) => s.status === 'failed') : null });
      resolve({ code, declined: code === 99, report: r });
    });
  });
}

// ---------- dashboard ----------
const UI = path.join(ROOT, 'ui');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.json': 'application/json', '.ttf': 'font/ttf', '.txt': 'text/plain; charset=utf-8' };
// What K Guard did in the last 7 days, for the home page: stops, checks, and one count per day for the chart.
const STOP_ACTIONS = new Set(['killed', 'blocked', 'quarantined', 'kill+block', 'kill', 'block', 'removed', 'disabled', 'held-game-mode']);
function weekStats() {
  const evs = recentEvents(20000);
  const now = Date.now(); const day = 86400000;
  const days = Array.from({ length: 7 }, (_, i) => ({ date: new Date(now - (6 - i) * day).toISOString().slice(0, 10), stops: 0, checks: 0 }));
  const idx = new Map(days.map((d, i) => [d.date, i]));
  const out = { stops: 0, checks: 0, downloads: 0, usb: 0, scans: 0, network: 0, days };
  for (const e of evs) {
    const t = Date.parse(e.time); if (!(now - t < 7 * day)) continue;
    if (/KGuardSelfTest|kguard-sim/i.test(String(e.process || e.file || e.path || ''))) continue; // the installer's own self-test
    const d = days[idx.get(String(e.time).slice(0, 10))];
    // 'quarantine' events echo the guard's own event (download, file, usb), so they are not counted twice.
    const stop = e.type === 'quarantine' ? false
      : e.type === 'persistence' ? ['removed', 'quarantined', 'disabled'].includes(e.action)
        : STOP_ACTIONS.has(e.action) && ['critical', 'danger', 'warn'].includes(e.severity);
    if (stop) { out.stops++; if (d) d.stops++; }
    if (e.type === 'download' && e.action === 'checked') { out.downloads++; out.checks++; if (d) d.checks++; }
    if (e.type === 'usb' && e.action === 'inserted') out.usb++;
    if (e.type === 'scan') { out.scans++; }
    if (e.type === 'network') out.network++;
  }
  return out;
}
function status() {
  return {
    gameMode: gm.status(), scan: scanner.status().running, usb: usb.results().map((r) => ({ drive: r.drive, label: r.label, verdict: r.verdict, defender: r.defender })),
    version: VERSION, started, mode: settings.mode, procMode, alerts: state.alerts || 0, trusted: state.trusted.length,
    systemService: (() => { try { const t = fs.readFileSync(path.join(path.dirname(SYS_EVENTS), 'system-heartbeat.txt'), 'utf8'); return { time: t.trim(), alive: Date.now() - Date.parse(t) < 3 * 60000 }; } catch { return { alive: false }; } })(),
    hardened: fs.existsSync(path.join(path.dirname(SYS_EVENTS), 'profile-applied.txt')),
    lastScan: lastScan && { time: lastScan.time, score: lastScan.score, findings: lastScan.findings },
    quarantine: quarantine.list().slice(0, 100),
    watching: settings.watchDownloads,
    protectFolders: protectedFolders()
  };
}
const server = http.createServer(async (req, res) => {
  const send = (code, body, type = 'application/json; charset=utf-8') => { res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:" }); res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body)); };
  // Only this PC, only pages served by us: the Host header stops DNS rebinding, the token stops other local pages.
  const host = String(req.headers.host || '');
  if (host !== `127.0.0.1:${PORT}` && host !== `localhost:${PORT}`) return send(403, { error: 'host' });
  const url = new URL(req.url, `http://${host}`);
  if (url.pathname.startsWith('/api/')) {
    if (req.headers['x-kg-token'] !== TOKEN) return send(401, { error: 'token' });
    const origin = req.headers.origin;
    if (origin && origin !== `http://${host}`) return send(403, { error: 'origin' });
    try {
      if (url.pathname === '/api/status') return send(200, status());
      if (url.pathname === '/api/events') return send(200, recentEvents(Math.min(1000, Number(url.searchParams.get('limit')) || 200)));
      if (url.pathname === '/api/action' && req.method === 'POST') {
        let body = ''; for await (const c of req) { body += c; if (body.length > 1e6) return send(413, {}); }
        const { name, args } = JSON.parse(body || '{}');
        return send(200, await action(name, args));
      }
      return send(404, { error: 'not found' });
    } catch (e) { return send(500, { error: e.message }); }
  }
  let file = url.pathname === '/' ? '/index.html' : url.pathname;
  file = path.normalize(path.join(UI, file));
  if (!file.startsWith(UI + path.sep)) return send(403, 'no', 'text/plain');
  fs.readFile(file, (err, data) => err ? send(404, 'not found', 'text/plain') : send(200, data, TYPES[path.extname(file)] || 'application/octet-stream'));
});

// K Guard's own window (engine/ps/window.ps1, WebView2). Edge's app window only if WebView2 is missing (exit 3).
function openDashboard(page) {
  const url = `http://127.0.0.1:${PORT}/#t=${TOKEN}${page ? '&p=' + page : ''}`;
  const edgeFallback = () => {
    const edge = ['C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', 'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe'].find((p) => fs.existsSync(p));
    const c = edge ? spawn(edge, [`--app=${url}`, '--window-size=1180,820', '--disable-features=Translate', '--lang=ar'], { detached: true, stdio: 'ignore' }) : spawn('cmd.exe', ['/c', 'start', '', url], { detached: true, stdio: 'ignore', windowsHide: true });
    c.unref();
  };
  if (!fs.existsSync(path.join(ROOT, 'bin', 'webview2', 'Microsoft.Web.WebView2.WinForms.dll'))) return edgeFallback();
  // Not "detached": a PowerShell started with no console exits at once without a word (tested). The long-running
  // agent opens the window; a second agent only asks it to (see main).
  const w = spawn(ps.PS, ['-STA', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(ROOT, 'engine', 'ps', 'window.ps1'), '-Url', url], { stdio: 'ignore', windowsHide: true });
  procguard.addOwnPid(w.pid);
  w.on('exit', (code) => { if (code === 3 || code === 1) edgeFallback(); });
  w.unref();
}

// ---------- tray icon ----------
let tray = null;
function startTray() {
  if (process.env.KG_NO_TRAY) return;
  tray = spawn(ps.PS, [...ps.psArgs('tray.ps1'), '-Port', String(PORT), '-ParentPid', String(process.pid)], { windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] });
  procguard.addOwnPid(tray.pid);
  tray.stdout.setEncoding('utf8');
  tray.stdout.on('data', (d) => {
    for (const cmd of d.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)) {
      if (cmd === 'open') openDashboard();
      else if (cmd === 'scan') action('scan').catch(() => {});
      else if (cmd === 'locked') { if (vault.isUnlocked()) vault.lock('windows-locked'); }
      else if (cmd === 'quit') shutdown('tray');
    }
  });
  tray.on('exit', () => { tray = null; if (!stopping) setTimeout(startTray, 3000); });
}

// ---------- lifecycle ----------
let stopping = false;
function shutdown(why) {
  stopping = true;
  record('engine', 'info', { message: 'agent stopping', why });
  try { fs.rmSync(path.join(DATA_DIR, 'agent-heartbeat.json'), { force: true }); } catch { }
  procguard.stop(); filewatch.stop(); camguard.stop(); gm.stop(); usb.stop(); vault.lock('agent-stop'); persist.stop(); ps.urgent.stop(); ps.slow.stop();
  if (tray) tray.kill();
  server.close();
  setTimeout(() => process.exit(0), 300);
}

async function main() {
  // One agent per user.
  const lock = path.join(DATA_DIR, 'agent.pid');
  const other = Number((() => { try { return fs.readFileSync(lock, 'utf8'); } catch { return 0; } })());
  // One agent only. The one started by the sign-in task may not answer process.kill(pid, 0) (Windows says EPERM),
  // which used to look like "dead", so the Start menu shortcut / "--open" started a second full agent with a second
  // tray icon, double guards and double notifications. EPERM means alive, and the dashboard port is a second check.
  // The dashboard port decides: a running agent always listens on it. The pid file alone is not enough: after a
  // restart Windows may give that id to a system process, and EPERM then made a dead agent look alive (29 Nov:
  // the agent refused to start). A pid that is ours and alive but not listening yet gets a few seconds to start.
  const portOpen = () => new Promise((res) => { const s = require('net').connect(PORT, '127.0.0.1'); const t = setTimeout(() => { s.destroy(); res(false); }, 800); s.on('connect', () => { clearTimeout(t); s.destroy(); res(true); }); s.on('error', () => { clearTimeout(t); res(false); }); });
  let alive = await portOpen();
  if (!alive && other && other !== process.pid) {
    let ours = false; try { process.kill(other, 0); ours = true; } catch { }
    if (ours) { await new Promise((r) => setTimeout(r, 4000)); alive = await portOpen(); }
  }
  if (alive && !process.argv.includes('--force')) {
    console.log('K Guard agent already running', other);
    // Ask the running agent to show its window (it owns the window process; this one is about to exit).
    if (process.argv.includes('--open')) {
      await new Promise((res) => {
        const body = JSON.stringify({ name: 'open-window', args: {} });
        const rq = http.request({ host: '127.0.0.1', port: PORT, path: '/api/action', method: 'POST', headers: { 'Content-Type': 'application/json', 'x-kg-token': TOKEN, 'Content-Length': Buffer.byteLength(body) } }, (r) => { r.resume(); r.on('end', res); });
        rq.on('error', () => { openDashboard(); res(); }); rq.setTimeout(4000, () => { rq.destroy(); res(); }); rq.end(body);
      });
    }
    setTimeout(() => process.exit(0), 500);
    return;
  }
  fs.writeFileSync(lock, String(process.pid));

  record('engine', 'info', { message: 'K Guard agent started', version: VERSION, mode: settings.mode, pid: process.pid });
  if (!settings.protectFolders) saveSettings({ protectFolders: defaultProtectFolders() });
  ps.urgent.start(); ps.slow.start();
  if (ps.urgent.child) procguard.addOwnPid(ps.urgent.child.pid);
  if (ps.slow.child) procguard.addOwnPid(ps.slow.child.pid);
  bus.on('procwatch-ready', (m) => { procMode = m; });
  procguard.start();
  filewatch.start();
  persist.start().catch((e) => record('engine', 'error', { message: 'persist start: ' + e.message }));
  camguard.start();
  gm.start();
  usb.start();
  removeOldExplorerMenu();
  setTimeout(() => browserWatch().catch(() => {}), 90000);
  setInterval(() => browserWatch().catch(() => {}), 30 * 60000);
  // Outdated programs: first check a few minutes after start, then twice a day (never in the middle of a game).
  setTimeout(() => { if (settings.updatesAuto !== false) whenFree(() => updater.check()); }, 4 * 60000);
  setInterval(() => { if (settings.updatesAuto !== false) whenFree(() => updater.check()); }, 12 * 3600 * 1000);
  setInterval(tailSystemEvents, 2000);
  watchDefender();
  const beat = () => writeJson(path.join(DATA_DIR, 'agent-heartbeat.json'), { pid: process.pid, time: new Date().toISOString(), version: VERSION });
  beat(); setInterval(beat, 30000);
  setTimeout(() => action('scan').catch((e) => record('engine', 'error', { message: 'scan: ' + e.message })), 15000);
  setInterval(() => whenFree(() => action('scan')), 6 * 3600 * 1000);
  // Scheduled Defender quick scan (Settings): daily or weekly, at or after the chosen hour, never during a game.
  setInterval(() => {
    const mode = settings.scheduledScan || 'weekly'; if (mode === 'off') return;
    const every = mode === 'daily' ? 86400000 : 7 * 86400000;
    const last = Date.parse(state.lastScheduledScan || 0) || 0;
    const hour = settings.scanHour == null ? 14 : settings.scanHour;
    if (Date.now() - last < every - 3600000 || new Date().getHours() < hour || gm.active() || scanner.status().running) return;
    state.lastScheduledScan = new Date().toISOString(); core.saveState();
    try { scanner.start('quick', null, 'schedule'); } catch { }
  }, 10 * 60000);
  server.listen(PORT, '127.0.0.1', () => { record('engine', 'info', { message: 'dashboard listening', port: PORT }); if (process.argv.includes('--open')) openDashboard(); });
  server.on('error', (e) => record('engine', 'error', { message: 'dashboard: ' + e.message }));
  startTray();
  process.on('SIGINT', () => shutdown('signal'));
  process.on('uncaughtException', (e) => record('engine', 'error', { message: 'uncaught: ' + e.stack }));
  process.on('unhandledRejection', (e) => record('engine', 'error', { message: 'unhandled: ' + (e && e.stack || e) }));
}

// Every half hour: a new extension from outside the store, or a browser shortcut changed to load one, is an alert.
const seenBrowserIssues = new Set();
// The K Downloader browser extension is loaded from its install folder (not the Web Store): it is the official one
// only when every file in that folder matches the checksums its GitHub release published.
const kdTrust = require('./lib/kfamily').createTrust({ readVersion: (p) => ps.urgent.call('version', { path: p }, 8000) });
async function kfamilyExtensions(list) {
  for (const x of list) {
    if (!x.path || x.severity === 'ok' || !(await kdTrust.folder(x.path).catch(() => false))) continue;
    x.severity = 'ok'; x.trusted = true; x.kfamily = true;
    x.reasons = [{ code: 'KFAMILY_OFFICIAL', sev: 'ok', ar: 'إضافة K Downloader الرسمية: كل ملفاتها زي النسخة المنشورة على GitHub بالظبط' }];
  }
  return list;
}
async function browserWatch() {
  const ext = (await kfamilyExtensions(browsers.listExtensions())).filter((x) => x.severity === 'critical' || x.severity === 'danger');
  const lnk = await browsers.checkShortcuts(ps.urgent).catch(() => []);
  for (const x of ext) {
    const k = 'ext:' + x.browser + x.profile + x.id; if (seenBrowserIssues.has(k)) continue; seenBrowserIssues.add(k);
    record('browser', x.severity, { action: 'extension', name: x.name, id: x.id, browserName: x.browserName, path: x.path, reasons: x.reasons.map((r) => ({ code: r.code, ar: r.ar })) });
    if (x.severity === 'critical') bus.emit('alert', { kind: 'browser', title: `إضافة خطر في ${x.browserName}: ${x.name}`, body: x.reasons[0].ar + '. افتح K Guard، صفحة المتصفح.' });
  }
  for (const s of lnk) {
    const k = 'lnk:' + s.file + s.args; if (seenBrowserIssues.has(k)) continue; seenBrowserIssues.add(k);
    record('browser', 'critical', { action: 'shortcut', file: s.file, args: s.args, reasons: [{ code: 'BROWSER_SHORTCUT_HIJACK', ar: s.ar }] });
    bus.emit('alert', { kind: 'browser', title: 'اختصار المتصفح اتلعب فيه', body: s.ar });
  }
}

// "افحص بـ K Guard" in Explorer's right-click menu is installed for all users by install.ps1 (HKLM, admin-only, so a
// user-level program cannot point it elsewhere). Versions before 0.7.0 wrote it per user: take those keys away, since a
// key under HKCU would hide the HKLM one.
function removeOldExplorerMenu() {
  if (!core.INSTALLED || process.env.KG_NO_MENU) return;
  for (const cls of ['*', 'Directory', 'Drive']) {
    const c = spawn('reg.exe', ['delete', `HKCU\\Software\\Classes\\${cls}\\shell\\KGuardScan`, '/f'], { windowsHide: true, stdio: 'ignore' });
    c.on('error', () => {});
  }
}

// The ransomware-protected folders K Guard added, from the admin-only install.json (the user's settings.json copy
// is only a mirror for display when that file cannot be read).
function protectedFolders() {
  const inst = readJson(path.join(path.dirname(SYS_EVENTS), 'install.json'), null);
  return inst && Array.isArray(inst.protectFolders) ? inst.protectFolders.filter(Boolean) : (settings.protectFolders || []);
}
function defaultProtectFolders() {
  // Work folders worth protecting from ransomware, besides Windows' defaults (Documents, Pictures, Desktop...).
  return ['D:\\P R O'].filter((p) => fs.existsSync(p));
}

if (require.main === module) main();
module.exports = { action, status, server, PORT, TOKEN };
