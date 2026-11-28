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
const ago = (m) => new Date(Date.now() - m * 60000).toISOString();
const FINDINGS = { none: [], some: [
  { id: 'vuln-winrar', severity: 'danger', title: 'WinRAR نسخة 7.1.0 فيها ثغرة', detail: 'ثغرة CVE-2025-8088 بتخلي ملف rar يحط برنامج في فولدر التشغيل التلقائي، ومستغلة فعلًا في هجمات.', fix: { by: 'user', ar: 'حدّث WinRAR من صفحة الحماية' } },
  { id: 'chrome-pw', severity: 'warn', title: '132 باسورد محفوظين في كروم', detail: 'برامج السرقة بتسحبهم في ثواني.', fix: { by: 'user', ar: 'انقلهم لـ K Vault' } },
  { id: 'cracked-kept', severity: 'info', title: '5 ألعاب مكركة إنت قررت تسيبها', detail: 'K Guard بيراقبها كل مرة تشتغل.' }] };
const fakeStatus = { version: '0.3.0-preview', started: new Date().toISOString(), mode: 'strict', procMode: 'trace', alerts: 3, trusted: 0, systemService: { alive: true }, hardened: true, lastScan: { time: ago(40), score: 84, findings: FINDINGS[process.env.KG_PREVIEW_FINDINGS || 'some'] || [] }, quarantine: [{ id: 'q1', name: 'Setup.exe', original: 'C:\\Users\\demo\\Downloads\\GTA-Crack\\Setup.exe', reason: 'archive:CRACK_SETUP', time: ago(3000) }], watching: ['C:\\Users\\demo\\Downloads', 'C:\\Users\\demo\\Desktop'], protectFolders: ['D:\\P R O'], gameMode: { active: false, auto: true, detected: false, app: null, since: null, manualUntil: null, held: 0 }, scan: null, usb: [] };
const EVENTS = [
  { time: ago(2), type: 'usb', severity: 'critical', action: 'inserted', drive: 'E:\\', label: 'KINGSTON', findings: 3, reasons: [{ ar: 'اختصار (Work.lnk) مكان فولدر حقيقي متخبي بنفس الاسم: ده فيروس الاختصارات' }] },
  { time: ago(15), type: 'network', severity: 'critical', action: 'kill+block', process: 'C:\\Users\\demo\\AppData\\Roaming\\x\\stealer.exe', reasons: [{ ar: 'البرنامج ده (stealer.exe) حاول يبعت بيانات لبوت تليجرام' }] },
  { time: ago(55), type: 'download', severity: 'info', action: 'checked', name: 'fonts.zip', file: 'C:\\Users\\demo\\Downloads\\fonts.zip' },
  { time: ago(120), type: 'scan', severity: 'info', action: 'defender-done', scan: 'quick', status: 'done', threats: 0, minutes: 7 },
  { time: ago(300), type: 'credential', severity: 'critical', action: 'killed', process: 'C:\\Users\\demo\\AppData\\Local\\Temp\\a\\loader.exe', reasons: [{ ar: 'برنامج غير المتصفح (loader.exe) حاول يقرا ملف الباسوردات بتاع المتصفح' }] },
  { time: ago(600), type: 'engine', severity: 'info', message: 'game mode off', minutes: 95 }
];
const USB = [{ drive: 'E:\\', label: 'KINGSTON', size: 31914983424, fs: 'FAT32', verdict: 'critical', defender: 'clean', threats: [], findings: [
  { code: 'USB_SHORTCUT_WORM', severity: 'critical', ar: 'اختصار (Work.lnk) مكان فولدر حقيقي متخبي بنفس الاسم: ده فيروس الاختصارات. لو فتحته الفيروس هيشتغل الأول' },
  { code: 'USB_SCRIPT', severity: 'critical', ar: 'سكريبت (x.vbs) متخبي في أول الفلاشة. ده مكان فيروس الاختصارات المعتاد' },
  { code: 'USB_HIDDEN_DATA', severity: 'warn', ar: '1 فولدر بتوعك اتخبوا (Work). التنضيف هيرجّعهم ظاهرين زي ما كانوا' }], clean: { quarantine: [], unhide: [] } }];
const prevSettings = { notifyLevel: 'all', scheduledScan: 'weekly', scanHour: 14, mode: 'strict', decisionTimeout: 120, allowDelay: 8, quarantineCritical: true, removeMaliciousPersistence: true, gameModeAuto: true, usbDefenderScan: true, updatesAuto: true, updIgnore: [], watchDownloads: ['C:\\Users\\demo\\Downloads', 'C:\\Users\\demo\\Desktop'], extraScanFolders: [], protectFolders: ['D:\\P R O'], keptCracked: ['D:\\temp\\New folder0\\New folder'] };
let scanSim = null;
const scanView = () => scanSim && { ...scanSim, seconds: Math.round((Date.now() - scanSim.t0) / 1000) };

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
    case 'settings-get': return prevSettings;
    case 'settings-set': Object.assign(prevSettings, a); return prevSettings;
    case 'pick': return { path: null };
    case 'export-events': return { events: EVENTS, exported: new Date().toISOString() };
    case 'exceptions': return { list: [{ id: 'e1', kind: 'net', path: 'C:\\Tools\\OBS\\obs64.exe', time: ago(900), note: 'unblock' }, { id: 'e2', kind: 'process', path: 'D:\\temp\\New folder0\\New folder\\PES2021\\PES2021.exe', time: ago(4000) }], kinds: {}, defender: { time: ago(5), asr: [], cfa: ['D:\\Games\\PES\\PES2021.exe'], folders: ['D:\\P R O'], exclusions: [] }, blocked, extensions: [{ id: 'adkaolfbgkflhejnjogonamedejblifh', time: ago(60) }] };
    case 'exception-add': case 'exception-remove': case 'defender-allow-remove': case 'protect-folder-add': case 'protect-folder-remove': return { ok: false, declined: true };
    case 'apps-list': return [{ key: 'k1', name: 'WinRAR 7.01 (64-bit)', publisher: 'win.rar GmbH', version: '7.01.0', size: 9216, installDate: '2025-03-02', uninstallString: 'C:\\Program Files\\WinRAR\\uninstall.exe' }, { key: 'k2', name: 'Avast Secure Browser', publisher: 'Avast', version: '120.0', size: 512000, uninstallString: 'x' }, { key: 'k3', name: 'Microsoft Visual C++ 2015-2022 Redistributable (x64)', publisher: 'Microsoft Corporation', version: '14.51', protected: true }];
    case 'app-uninstall': await new Promise((r) => setTimeout(r, 2500)); return { vendor: { ok: true, code: 0 }, leftovers: [{ kind: 'folder', path: 'C:\\Program Files\\Avast Software\\Browser', size: 52428800, confidence: 'high', why: 'فولدر التسطيب' }, { kind: 'regkey', path: 'HKCU\\Software\\AVAST Software\\Browser', confidence: 'high', why: 'إعدادات البرنامج' }, { kind: 'task', path: '\\AvastUpdateTaskMachineUA', confidence: 'high', why: 'مهمة تحديث بتشغّل exe من فولدر البرنامج' }, { kind: 'folder', path: 'C:\\Users\\demo\\AppData\\Local\\AVAST Software', confidence: 'medium', why: 'اسمه زي اسم الشركة' }] };
    case 'app-clean': return { ok: false, declined: true };
    case 'uninstall-backups': return [];
    case 'browser-status': { const b = require(path.join(LIB, 'browsers')); const ext = b.listExtensions(); return { shield: false, lockdown: false, extensions: ext.filter((x) => x.id !== b.UBOL_CHROME), shortcuts: [], time: new Date().toISOString() }; }
    case 'browser-shield': case 'trust-extension': return { ok: false, declined: true }; // the preview never changes policies
    case 'stats': return { stops: 4, checks: 37, downloads: 37, usb: 2, scans: 5, network: 1, days: Array.from({ length: 7 }, (_, i) => ({ date: new Date(Date.now() - (6 - i) * 86400000).toISOString().slice(0, 10), checks: [3, 8, 2, 6, 9, 4, 5][i], stops: [0, 1, 0, 0, 2, 0, 1][i] })) };
    case 'mp-info': return { sigAge: 0, quickAge: 0, fullAge: 22, rtp: true };
    case 'mp-scan': scanSim = { type: a.type, path: a.type === 'custom' ? a.path : null, t0: Date.now(), status: 'running', threats: [] }; fakeStatus.scan = { type: a.type }; setTimeout(() => { fakeStatus.scan = null; scanSim.ended = new Date().toISOString(); scanSim.status = 'done'; }, 12000); return { started: true, queued: [] };
    case 'mp-status': { const v = scanView(); return v && v.status === 'running' ? { running: v, queued: [], last: null } : { running: null, queued: [], last: v ? { ...v, ended: v.ended } : null }; }
    case 'usb-list': return USB;
    case 'usb-clean': USB[0].verdict = 'ok'; USB[0].findings = []; return { ok: true, quarantined: ['Work.lnk', 'x.vbs'], unhidden: ['E:\\Work'] };
    case 'game-mode': fakeStatus.gameMode = { ...fakeStatus.gameMode, active: !!Number(a.minutes), manualUntil: Number(a.minutes) ? Date.now() + a.minutes * 60000 : null }; return fakeStatus.gameMode;
    case 'game-auto': fakeStatus.gameMode.auto = !!a.on; return fakeStatus.gameMode;
    default: return { ok: true };
  }
}

http.createServer(async (req, res) => {
  const send = (c, b, t = 'application/json; charset=utf-8') => { res.writeHead(c, { 'Content-Type': t, 'Cache-Control': 'no-store' }); res.end(typeof b === 'string' || Buffer.isBuffer(b) ? b : JSON.stringify(b)); };
  const url = new URL(req.url, 'http://127.0.0.1');
  if (url.pathname.startsWith('/api/')) {
    try {
      if (url.pathname === '/api/status') return send(200, fakeStatus);
      if (url.pathname === '/api/events') return send(200, EVENTS);
      let body = ''; for await (const c of req) body += c;
      const { name, args } = JSON.parse(body || '{}');
      return send(200, await action(name, args));
    } catch (e) { return send(500, { error: e.message }); }
  }
  const file = path.normalize(path.join(UI, url.pathname === '/' ? 'index.html' : url.pathname));
  if (!file.startsWith(UI)) return send(403, 'no', 'text/plain');
  fs.readFile(file, (err, d) => err ? send(404, 'nf', 'text/plain') : send(200, d, { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.ttf': 'font/ttf', '.txt': 'text/plain; charset=utf-8' }[path.extname(file)] || 'application/octet-stream'));
}).listen(PORT, '127.0.0.1', () => console.log(`preview on http://127.0.0.1:${PORT}/#t=preview  data ${process.env.KG_DATA}`));
