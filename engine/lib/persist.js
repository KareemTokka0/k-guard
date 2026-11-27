'use strict';
// Persistence guard: remembers every way a program can start by itself (Run keys, Startup folders, scheduled
// tasks, services, installed apps) and checks each new entry. Malicious ones (a script in AppData, the incident's
// "Windows Updates Service", a fake Realtek/Wacom product with no such hardware) are removed at once, with a
// backup so they can be put back.
const fs = require('fs');
const path = require('path');
const { threats, lower, record, settings, state, saveState, bus, DATA_DIR, writeJson } = require('./core');
const { slow, urgent, arr } = require('./ps');

const SCRIPT_EXT = /\.(vbe|vbs|js|jse|wsf|hta|ps1|bat|cmd)\b/i;
const IOC_RUN = new Set(threats.incidentIOCs.runValueNames.map(lower));
const IOC_PRODUCTS = new Set(threats.incidentIOCs.productNames.map(lower));
const STARTUP = [
  path.join(process.env.APPDATA || '', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'),
  path.join(process.env.ProgramData || 'C:\\ProgramData', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'StartUp')
];
const USERISH = () => [process.env.LOCALAPPDATA, process.env.APPDATA, process.env.TEMP, 'C:\\Users\\Public', process.env.ProgramData].filter(Boolean).map(lower);

// The program a command line starts: "C:\x\y.exe" -a  |  wscript.exe "C:\a\b.vbe"  |  C:\x\y.exe /b
function targetOf(cmd) {
  const c = String(cmd || '').trim();
  const env = c.replace(/%([^%]+)%/g, (m, v) => process.env[v] || m);
  const quoted = [...env.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  const script = quoted.find((q) => SCRIPT_EXT.test(q)) || (env.match(/(\S+\.(vbe|vbs|js|jse|wsf|hta|ps1|bat|cmd))\b/i) || [])[1];
  if (script) return { file: script, script: true };
  if (quoted.length) return { file: quoted[0], script: false };
  const m = env.match(/^(.+?\.(exe|com|scr|dll|cpl))\b/i);
  return { file: m ? m[1] : env.split(/\s+/)[0], script: false };
}

// Programs of the K family and other known-good auto-starts, matched on the resolved target path.
const KNOWN_GOOD = [/\\programs\\k downloader\\k downloader\.exe$/i, /\\k guard\\bin\\node\.exe$/i];

async function classify(item) {
  let t = targetOf(item.command);
  if (/\.lnk$/i.test(t.file) && fs.existsSync(t.file)) {
    try { const l = await urgent.call('lnk', { path: t.file }, 10000); if (l && l.target) { item.lnkTarget = l.target; t = targetOf('"' + l.target + '" ' + (l.args || '')); if (!t.script && SCRIPT_EXT.test(l.args || '')) t = targetOf(l.args); } } catch { }
  }
  if (KNOWN_GOOD.some((r) => r.test(t.file || ''))) return { severity: 'info', reasons: ['برنامج من عيلة K'], target: t.file };
  const lf = lower(t.file);
  const reasons = [];
  let severity = 'info';
  const inUser = USERISH().some((u) => lf.startsWith(u));
  if (IOC_RUN.has(lower(item.name))) { reasons.push('نفس اسم أمر التشغيل التلقائي اللي لقيناه على جهاز الشغل بعد الاختراق ("Windows Updates Service")'); severity = 'critical'; }
  if (t.script && inUser) { reasons.push('بيشغّل سكربت مخفي من فولدرات البرامج (AppData أو Temp) كل ما الجهاز يفتح، ودي طريقة برامج التجسس'); severity = 'critical'; }
  if (/^(windows|microsoft|system|security|update|svchost|runtime|driver)/i.test(item.name || '') && inUser) { reasons.push(`الاسم "${item.name}" بيقلّد اسم من ويندوز، لكن البرنامج نفسه في فولدر عادي مش في ويندوز`); severity = sev(severity, 'danger'); }
  let sig = null;
  if (!t.script && t.file && fs.existsSync(t.file)) {
    try { sig = await urgent.call('sig', { path: t.file }, 10000); } catch { }
    if (sig && sig.status === 'HashMismatch') { reasons.push('توقيع البرنامج متلعب فيه'); severity = 'critical'; }
    else if (sig && sig.status !== 'Valid' && inUser) { reasons.push('برنامج مش موقّع في فولدر مخفي وبيشتغل لوحده مع الجهاز'); severity = sev(severity, 'warn'); }
  } else if (!t.script && t.file && inUser && !fs.existsSync(t.file)) {
    reasons.push('بيشاور على ملف مش موجود، وده ساعات بقايا برنامج خبيث اتمسح نصه');
    severity = sev(severity, 'warn');
  }
  if (!reasons.length) reasons.push(sig && sig.status === 'Valid' ? `برنامج موقّع من ${sig.signer}` : 'برنامج جديد بيشتغل مع الجهاز');
  return { severity, reasons, target: t.file, signature: sig && sig.status, signer: sig && sig.signer };
}
const RANK = { info: 0, warn: 1, danger: 2, critical: 3 };
const sev = (a, b) => (RANK[b] > RANK[a] ? b : a);

// ---------- snapshots ----------
async function snapRunKeys() {
  const out = {};
  for (const r of arr(await slow.call('runkeys'))) out[`run|${r.key}|${r.name}`] = { kind: 'run', key: r.key, name: r.name, command: r.value };
  for (const dir of STARTUP) {
    try { for (const f of fs.readdirSync(dir)) if (!/^desktop\.ini$/i.test(f)) out[`startup|${dir}|${f}`] = { kind: 'startup', dir, name: f, command: `"${path.join(dir, f)}"` }; } catch { }
  }
  return out;
}
async function snapTasks() {
  const out = {};
  for (const t of arr(await slow.call('tasks', {}, 60000))) out[`task|${t.path}`] = { kind: 'task', name: t.path, command: arr(t.actions).join(' ; '), author: t.author, state: t.state };
  return out;
}
async function snapServices() {
  const out = {};
  for (const s of arr(await slow.call('services', {}, 60000))) out[`svc|${s.name}`] = { kind: 'service', name: s.name, display: s.display, command: s.path, start: s.start };
  return out;
}
async function snapApps() {
  const out = {};
  for (const a of arr(await slow.call('apps'))) out[`app|${a.scope}|${a.key}`] = { kind: 'app', name: a.name, version: a.version, publisher: a.publisher, location: a.location, scope: a.scope, key: a.key };
  return out;
}

let devicesText = null;
async function hardwarePresent(re) {
  if (!devicesText) { try { devicesText = lower(arr(await slow.call('devices', {}, 60000)).join('\n')); } catch { devicesText = ''; } setTimeout(() => { devicesText = null; }, 10 * 60000).unref(); }
  return new RegExp(re, 'i').test(devicesText);
}

async function classifyApp(app) {
  const n = lower(app.name);
  const reasons = []; let severity = 'info';
  if (IOC_PRODUCTS.has(n)) { reasons.push('نفس اسم البرنامج المزيف اللي سطّبه برنامج سرقة الباسوردات على جهاز الشغل في أكتوبر'); severity = 'critical'; }
  for (const v of threats.fakeVendorProducts) {
    if (new RegExp(v.pattern, 'i').test(n) && !(await hardwarePresent(v.hardware))) {
      reasons.push(`اسمه بيقول إنه من ${v.label}، لكن الجهاز ده مفيهوش أي قطعة من ${v.label}. البرامج الخبيثة بتتنكر في أسماء شركات الهاردوير عشان محدش يشك فيها`);
      severity = sev(severity, 'danger');
    }
  }
  const loc = lower(app.location);
  if (loc && USERISH().some((u) => loc.startsWith(u)) && /(driver|utility|runtime|service|update|network|audio|ink|configuration)/i.test(n)) {
    reasons.push('برنامج "تعريفات" أو "خدمة" متسطب في فولدر المستخدم المخفي بدل Program Files، والتعريفات الحقيقية ما بتتسطبش كده');
    severity = sev(severity, 'danger');
  }
  return { severity, reasons };
}

// ---------- the loop ----------
let base = null; // key -> item
async function fullSnapshot() {
  const parts = await Promise.all([snapRunKeys(), snapTasks(), snapServices(), snapApps()]);
  return Object.assign({}, ...parts);
}

async function handleNew(key, item) {
  const c = item.kind === 'app' ? await classifyApp(item) : await classify(item);
  item.verdict = c;
  if (c.severity === 'info') { record('persistence', 'info', { action: 'new', kind: item.kind, name: item.name, command: item.command }); return; }
  let action = 'reported';
  if (c.severity === 'critical' && settings.removeMaliciousPersistence && settings.mode !== 'audit') {
    action = await neutralize(item).catch((e) => 'remove-failed: ' + e.message);
  }
  const ev = record('persistence', c.severity, { action, kind: item.kind, name: item.name, command: item.command, target: c.target, reasons: c.reasons });
  bus.emit('alert', { kind: 'persistence', event: ev, title: c.severity === 'critical' ? 'K Guard شال برنامج بيشتغل لوحده' : 'برنامج جديد بيشتغل لوحده مع الجهاز', body: `${item.name}: ${c.reasons[0]}` });
}

// Backs the entry up, then removes or disables it. Returns what was done.
async function neutralize(item) {
  const backup = path.join(DATA_DIR, 'persistence-backup');
  fs.mkdirSync(backup, { recursive: true });
  writeJson(path.join(backup, `${Date.now()}-${item.kind}.json`), item);
  if (item.kind === 'run') {
    if (/^HKLM/i.test(item.key)) return 'needs-admin';
    await urgent.call('removeRunValue', { key: item.key, name: item.name });
    return 'removed';
  }
  if (item.kind === 'startup') {
    const q = require('./quarantine');
    return (await q.put(path.join(item.dir, item.name), 'startup')) ? 'quarantined' : 'remove-failed';
  }
  if (item.kind === 'task') {
    try { await urgent.call('disableTask', { path: item.name }); return 'disabled'; } catch { return 'needs-admin'; }
  }
  return 'reported';
}

async function tick(full) {
  const now = full ? await fullSnapshot() : await snapRunKeys();
  if (!base) { base = now; state.persistenceBaseline = new Date().toISOString(); saveState(); return; }
  for (const [k, item] of Object.entries(now)) {
    if (!(k in base)) { base[k] = item; await handleNew(k, item); }
    else if (base[k].command !== item.command && item.kind !== 'app') { base[k] = item; await handleNew(k, item); }
  }
  if (full) for (const k of Object.keys(base)) if (!(k in now)) delete base[k];
}

let timers = [];
async function start() {
  base = null;
  await tick(true);
  record('engine', 'info', { message: 'persistence baseline taken', entries: Object.keys(base).length });
  // Run keys and Startup folders every 3 seconds (cheap); tasks, services and apps every 30 seconds.
  let busy = false;
  const guard = (fn) => async () => { if (busy) return; busy = true; try { await fn(); } catch (e) { record('engine', 'error', { message: 'persist: ' + e.message }); } busy = false; };
  timers.push(setInterval(guard(() => tick(false)), 3000));
  timers.push(setInterval(guard(() => tick(true)), 30000));
}
function stop() { timers.forEach(clearInterval); timers = []; }
const scanAll = async () => { const s = await fullSnapshot(); const out = []; for (const item of Object.values(s)) { const c = item.kind === 'app' ? await classifyApp(item) : await classify(item); if (c.severity !== 'info') out.push({ ...item, ...c }); } return out; };

module.exports = { start, stop, tick, classify, classifyApp, targetOf, scanAll, _base: () => base };
