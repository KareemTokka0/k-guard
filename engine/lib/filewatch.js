'use strict';
// File guard:
//  - Downloads and Desktop: every new archive or program is inspected the moment the download finishes; a
//    critical one is quarantined before it can be opened, a dangerous one gets a warning.
//  - AppData (Local and Roaming): new programs and payloads in the places loaders hide (a relocated MSBuild.exe,
//    a build.cmd next to a project file, a huge encrypted .resx, a .vbe/.js script).
const fs = require('fs');
const path = require('path');
const { threats, lower, record, settings, bus, sampleEntropy } = require('./core');
const { analyzeArchive, isArchive } = require('./archive');
const { readZone, sourceRisk } = require('./reputation');
const { urgent } = require('./ps');
const quarantine = require('./quarantine');
const decide = require('./decide');
const exceptions = require('./exceptions');

const EXEC = new Set(threats.executableExtensions);
const TEMP_DL = /\.(crdownload|part|partial|download|tmp|opdownload)$/i;
const MB = 1024 * 1024;

// Folders in AppData that churn constantly and never hold a loader worth flagging here.
const NOISY = [
  /\\(google|microsoft|mozilla|bravesoftware|opera software)\\.*\\(cache|code cache|gpucache|service worker|indexeddb|blob_storage|crashpad|shadercache|grshadercache|dawncache)\\/i,
  /\\microsoft\\windows\\(inetcache|webcache|explorer|notifications|history|caches|actioncenter)/i,
  /\\packages\\/i, /\\claude-data\\/i, /\\claude\\/i, /\\anthropic\\/i, /\\npm-cache\\/i, /\\pip\\cache\\/i,
  /\\k guard\\/i, /\\k downloader\\/i, /\\temp\\/i, /\\crashdumps\\/i, /\\d3dscache\\/i, /\\nvidia\\/i,
  /\\microsoft\\edge\\/i, /\\microsoft\\onedrive\\/i, /\\discord\\/i, /\\slack\\/i, /\\code\\(cache|cacheddata|logs)/i,
  /\\adobe\\.*\\(cache|logs)/i, /\\programs\\python\\/i, /\\pnpm\\/i, /\\yarn\\/i, /\\.cache\\/i
];
const LOADER_NAMES = /^(msbuild|installutil|regasm|regsvcs|aspnet_compiler|addinprocess|csc|vbc|jsc|cmstp|mshta|wscript|cscript|rundll32|regsvr32)\.exe$/i;

const pending = new Map();
function settle(file, fn, delay = 1500) {
  // Wait until the file stops growing (the browser has finished writing it).
  clearTimeout(pending.get(file));
  pending.set(file, setTimeout(async () => {
    pending.delete(file);
    let a, b;
    try { a = fs.statSync(file).size; await new Promise((r) => setTimeout(r, 700)); b = fs.statSync(file).size; } catch { return; }
    if (a !== b) return settle(file, fn, delay);
    fn(file).catch((e) => record('engine', 'error', { message: 'filewatch: ' + e.message, file }));
  }, delay));
}

// ---------- downloads ----------
const seenDownloads = new Map();
const KD_PARTIAL_DIR = /\\\.kd-partial\\|\\k downloader\\(files|tmp)\\/i;
// Only a file that is really still downloading is skipped: aria2 keeps "<name>.aria2" beside it, yt-dlp writes
// ".part" pieces. Anything else in such a folder (malware hiding in a ".kd-partial" folder) is inspected as usual.
const KD_PARTIAL = { test: (f) => KD_PARTIAL_DIR.test(f) && (/\.(part|ytdl|aria2|temp)$|\.part-frag\d+/i.test(f) || fs.existsSync(f + '.aria2')) };
async function onDownload(file) {
  const name = path.basename(file);
  if (TEMP_DL.test(name)) return;
  // K Downloader writes unfinished downloads into a hidden .kd-partial folder (and, in older versions, its cache):
  // a half-written archive is not inspected; the finished file is, the moment it is moved into place.
  if (KD_PARTIAL.test(file)) return;
  if (await exceptions.check('file', file)) return; // the user made an exception (UAC)
  let st; try { st = fs.statSync(file); } catch { return; }
  if (!st.isFile()) return;
  const key = file + '|' + st.size + '|' + st.mtimeMs;
  if (seenDownloads.has(key)) return;
  seenDownloads.set(key, Date.now());
  if (seenDownloads.size > 500) seenDownloads.delete(seenDownloads.keys().next().value);

  if (isArchive(name)) return inspectArchive(file);
  if (EXEC.has(lower(path.extname(name)))) return inspectProgram(file);
}

// Quarantine, unless the user made an exception for this file (admin-only list): then it is only logged.
async function qput(file, reason) {
  let sha = null;
  if (exceptions.list().some((x) => x.kind === 'file' && x.sha256)) { try { sha = await require('./core').sha256File(file); } catch { } }
  if (exceptions.has('file', { path: file, sha256: sha })) { record('download', 'info', { action: 'excepted', file, reason }); return null; }
  return quarantine.put(file, reason);
}

async function inspectArchive(file) {
  const r = await analyzeArchive(file, { checkSignatures: true, worker: urgent });
  const brief = { file, name: r.name, verdict: r.verdict, score: r.score, entries: r.entries, source: r.source, signals: r.signals.map((s) => ({ code: s.code, weight: s.weight, ar: s.ar, detail: s.detail })) };
  if (r.verdict === 'clean' || r.verdict === 'info') { record('download', 'info', { action: 'checked', ...brief }); return r; }
  if (r.verdict === 'critical' && settings.quarantineCritical && settings.mode !== 'audit') {
    const q = await qput(file, 'archive:' + r.signals.map((s) => s.code).join(','));
    const ev = record('download', 'critical', { action: q ? 'quarantined' : 'quarantine-failed', quarantineId: q && q.id, ...brief });
    bus.emit('alert', { kind: 'download', event: ev, title: 'K Guard عزل ملف خطير', body: `${r.name}: ${topReason(r)}` });
    showInfo({
      title: 'K Guard عزل ملف قبل ما تفتحه', name: r.name, file, severity: 'critical',
      reasons: r.signals.filter((s) => s.weight > 0).sort((a, b) => b.weight - a.weight).slice(0, 4),
      advice: 'الملف اتنقل للعزل ومش هيقدر يأذي الجهاز. لو محتاج البرنامج ده فعلًا، نزّله من الموقع الرسمي للشركة. لو متأكد إن الملف سليم، تقدر ترجّعه من لوحة K Guard بموافقة مدير الجهاز.',
      noAllow: true, blockLabel: 'تمام'
    });
    return r;
  }
  const ev = record('download', r.verdict, { action: 'warned', ...brief });
  bus.emit('alert', { kind: 'download', event: ev, title: r.verdict === 'danger' ? 'ملف خطير في التنزيلات' : 'خلي بالك من الملف ده', body: `${r.name}: ${topReason(r)}` });
  return r;
}
const topReason = (r) => (r.signals.filter((s) => s.weight > 0).sort((a, b) => b.weight - a.weight)[0] || {}).ar || '';

async function inspectProgram(file) {
  const zone = readZone(file);
  const src = sourceRisk(zone);
  let sig = null; try { sig = await urgent.call('sig', { path: file }, 15000); } catch { }
  const reasons = [];
  if (src) reasons.push({ code: src.code, weight: src.weight, ar: src.ar });
  if (sig && sig.status === 'HashMismatch') reasons.push({ code: 'TAMPERED_SIGNATURE', weight: 6, ar: 'توقيع البرنامج متلعب فيه: حد عدّل برنامج أصلي وحط فيه حاجة' });
  if (/\.(pdf|docx?|xlsx?|jpe?g|png|mp4|txt)\s*\.(exe|scr|com|pif|bat|cmd|vbs|js|hta|lnk)$/i.test(path.basename(file))) reasons.push({ code: 'DOUBLE_EXTENSION', weight: 5, ar: 'ملف متنكر: شكله مستند أو صورة لكنه في الحقيقة برنامج' });
  if (/\.(vbs|vbe|js|jse|hta|wsf|lnk|scr|pif)$/i.test(file) && zone.hasMotw) reasons.push({ code: 'SCRIPT_DOWNLOAD', weight: 3, ar: 'سكربت أو اختصار نازل من النت، والنوع ده نادرًا ما يكون سليم' });
  const score = reasons.reduce((a, b) => a + b.weight, 0) + (sig && sig.status !== 'Valid' && src ? 2 : 0);
  const verdict = score >= 9 ? 'critical' : score >= 5 ? 'danger' : score >= 3 ? 'warn' : 'info';
  const brief = { file, name: path.basename(file), verdict, score, source: zone, signature: sig && sig.status, signer: sig && sig.signer, signals: reasons };
  if (verdict === 'info') { record('download', 'info', { action: 'checked', ...brief }); return brief; }
  if (verdict === 'critical' && settings.mode !== 'audit') {
    const q = await qput(file, 'program:' + reasons.map((s) => s.code).join(','));
    const ev = record('download', 'critical', { action: q ? 'quarantined' : 'quarantine-failed', quarantineId: q && q.id, ...brief });
    bus.emit('alert', { kind: 'download', event: ev, title: 'K Guard عزل برنامج خطير', body: `${brief.name}: ${reasons[0].ar}` });
    return brief;
  }
  const ev = record('download', verdict, { action: 'warned', ...brief });
  bus.emit('alert', { kind: 'download', event: ev, title: 'برنامج خطير في التنزيلات', body: `${brief.name}: ${reasons[0].ar}` });
  return brief;
}

function showInfo(alert) { decide.ask(alert).catch(() => {}); }

// ---------- AppData ----------
async function onAppData(file) {
  if (KD_PARTIAL.test(file)) return;
  const lf = lower(file);
  if (NOISY.some((r) => r.test(lf))) return;
  if (await exceptions.check('file', file)) return;
  let st; try { st = fs.statSync(file); } catch { return; }
  if (!st.isFile()) return;
  const name = path.basename(file);
  const dir = path.dirname(file);
  const ext = lower(path.extname(name));
  const reasons = [];
  let severity = null;

  if (LOADER_NAMES.test(name)) {
    let sig = null; try { sig = await urgent.call('sig', { path: file }, 15000); } catch { }
    reasons.push({ code: 'SYSTEM_TOOL_COPY', ar: `نسخة من أداة ويندوز (${name}) في فولدر مخفي. البرامج الخبيثة بتنسخ الأدوات دي عشان تشتغل من وراها، وده بالظبط اللي حصل مع MSBuild على جهاز الشغل` });
    if (sig && sig.status === 'HashMismatch') { reasons.push({ code: 'TAMPERED_SIGNATURE', ar: 'والنسخة دي توقيعها متلعب فيه' }); severity = 'critical'; }
    // An intact Microsoft-signed copy can be a developer tool's cache: report it, don't quarantine it.
    else severity = sig && sig.status === 'Valid' ? 'warn' : 'critical';
  } else if (/\.(vbe|jse|wsf|hta)$/.test(ext) || (/\.(vbs|js)$/.test(ext) && /\\appdata\\roaming\\[^\\]+$/i.test(lf))) {
    reasons.push({ code: 'HIDDEN_SCRIPT', ar: 'سكربت جديد اتحط في فولدر مخفي، وده المكان اللي برامج التجسس بتحط فيه أوامر التشغيل التلقائي' });
    severity = /\.(vbe|jse)$/.test(ext) ? 'critical' : 'danger';
  } else if (/\.(resx|dat|bin|pak)$/.test(ext) && st.size > 10 * MB) {
    const siblings = safeList(dir).map(lower);
    if (siblings.some((s) => /\.(csproj|vbproj|proj|targets|cmd|bat)$/.test(s))) {
      let ent = 0; try { ent = sampleEntropy(file); } catch { }
      if (ent > 7.2 || st.size > 15 * MB) {
        reasons.push({ code: 'PACKED_PAYLOAD', ar: `ملف بيانات ضخم (${Math.round(st.size / MB)} ميجا) ومتشفر جنب ملف أوامر أو مشروع، ودي نفس تركيبة برنامج السرقة اللي لقيناه (Resources.resx مع build.cmd)` });
        severity = 'critical';
      }
    }
  } else if (ext === '.cmd' || ext === '.bat') {
    const siblings = safeList(dir).map(lower);
    if (siblings.some((s) => LOADER_NAMES.test(s) || /\.(csproj|proj)$/.test(s))) {
      reasons.push({ code: 'LOADER_KIT', ar: 'ملف أوامر جنب نسخة من أداة نظام أو ملف مشروع في فولدر مخفي، وده شكل "عدّة" برنامج التحميل الخبيث' });
      severity = 'critical';
    }
  }
  if (!severity) return;
  let action = 'reported';
  if (severity === 'critical' && settings.mode !== 'audit' && settings.quarantineCritical) {
    const q = await qput(file, 'appdata:' + reasons.map((r) => r.code).join(','));
    action = q ? 'quarantined' : 'quarantine-failed';
  }
  const ev = record('file', severity, { action, file, folder: dir, size: st.size, reasons });
  bus.emit('alert', { kind: 'file', event: ev, title: severity === 'critical' ? 'K Guard عزل ملف خبيث' : 'ملف مشبوه في فولدر مخفي', body: `${name}: ${reasons[0].ar}` });
}
const safeList = (d) => { try { return fs.readdirSync(d); } catch { return []; } };

// ---------- watchers ----------
const watchers = [];
function watchTree(dir, handler, recursive) {
  try {
    const w = fs.watch(dir, { recursive, persistent: true }, (evt, rel) => {
      if (!rel) return;
      const full = path.join(dir, rel.toString());
      settle(full, handler);
    });
    w.on('error', (e) => record('engine', 'warn', { message: 'watch error', dir, error: e.message }));
    watchers.push(w);
    return true;
  } catch (e) { record('engine', 'warn', { message: 'cannot watch', dir, error: e.message }); return false; }
}

function start() {
  for (const d of settings.watchDownloads) if (fs.existsSync(d)) watchTree(d, onDownload, true);
  for (const d of [process.env.LOCALAPPDATA, process.env.APPDATA, process.env.ProgramData && path.join(process.env.ProgramData)].filter(Boolean)) {
    if (fs.existsSync(d)) watchTree(d, onAppData, true);
  }
  record('engine', 'info', { message: 'file guard watching', folders: watchers.length });
}
function stop() { while (watchers.length) watchers.pop().close(); for (const t of pending.values()) clearTimeout(t); pending.clear(); }

module.exports = { start, stop, onDownload, onAppData, inspectArchive, inspectProgram };
