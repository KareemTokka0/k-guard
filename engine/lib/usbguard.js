'use strict';
// USB guard: the moment a flash drive or memory card is plugged in, K Guard looks at its top folder for the
// "shortcut virus" family (hides your folders and puts look-alike .lnk files that run a script first), autorun
// files and scripts, then asks Defender to scan the whole drive. Nothing on the drive is opened or run.
// Cleaning (quarantine the worm files, show the hidden folders again) only happens when the user presses the button.
const path = require('path');

const SCRIPT = new Set(['.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.bat', '.cmd', '.ps1', '.scr', '.pif', '.com']);
const LAUNCHERS = /\\(cmd|wscript|cscript|rundll32|powershell|pwsh|mshta|regsvr32|conhost|explorer)\.exe$/i;
const WINDOWS_DIRS = new Set(['system volume information', '$recycle.bin', 'recycler', '.trashes', '.spotlight-v100', '.fseventsd']);
const lower = (s) => String(s || '').toLowerCase();

// Judge the top folder of a drive. items: [{ name, dir, hidden, system, size }], lnk: name -> { target, args }.
function judge(drive, items, lnk = {}) {
  const findings = []; const clean = { quarantine: [], unhide: [] };
  const root = drive.endsWith('\\') ? drive : drive + '\\';
  const hiddenDirs = items.filter((i) => i.dir && (i.hidden || i.system) && !WINDOWS_DIRS.has(lower(i.name)));
  const lnks = items.filter((i) => !i.dir && lower(path.extname(i.name)) === '.lnk');
  for (const i of items) {
    const ext = lower(path.extname(i.name)); const full = root + i.name;
    if (!i.dir && lower(i.name) === 'autorun.inf') {
      findings.push({ code: 'USB_AUTORUN', severity: 'danger', file: full, ar: 'ملف autorun.inf: طريقة قديمة بيستخدمها الفيروس عشان يشتغل لوحده أول ما الفلاشة تدخل' });
      clean.quarantine.push(full);
    } else if (!i.dir && SCRIPT.has(ext)) {
      findings.push({ code: 'USB_SCRIPT', severity: i.hidden ? 'critical' : 'danger', file: full, ar: `سكريبت (${i.name})${i.hidden ? ' متخبي' : ''} في أول الفلاشة. ده مكان فيروس الاختصارات المعتاد` });
      clean.quarantine.push(full);
    }
  }
  for (const l of lnks) {
    const full = root + l.name; const t = lnk[l.name] || {};
    const target = String(t.target || ''); const args = String(t.args || '');
    const base = lower(l.name.replace(/\.lnk$/i, ''));
    const twin = hiddenDirs.some((d) => lower(d.name) === base);
    const runsScript = LAUNCHERS.test(target) || SCRIPT.has(lower(path.extname(target))) || /\.(vbs|vbe|js|jse|wsf|bat|cmd|ps1)\b/i.test(args);
    if (runsScript || twin) {
      findings.push({ code: 'USB_SHORTCUT_WORM', severity: 'critical', file: full, ar: twin ? `اختصار (${l.name}) مكان فولدر حقيقي متخبي بنفس الاسم: ده فيروس الاختصارات. لو فتحته الفيروس هيشتغل الأول` : `اختصار (${l.name}) بيشغّل ${path.win32.basename(target) || 'سكريبت'} قبل ما يفتح أي حاجة: ده فيروس الاختصارات`, target, args: args.slice(0, 200) });
      clean.quarantine.push(full);
    }
  }
  // Hidden folders are only a finding when the drive also has worm signs (people hide folders on purpose too).
  if (findings.some((f) => f.code === 'USB_SHORTCUT_WORM' || f.code === 'USB_SCRIPT')) {
    for (const d of hiddenDirs) { clean.unhide.push(root + d.name); }
    if (hiddenDirs.length) findings.push({ code: 'USB_HIDDEN_DATA', severity: 'warn', ar: `${hiddenDirs.length} فولدر بتوعك اتخبوا (${hiddenDirs.slice(0, 3).map((d) => d.name).join('، ')}). التنضيف هيرجّعهم ظاهرين زي ما كانوا` });
  }
  const worst = findings.some((f) => f.severity === 'critical') ? 'critical' : findings.some((f) => f.severity === 'danger') ? 'danger' : findings.length ? 'warn' : 'ok';
  return { drive: root, findings, clean, verdict: worst };
}

function createUsbGuard({ worker, scanDrive, log, alert } = {}) {
  const known = new Map(); // drive -> serial
  let first = true; let timer = null; let running = false;
  const results = new Map(); // drive -> last result
  async function inspect(d, opts = {}) {
    const root = d.drive + '\\';
    const items = (await worker.call('dirattrs', { path: root }, 20000).catch(() => [])) || [];
    const list = (Array.isArray(items) ? items : [items]).filter((x) => x && x.name);
    const lnk = {};
    for (const i of list.filter((x) => !x.dir && /\.lnk$/i.test(x.name)).slice(0, 40)) { try { lnk[i.name] = await worker.call('lnk', { path: root + i.name }, 8000); } catch { } }
    const r = { ...judge(d.drive, list, lnk), label: d.label || '', size: Number(d.size) || 0, fs: d.fs || '', time: new Date().toISOString(), defender: 'pending' };
    results.set(d.drive, r);
    const sev = r.verdict === 'ok' ? 'info' : r.verdict;
    if (log) log('usb', sev, { action: 'inserted', drive: r.drive, label: r.label, findings: r.findings.length, reasons: r.findings.slice(0, 3).map((f) => ({ code: f.code, ar: f.ar })) });
    if (alert && (r.verdict === 'critical' || r.verdict === 'danger')) alert({ kind: 'usb', title: `الفلاشة ${r.label || r.drive} فيها فيروس`, body: (r.findings[0] || {}).ar + ' افتح K Guard ودوس "نضّف الفلاشة". ماتفتحش أي اختصار عليها.' });
    if (!scanDrive || (opts.quiet && r.verdict === 'ok')) r.defender = 'skipped';
    else {
      scanDrive(root).then((threats) => { r.defender = threats === null ? 'skipped' : threats.length ? 'threats' : 'clean'; r.threats = threats || []; }).catch(() => { r.defender = 'failed'; });
    }
    return r;
  }
  async function tick() {
    if (running) return; running = true;
    try {
      let list; try { list = await worker.call('removables', {}, 15000); } catch { return; }
      list = (Array.isArray(list) ? list : list ? [list] : []).filter((d) => d && /^[A-Z]:$/i.test(d.drive || '')); // an empty PowerShell array arrives as {}
      const now = new Set(list.map((d) => d.drive));
      for (const k of [...known.keys()]) if (!now.has(k)) { known.delete(k); results.delete(k); }
      for (const d of list) {
        if (known.get(d.drive) === d.serial) continue;
        known.set(d.drive, d.serial);
        // Drives already plugged in when K Guard starts are checked too, but quietly (no Defender scan storm at logon).
        await inspect(d, { quiet: first }).catch(() => {});
      }
      first = false;
    } finally { running = false; }
  }
  return {
    tick, judge, results: () => [...results.values()],
    get: (drive) => results.get(String(drive || '').replace(/\\$/, '')),
    recheck: async (drive) => { const d = String(drive || '').replace(/\\$/, ''); known.delete(d); await tick(); return results.get(d); },
    start(ms = 4000) { if (!timer) { timer = setInterval(() => tick().catch(() => {}), ms); tick().catch(() => {}); } },
    stop() { if (timer) clearInterval(timer); timer = null; }
  };
}

module.exports = { createUsbGuard, judge, SCRIPT };
