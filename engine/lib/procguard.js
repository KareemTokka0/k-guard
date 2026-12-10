'use strict';
// Process guard: sees every new process (engine/ps/watch-proc.ps1), keeps its family tree, and acts:
//  - ask:  freeze a program started from inside an archive or a risky download, then ask the user;
//  - kill: end the whole tree at once for chains no legitimate program makes (tampered or relocated MSBuild,
//          headless consoles, scripts running from AppData, LOLBins started by a program that came from an archive).
const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');
const { threats, lower, regexList, record, settings, state, saveState, bus } = require('./core');
const { urgent, arr, PS, psArgs } = require('./ps');
const { readZone, sourceRisk } = require('./reputation');
const decide = require('./decide');
const quarantine = require('./quarantine');
const sandbox = require('./sandbox');
const cracked = require('./cracked');
const exceptions = require('./exceptions');
const kdTrust = require('./kfamily').createTrust({ readVersion: (p) => urgent.call('version', { path: p }, 8000) });

const ARCHIVE_TEMP = regexList(threats.archiveTempPathPatterns);
const LOLBINS = new Set(threats.lolbins);
const DOTNET_HOME = threats.dotnetToolsHome.map(lower);
const HOME = lower(process.env.USERPROFILE || '');
const LOCAL = lower(process.env.LOCALAPPDATA || '');
const ROAMING = lower(process.env.APPDATA || '');
const TEMP = lower(process.env.TEMP || '');
const DOWNLOAD_DIRS = () => settings.watchDownloads.map(lower);
const ownPids = new Set([process.pid]);

const procs = new Map(); // pid -> { pid, ppid, name, path, cmdline, created, taint, chain[] }
const MAX = 4000;

function inUserSpace(p) { const l = lower(p); return !!l && (l.startsWith(LOCAL) || l.startsWith(ROAMING) || l.startsWith(TEMP) || l.startsWith(HOME + '\\downloads') || l.startsWith(HOME + '\\desktop') || l.startsWith('c:\\users\\public') || l.startsWith('c:\\programdata')); }
const isArchiveTemp = (p) => !!p && ARCHIVE_TEMP.some((r) => r.test(lower(p)));
const inDownloads = (p) => !!p && DOWNLOAD_DIRS().some((d) => lower(p).startsWith(d + '\\'));
const base = (n) => lower(path.basename(n || ''));
const trustedHash = (h) => state.trusted.some((t) => t.sha256 === h);

function lineage(pid, depth = 8) {
  const out = []; let cur = procs.get(pid); const seen = new Set();
  while (cur && depth-- > 0 && !seen.has(cur.pid)) { out.push(cur); seen.add(cur.pid); cur = procs.get(cur.ppid); }
  return out;
}
function taintedAncestor(p) { return lineage(p.ppid).find((a) => a.taint); }
const BROWSERS = ['chrome.exe', 'msedge.exe', 'brave.exe'];

// --user-data-dir pointing at a new profile in TEMP. A copy of the real profile (what a stealer would drive) has
// cookie or password files older than the launch: those keep the full rule.
function throwawayProfile(cmdline) {
  const m = String(cmdline || '').match(/--user-data-dir=(?:"([^"]+)"|(\S+))/i);
  const dir = m && (m[1] || m[2]);
  if (!dir || !TEMP || !lower(path.resolve(dir)).startsWith(TEMP + '\\')) return false;
  for (const rel of ['Default\\Network\\Cookies', 'Default\\Cookies', 'Default\\Login Data', 'Local State']) {
    try { const st = fs.statSync(path.join(dir, rel)); if (st.mtimeMs < Date.now() - 2 * 60000) return false; } catch { } // a copy keeps the original's time
  }
  return true;
}

// A process-table entry can be stale: the program ended and Windows gave its id to a new one whose start we did not
// see. Before acting on an ancestor, check each id still belongs to the same program; replace stale ones.
async function refreshLineage(p) {
  let cur = p; let changed = false;
  for (let d = 0; d < 8; d++) {
    const anc = procs.get(cur.ppid); if (!anc || anc.pid === cur.pid) break;
    let live = null; try { live = await urgent.call('proc', { pid: anc.pid }, 5000); } catch { break; }
    if (!live) { if (anc.taint) break; cur = anc; continue; } // ended: nothing to compare with
    const otherPath = live.path && anc.path && lower(live.path) !== lower(anc.path);
    const otherTime = live.created && anc.created && Math.abs(Date.parse(live.created) - Date.parse(anc.created)) > 3000;
    if (otherPath || otherTime) {
      record('engine', 'info', { message: 'procguard: stale parent entry replaced', pid: anc.pid, was: anc.path, now: live.path });
      procs.set(anc.pid, { pid: live.pid, ppid: live.ppid, name: live.name, path: live.path, cmdline: live.cmdline, created: live.created });
      changed = true; break;
    }
    if (anc.taint) break;
    cur = anc;
  }
  return changed;
}

// Who started it, for the alert: the nearest ancestor that is not the browser itself, and the script it runs.
async function launcherOf(p) {
  let cur = p;
  for (let d = 0; d < 6; d++) {
    let par = procs.get(cur.ppid);
    if (!par || !par.path) { try { const info = await urgent.call('proc', { pid: cur.ppid }, 4000); if (info) par = { ...(par || {}), ...info }; } catch { } }
    if (!par || !(par.name || par.path)) return null;
    const n = base(par.name || par.path);
    if (!BROWSERS.includes(n) && n !== 'conhost.exe') {
      const sm = String(par.cmdline || '').match(/([^\s"\\/]+\.(?:js|mjs|cjs|ts|py|ps1|bat|cmd|vbs))\b/i);
      return { name: par.name || path.basename(par.path), path: par.path || null, script: sm ? sm[1] : null };
    }
    cur = par;
  }
  return null;
}
const launcherText = (l) => l && `اللي شغّله: ${l.name}${l.script ? ` (بيشغّل ${l.script})` : ''}${l.path ? ` من ${path.dirname(l.path)}` : ''}`;

// Everything that makes a process suspicious, with Arabic explanations for the alert window.
function assess(p) {
  const name = base(p.name || p.path);
  const lp = lower(p.path);
  const cmd = lower(p.cmdline);
  const reasons = [];
  let action = null; // 'ask' | 'kill'
  const tainted = taintedAncestor(p);

  if (isArchiveTemp(p.path)) {
    reasons.push({ code: 'ARCHIVE_EXEC', ar: 'البرنامج ده بيشتغل من جوه ملف مضغوط (zip أو rar أو 7z) من غير ما يتسطّب، ودي بالظبط الطريقة اللي اتسرقت بيها باسورداتك في أكتوبر' });
    action = 'ask';
  } else if (inDownloads(p.path) && /\.(exe|scr|com|pif)$/i.test(lp)) {
    const z = readZone(p.path);
    const src = sourceRisk(z);
    if (src) { reasons.push({ code: src.code, ar: src.ar }); action = 'ask'; }
    else if (z.hasMotw && z.zone >= 3) { reasons.push({ code: 'DOWNLOADED_EXEC', ar: `برنامج نازل من النت${z.hostUrl ? ' (' + safeHost(z.hostUrl) + ')' : ''} وبيشتغل من فولدر التنزيلات` }); action = 'check'; }
  }

  // Cracked games and programs, wherever they were unpacked (on this PC they ran from D:\temp\...).
  if (lp && !/^c:\\windows\\|^c:\\program files\\windowsapps\\/.test(lp) && !isDevTool(p) && /\.(exe|scr|com)$/.test(lp)) {
    const cs = cracked.programSignalsCached(p.path);
    if (cs.some((s) => s.code === 'DISABLE_AV_TOOL')) {
      reasons.push(...cs.filter((s) => s.code === 'DISABLE_AV_TOOL'));
      action = 'kill';
    } else if (cs.reduce((a, s) => a + s.weight, 0) >= 3) {
      reasons.push(...cs.slice(0, 3), { code: 'CRACKED_PROGRAM', ar: 'ده برنامج أو لعبة مكركة. الكراكات هي أكبر باب لبرامج سرقة الباسوردات، والنسخة الملغمة بتشتغل عادي وفي نفس الوقت بتسرق في الخلفية' });
      action = action || 'ask';
    }
  }
  if (name === 'msbuild.exe' && lp && !DOTNET_HOME.some((h) => lp.startsWith(h))) {
    reasons.push({ code: 'MSBUILD_RELOCATED', ar: 'نسخة من MSBuild (أداة مايكروسوفت للمبرمجين) شغالة من برّه مكانها الطبيعي. ده بالظبط اللي برنامج سرقة الباسوردات عمله على جهازك' });
    action = 'kill';
  }
  // K Guard's own agent, and Explorer's "افحص بـ K Guard" (scan-path.js with one path), are started exactly this way
  // from Program Files (admin-only), so those are allowed.
  const ownAgent = /--headless\s+"?c:\\program files\\k guard\\bin\\node\.exe"?\s+"?c:\\program files\\k guard\\engine\\(agent\.js"?(\s+--open)?|scan-path\.js"?\s+"[^"\r\n]*"?)\s*$/.test(cmd);
  // Pseudo-consoles (ConPTY: VS Code, Cursor, JetBrains, Windows Terminal, OpenSSH) start
  // "conhost.exe --headless --width N --height N --signal 0x.. --server 0x.." with handles and no command. The loader
  // trick passes a command after --headless instead ("conhost --headless cmd /c ...").
  const afterHost = cmd.replace(/^.*?conhost\.exe"?/i, '');
  const conpty = /--server\s+0x[0-9a-f]+/i.test(afterHost) && !/\.(exe|cmd|bat|ps1|vbs|vbe|js|jse|hta|dll)\b/i.test(afterHost) && !tainted;
  if (name === 'conhost.exe' && /--headless/.test(cmd) && !ownAgent && !conpty) {
    reasons.push({ code: 'HEADLESS_CONSOLE', ar: 'نافذة أوامر مخفية (conhost --headless)، ودي حيلة برامج التحميل الخبيثة عشان تشتغل من غير ما تشوفها' });
    action = 'kill';
  }
  if ((name === 'wscript.exe' || name === 'cscript.exe' || name === 'mshta.exe') && /\.(vbe|vbs|js|jse|wsf|hta)\b/.test(cmd) && (cmd.includes(ROAMING) || cmd.includes(LOCAL) || cmd.includes(TEMP) || /\\appdata\\/.test(cmd) || /\\programdata\\/.test(cmd) || /\\users\\public\\/.test(cmd))) {
    reasons.push({ code: 'SCRIPT_FROM_APPDATA', ar: 'سكربت (vbs أو js أو hta) بيشتغل من فولدرات البرامج المخفية، وده أسلوب برامج التجسس للتشغيل التلقائي' });
    action = 'kill';
  }
  if (name === 'forfiles.exe' && /\/c\b/.test(cmd)) {
    reasons.push({ code: 'FORFILES_LAUNCH', ar: 'أداة forfiles بتستخدم عشان تشغّل برنامج بطريقة ملتوية، وده جزء معروف من حملة RenEngine' });
    action = action === 'kill' ? 'kill' : (tainted ? 'kill' : 'ask');
  }
  // Only the browser's main process: its own helpers (--type=renderer, gpu-process...) carry the same flags.
  if (BROWSERS.includes(name) && /--remote-debugging-port|--remote-debugging-pipe/.test(cmd) && !/\s--type=/.test(cmd)) {
    const parent = procs.get(p.ppid);
    const pname = parent ? base(parent.name) : '';
    if (![...BROWSERS, 'explorer.exe'].includes(pname)) {
      if (!tainted && throwawayProfile(p.cmdline)) {
        // Test automation (Puppeteer, Playwright, Selenium) on a new, empty profile in TEMP: none of the user's
        // cookies or passwords are in it, so tell, don't freeze. Stealers drive the REAL profile (or a copy of it).
        reasons.push({ code: 'BROWSER_AUTOMATION', ar: 'برنامج فتح المتصفح بوضع التحكم الآلي على بروفايل جديد فاضي في Temp (زي أدوات اختبار المواقع). الكوكيز والباسوردات بتاعتك مش فيه، فـ K Guard سابه يشتغل' });
        action = action || 'notify';
      } else {
        reasons.push({ code: 'BROWSER_DEBUG', ar: 'برنامج تاني فتح المتصفح بوضع "التحكم عن بعد"، ودي أشهر طريقة لسرقة الكوكيز والباسوردات من Chrome الجديد' });
        action = tainted || (parent && inUserSpace(parent.path) && !isDevTool(parent)) ? 'kill' : (action || 'ask');
      }
    }
  }
  if (tainted) {
    if (LOLBINS.has(name) && !['msiexec.exe', 'conhost.exe'].includes(name)) {
      reasons.push({ code: 'TAINTED_LOLBIN', ar: `برنامج جاي من ملف مضغوط شغّل أداة نظام (${p.name}) بيستخدمها الهاكرز عشان يستخبوا ورا ويندوز` });
      action = 'kill';
    }
    if (['python.exe', 'pythonw.exe', 'renpy.exe'].includes(name) || /renpy/.test(lp)) {
      reasons.push({ code: 'TAINTED_SCRIPT_ENGINE', ar: 'ملف التسطيب شغّل محرك Python/Ren\'Py، وده بداية سلسلة RenEngine اللي بتسرق الباسوردات' });
      action = action || 'kill';
    }
    if ((name === 'cmd.exe' || name === 'powershell.exe' || name === 'pwsh.exe') && (/-enc|-e\s+[a-z0-9+/=]{40,}|frombase64|iex|invoke-expression|downloadstring|bitsadmin|certutil|-w(indowstyle)?\s+h(idden)?/.test(cmd))) {
      reasons.push({ code: 'TAINTED_HIDDEN_SHELL', ar: 'البرنامج شغّل أوامر مخفية أو متشفرة في الخلفية' });
      action = 'kill';
    }
  }
  return { reasons, action, tainted };
}

const safeHost = (u) => { try { return new URL(u).hostname; } catch { return u; } };
function isDevTool(p) {
  const lp = lower(p.path);
  return lp.includes('\\claude-data\\') || lp.includes('\\k guard\\bin\\') || lp.includes('\\kareem downloader\\') || lp.includes('\\programs\\k downloader\\') || lp.includes('\\windowsapps\\claude_');
}

async function onProcess(p) {
  if (!p.pid || ownPids.has(p.pid) || ownPids.has(p.ppid)) { if (ownPids.has(p.ppid)) ownPids.add(p.pid); return; }
  procs.set(p.pid, p);
  if (procs.size > MAX) { const first = procs.keys().next().value; procs.delete(first); }
  let a = assess(p);
  // Any verdict that leans on the parent (a tainted chain, or "a program in your user folders drove the browser")
  // first checks the parent entry is not stale: on Dec 10 a reused id made K Downloader's ffmpeg.exe look like
  // the program behind a Puppeteer chrome, and it was quarantined.
  if (a.reasons.length && (a.tainted || procs.has(p.ppid)) && await refreshLineage(p)) a = assess(p);
  if (!a.reasons.length) { if (a.tainted) p.taint = a.tainted.taint; return; }
  // Programs from archives, risky sites or cracks taint their whole family: if the user lets one run, any
  // system tool it starts later is judged as part of a possible attack chain.
  if (isArchiveTemp(p.path) || a.reasons.some((r) => ['RISKY_SOURCE', 'SUSPICIOUS_SOURCE', 'CRACKED_PROGRAM'].includes(r.code))) p.taint = { root: p.pid, why: a.reasons[0].code };
  else if (a.tainted) p.taint = a.tainted.taint;

  if (a.action === 'kill') return killChain(p, a);
  if (a.action === 'notify') return notifyOnly(p, a);
  if (a.action === 'ask' || a.action === 'check') return askAbout(p, a);
}

// Puppeteer or a browser start dozens of processes of the same file at once: one signature check serves them all,
// and a check that timed out is retried with more time instead of being read as "not signed".
const sigCache = new Map(); const sigBusy = new Map();
async function sigOf(file) {
  let key = lower(file);
  try { const st = fs.statSync(file); key += '|' + st.size + '|' + st.mtimeMs; } catch { }
  const hit = sigCache.get(key); if (hit && Date.now() - hit.t < 30 * 60000) return hit.r;
  if (sigBusy.has(key)) return sigBusy.get(key);
  const job = (async () => {
    for (const ms of [10000, 30000]) {
      try { const r = await urgent.call('sig', { path: file }, ms); if (r && r.status && r.status !== 'UnknownError') { if (sigCache.size > 500) sigCache.clear(); sigCache.set(key, { r, t: Date.now() }); return r; } } catch { }
    }
    return { status: 'Unknown' };
  })();
  sigBusy.set(key, job);
  try { return await job; } finally { sigBusy.delete(key); }
}

// Low risk, worth knowing: logged, one notification per profile folder, nothing frozen.
const notified = new Set();
async function notifyOnly(p, a) {
  const l = await launcherOf(p);
  const reasons = a.reasons.concat(l ? [{ code: 'LAUNCHED_BY', ar: launcherText(l) }] : []);
  const m = String(p.cmdline || '').match(/--user-data-dir=(?:"([^"]+)"|(\S+))/i);
  const k = lower((m && (m[1] || m[2])) || p.path || '');
  record('process', 'warn', { action: 'notified', pid: p.pid, name: p.name, path: p.path, launcher: l, reasons });
  if (notified.has(k)) return; notified.add(k); if (notified.size > 200) notified.clear();
  bus.emit('alert', { kind: 'process', title: `${path.basename(p.path || p.name || '')} اتفتح بوضع التحكم الآلي`, body: (l ? launcherText(l) + '. ' : '') + 'على بروفايل جديد فاضي، فمفيش خطر على باسورداتك.' });
}

async function killChain(p, a) {
  // Kill from the start of the chain (the program that came out of the archive), not just the last link.
  const rootPid = a.tainted && a.tainted.taint ? a.tainted.taint.root : p.pid;
  const root = procs.get(rootPid) || a.tainted || p;
  const audit = settings.mode === 'audit';
  let killed = [];
  // The parent may not be in the table yet (both processes can arrive in the same poll, child first). Ask Windows
  // directly and climb while the ancestors are things no legitimate chain starts from.
  const extra = audit ? [] : await suspiciousAncestors(root);
  if (!audit) {
    for (const anc of extra) { try { killed = killed.concat(arr(await urgent.call('kill', { pid: anc.pid, tree: true }))); } catch { } }
    try { killed = killed.concat(arr(await urgent.call('kill', { pid: root.pid, tree: true }))); } catch { /* already gone */ }
    if (root.pid !== p.pid) { try { killed = killed.concat(arr(await urgent.call('kill', { pid: p.pid, tree: true }))); } catch { } }
    killed = [...new Set(killed)];
  }
  const files = [...new Set([p.path, root.path, ...extra.map((x) => x.path)].filter((f) => f && inUserSpace(f)))];
  // A program the user trusted that turns out to start an attack loses that trust.
  const chainPaths = new Set([p.path, root.path, ...extra.map((x) => x.path)].filter(Boolean).map(lower));
  const before = state.trusted.length;
  state.trusted = state.trusted.filter((t) => !chainPaths.has(lower(t.path)));
  if (state.trusted.length !== before) saveState();
  const q = [];
  if (!audit && settings.quarantineCritical) for (const f of files) { const r = await quarantine.put(f, a.reasons.map((x) => x.code).join(',')); if (r) q.push(r); }
  const ev = record('process', 'critical', {
    action: audit ? 'audit' : 'killed', pid: p.pid, name: p.name, path: p.path, cmdline: p.cmdline,
    root: { pid: root.pid, name: root.name, path: root.path }, killed, quarantined: q.map((x) => x.id), reasons: a.reasons
  });
  bus.emit('alert', { kind: 'killed', event: ev, title: 'K Guard وقّف هجوم', body: a.reasons[0].ar });
}

// Ancestors of `start` that came out of an archive or run unsigned from the user's hidden folders. Stops at the
// first ordinary ancestor (Explorer, a signed program in Program Files, K Guard's own tools).
async function suspiciousAncestors(start) {
  const out = [];
  let cur = start;
  for (let depth = 0; depth < 4; depth++) {
    const ppid = cur.ppid;
    if (!ppid || ownPids.has(ppid)) break;
    let par = procs.get(ppid);
    if (!par || !par.path) { try { const info = await urgent.call('proc', { pid: ppid }, 5000); if (info) { par = { ...info, ...(par || {}) }; par.path = par.path || info.path; } } catch { } }
    if (!par || !par.path) break;
    // A reused process id: the "parent" started after the child.
    if (par.created && cur.created && Date.parse(par.created) > Date.parse(cur.created)) break;
    const n = base(par.name || par.path);
    if (['explorer.exe', 'services.exe', 'svchost.exe', 'winlogon.exe', 'userinit.exe'].includes(n) || isDevTool(par)) break;
    let bad = isArchiveTemp(par.path) || !!par.taint;
    if (!bad && inUserSpace(par.path)) { const s = await sigOf(par.path); bad = s.status !== 'Valid'; }
    if (!bad) break;
    out.push(par); cur = par;
  }
  return out;
}

async function askAbout(p, a) {
  // Freeze first, think second: a suspended program can't steal anything while we check its signature.
  const audit = settings.mode === 'audit';
  let frozen = [];
  if (!audit) { try { frozen = arr(await urgent.call('suspend', { pid: p.pid, tree: true }, 5000)); } catch { } }
  const sig = p.path ? await sigOf(p.path) : { status: 'Unknown' };
  let sha = null; try { sha = p.path ? await require('./core').sha256File(p.path) : null; } catch { }
  if (exceptions.has('process', { path: p.path, sha256: sha })) { await resume(frozen); record('process', 'info', { action: 'trusted', pid: p.pid, path: p.path, sha256: sha }); return; }
  // K Downloader's own program files (same maker): trusted only when the checksum matches its official release.
  if (p.path && await kdTrust.file(p.path).catch(() => false)) { await resume(frozen); record('process', 'info', { action: 'trusted', why: 'kfamily', pid: p.pid, path: p.path }); return; }

  const signedOk = sig.status === 'Valid';
  if (a.action === 'check' && signedOk) { await resume(frozen); record('process', 'info', { action: 'allowed-signed', pid: p.pid, path: p.path, signer: sig.signer, reasons: a.reasons }); return; }
  if (signedOk && !a.reasons.some((r) => r.code === 'RISKY_SOURCE')) {
    await resume(frozen);
    record('process', 'info', { action: 'allowed-signed', pid: p.pid, path: p.path, signer: sig.signer, reasons: a.reasons });
    return;
  }
  const reasons = a.reasons.slice();
  if (sig.status === 'HashMismatch') reasons.push({ code: 'TAMPERED_SIGNATURE', ar: 'توقيع البرنامج متلعب فيه: حد عدّل برنامج أصلي وحط فيه حاجة' });
  else if (sig.status === 'Unknown') reasons.push({ code: 'SIG_UNKNOWN', ar: 'K Guard مقدرش يتأكد من توقيع البرنامج دلوقتي (الجهاز كان مشغول)، فوقّفه احتياطي' });
  else if (!signedOk) reasons.push({ code: 'UNSIGNED', ar: 'البرنامج مش موقّع من أي شركة، فمفيش حد معروف مسؤول عنه' });
  else reasons.push({ code: 'SIGNED', ar: `البرنامج موقّع من ${sig.signer}، بس مصدره خطر` });
  const launcher = await launcherOf(p).catch(() => null);
  if (launcher) reasons.push({ code: 'LAUNCHED_BY', ar: launcherText(launcher) });
  if (audit) { record('process', 'warn', { action: 'audit', pid: p.pid, path: p.path, reasons, signature: sig.status }); return; }

  const answer = await decide.ask({
    kind: 'process', severity: sig.status === 'HashMismatch' ? 'critical' : 'danger',
    title: 'K Guard وقّف برنامج قبل ما يشتغل',
    file: p.path, name: path.basename(p.path || p.name || ''), reasons, sha256: sha, signature: sig,
    exception: p.path ? { kind: 'process', file: p.path, sha256: sha } : null,
    sandbox: sandbox.available() && /\.exe$/i.test(p.path || '')
  });
  if (answer === 'sandbox') {
    // Stop it here, run it there: the copy on this PC never continues.
    let killed = []; try { killed = arr(await urgent.call('kill', { pid: p.pid, tree: true })); } catch { }
    const r = sandbox.open(p.path);
    record('process', 'warn', { action: 'sent-to-sandbox', pid: p.pid, path: p.path, sha256: sha, killed, sandbox: r.ok, reasons });
    return;
  }
  if (answer === 'allow') {
    await resume(frozen);
    record('process', 'warn', { action: 'user-allowed', pid: p.pid, path: p.path, sha256: sha, reasons });
  } else {
    let killed = []; try { killed = arr(await urgent.call('kill', { pid: p.pid, tree: true })); } catch { }
    record('process', 'danger', { action: 'blocked', answer, pid: p.pid, path: p.path, sha256: sha, killed, reasons });
    bus.emit('alert', { kind: 'blocked', title: 'K Guard منع برنامج', body: path.basename(p.path || '') });
  }
}

async function resume(pids) { if (pids && pids.length) { try { await urgent.call('resume', { pids }); } catch { } } }

let watcher = null;
function start() {
  const child = spawn(PS, psArgs('watch-proc.ps1'), { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  watcher = child; ownPids.add(child.pid);
  let buf = '';
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (d) => {
    buf += d; let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
      if (!line) continue;
      let m; try { m = JSON.parse(line); } catch { continue; }
      if (m.type === 'proc') onProcess(m).catch((e) => record('engine', 'error', { message: 'procguard: ' + e.message }));
      else if (m.type === 'ready') { record('engine', 'info', { message: 'process watcher ready', mode: m.mode }); bus.emit('procwatch-ready', m.mode); }
    }
  });
  child.on('exit', (code) => { watcher = null; if (!stopped) { record('engine', 'warn', { message: 'process watcher restarted', code }); setTimeout(start, 1000); } });
  if (urgent.child) ownPids.add(urgent.child.pid);
}
let stopped = false;
function stop() { stopped = true; if (watcher) watcher.kill(); }
function addOwnPid(pid) { if (pid) ownPids.add(pid); }

module.exports = { start, stop, onProcess, assess, procs, addOwnPid, isArchiveTemp, throwawayProfile, refreshLineage, launcherOf };
