'use strict';
// K Guard system service. Runs as SYSTEM from a scheduled task, so malware running as the user cannot stop it.
//  1. Credential guard: kills any non-browser program that reads a browser's password, card or key files.
//  2. Protection keeper: if Defender's protections are weakened (ASR rules removed, real-time off, a new
//     exclusion added) it puts them back and reports it. Approved changes go through K Guard with UAC.
//  3. Auto-trust: when an ASR or ransomware-protection block hits a program signed by a well-known publisher
//     (an update of Claude, Chrome, Adobe...), it allows that exact file so daily work does not break.
//  4. Watchdog: restarts the user-level agent if it stops.
// It writes what it sees to %ProgramData%\K Guard\system-events.jsonl, which the agent shows to the user.
require('./lib/envguard'); // first: the installed copy ignores KG_* environment variables
process.env.KG_DATA = process.env.KG_DATA || require('path').join(process.env.ProgramData || 'C:\\ProgramData', 'K Guard');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn, execFile } = require('child_process');
const { threats, lower, DATA_DIR, ROOT, readJson, writeJson } = require('./lib/core');
// K Guard's own node.exe (Program Files, admin-only). A path match on "\K Guard\bin\node.exe" anywhere would let any
// copy of the signed node.exe in a user folder read the password files.
const OWN_NODE = lower(path.join(ROOT, 'bin', 'node.exe'));
// Microsoft-signed programs that run scripts or copy files for whoever starts them: infostealers use these to read
// the password files and to get around ASR / Controlled Folder Access, so they are never allowed or auto-trusted.
const SCRIPT_HOSTS = new Set(['powershell.exe', 'powershell_ise.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'msbuild.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'esentutl.exe', 'robocopy.exe', 'xcopy.exe', 'certutil.exe', 'bitsadmin.exe', 'curl.exe', 'tar.exe', 'expand.exe', 'extrac32.exe', 'makecab.exe', 'forfiles.exe', 'wmic.exe', 'msiexec.exe', 'conhost.exe', 'node.exe', 'python.exe', 'pythonw.exe', 'py.exe', 'pyw.exe', 'java.exe', 'javaw.exe', 'wsl.exe', 'bash.exe', 'ftp.exe', 'scriptrunner.exe', 'dllhost.exe', 'hh.exe', 'cmstp.exe', 'odbcconf.exe', 'pcalua.exe', 'msdt.exe', 'vssadmin.exe', 'wbadmin.exe', 'bcdedit.exe']);
const { PS, psArgs, urgent, arr } = require('./lib/ps');
// Where real browsers and Windows components live (admin-only folders, or a browser's own per-user install).
const TRUSTED_LOCATION = /^c:\\(windows|program files|program files \(x86\))\\|^c:\\programdata\\microsoft\\windows defender\\|^c:\\users\\[^\\]+\\appdata\\local\\(google\\chrome|microsoft\\edge|bravesoftware\\brave-browser|vivaldi|programs\\opera)[^\\]*\\application\\/i;

const EVENTS = path.join(DATA_DIR, 'system-events.jsonl');
const HEART = path.join(DATA_DIR, 'system-heartbeat.txt');
const PROFILE_BACKUP = path.join(DATA_DIR, 'backup', 'settings-latest.json');
const CRED_FILES = threats.browserSecretFiles.map((p) => new RegExp(p, 'i'));
const BROWSERS = new Set(threats.browsers.map(lower));
const TRUSTED_SIGNERS = /^(Microsoft (Corporation|Windows)|Anthropic, PBC|Google LLC|Adobe Inc\.|OpenJS Foundation|Mozilla Corporation|Brave Software, Inc\.|Opera Norway AS|Johannes Schindelin|Python Software Foundation|NVIDIA Corporation|Intel Corporation|Advanced Micro Devices, Inc\.|Zoom Video Communications, Inc\.|Telegram FZ-LLC|WhatsApp LLC|Meta Platforms, Inc\.|Dropbox, Inc|Valve Corp\.|Epic Games Inc\.)$/;

function log(type, severity, data) {
  const ev = { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 5), time: new Date().toISOString(), source: 'system', type, severity, ...data };
  try {
    const st = fs.existsSync(EVENTS) ? fs.statSync(EVENTS) : null;
    if (st && st.size > 20 * 1024 * 1024) fs.renameSync(EVENTS, EVENTS + '.1'); // the agent's reader starts over
    fs.appendFileSync(EVENTS, JSON.stringify(ev) + '\n');
  } catch { }
  return ev;
}

// ---------- 1. credential guard ----------
const recentKills = new Map();
// Microsoft's own programs may read browser key files: Windows components in C:\Windows, and Microsoft's Store apps
// (PC Manager, Edge helpers) in C:\Program Files\WindowsApps\Microsoft.*, a folder only Windows can write to.
// Never a script host or copy tool, wherever it is.
function microsoftReader(proc, sig) {
  if (!sig || sig.status !== 'Valid' || !/^Microsoft/.test(sig.signer || '')) return false;
  if (SCRIPT_HOSTS.has(lower(path.basename(proc)))) return false;
  return /^c:\\windows\\/i.test(proc) || /^c:\\program files\\windowsapps\\microsoft\.[^\\]+_8wekyb3d8bbwe\\/i.test(proc);
}
// The browser's own helpers (updater setup.exe, notification_helper, identity_helper, cookie_exporter) are signed by
// the browser maker and live inside the browser's install folder. A copy of them anywhere else is not trusted.
const BROWSER_MAKERS = /^(Google LLC|Microsoft Corporation|Brave Software, Inc\.|Opera Norway AS|Vivaldi Technologies AS|Mozilla Corporation)$/;
function browserHelper(proc, sig) {
  if (!sig || sig.status !== 'Valid' || !BROWSER_MAKERS.test(sig.signer || '')) return false;
  if (SCRIPT_HOSTS.has(lower(path.basename(proc)))) return false;
  return TRUSTED_LOCATION.test(proc) && /\\(google\\chrome|microsoft\\edge|bravesoftware\\brave-browser|vivaldi|opera|mozilla firefox)[^\\]*\\/i.test(proc);
}
// Browser add-ons' companion programs (Adobe Acrobat, Zoom, Dropbox...) read "Local State" to find the user's
// browser profiles. Allowed only for that file, only when signed by a known company and installed under Program
// Files (admin-only), never a script host. Saved passwords and cookies stay off-limits to them.
function installedLocalStateReader(proc, sig, file) {
  if (!/\\local state$/i.test(String(file || ''))) return false;
  if (!sig || sig.status !== 'Valid' || !TRUSTED_SIGNERS.test(sig.signer || '')) return false;
  if (SCRIPT_HOSTS.has(lower(path.basename(proc)))) return false;
  return /^c:\\program files( \(x86\))?\\/i.test(proc) && !/^c:\\program files\\k guard\\/i.test(proc);
}
// %ProgramData%\K Guard\selftest.json is written by install.ps1 (administrator) just before its credential test:
// { path, until }. Only an administrator can write there, so malware cannot use it to hide its own kill.
function isSelfTest(proc) {
  const m = readJson(path.join(DATA_DIR, 'selftest.json'), null);
  return !!(m && m.path && lower(m.path) === lower(proc) && Date.now() < Date.parse(m.until || 0) && Date.parse(m.until) - Date.now() < 10 * 60000);
}
async function onCredentialRead(d) {
  const obj = d.ObjectName || '';
  if (!CRED_FILES.some((r) => r.test(obj))) return;
  const proc = d.ProcessName || '';
  if (!proc) return; // kernel / System (pid 4) I/O has no image name
  const name = lower(path.basename(proc));
  // A browser is recognised by where it is installed, not by its name: malware called chrome.exe in Temp is not.
  if (BROWSERS.has(name) && TRUSTED_LOCATION.test(proc)) return;
  if (lower(proc) === OWN_NODE) return; // K Guard's own check-up counts saved passwords
  const pid = parseInt(d.ProcessId, 16) || parseInt(d.ProcessId, 10);
  if (!pid || pid <= 4) return;
  // Ids are reused: an id killed more than a minute ago may belong to a new program.
  const last = recentKills.get(pid); if (last && Date.now() - last < 60000) return;
  for (const [k, t] of recentKills) if (Date.now() - t > 60000) recentKills.delete(k);
  // A program signed by Microsoft running from Windows itself (backup, indexer) is allowed, but never a script
  // host or copy tool: "powershell Copy-Item ...\Login Data" is exactly what stealers do.
  let sig = null; try { sig = await urgent.call('sig', { path: proc }, 8000); } catch { }
  if (microsoftReader(proc, sig) || browserHelper(proc, sig) || installedLocalStateReader(proc, sig, obj)) return;
  // Read before the kill: the installer removes its marker as soon as its test program is gone.
  const selfTest = isSelfTest(proc);
  recentKills.set(pid, Date.now());
  let killed = []; try { killed = arr(await urgent.call('kill', { pid, tree: true })); } catch { }
  killed = killed.map((k) => (k && typeof k === 'object' ? (k.pid || k.Id || k.ProcessId || JSON.stringify(k)) : k));
  // Kill, but quarantine only an unknown program. A runtime signed by a well-known publisher (node.exe, python.exe)
  // is not the thief, the script it ran is; moving the runtime away would break every other program that uses it
  // (and once removed K Guard's own engine from the project folder).
  const signedRuntime = sig && sig.status === 'Valid' && TRUSTED_SIGNERS.test(sig.signer || '');
  const q = /^c:\\(windows|program files|programdata\\microsoft\\)/i.test(proc) || signedRuntime ? null : await require('./lib/quarantine').put(proc, 'credential-theft');
  // The installer's self-test (a copy of the signed node.exe named in the admin-only selftest.json, for two
  // minutes) is still killed, that is the test, but logged as info so the agent shows no "passwords stolen" alert.
  log('credential', selfTest ? 'info' : 'critical', {
    action: 'killed', file: obj, process: proc, pid, killed, quarantined: q && q.id, signature: sig && sig.status, user: d.SubjectUserName, ...(selfTest ? { selfTest: true } : {}),
    reasons: [{ code: 'CREDENTIAL_READ', ar: `برنامج غير المتصفح (${path.basename(proc)}) حاول يقرا ملف الباسوردات أو المفاتيح بتاع المتصفح. ده بالظبط اللي برامج السرقة بتعمله، فـ K Guard قتله فورًا` }]
  });
}

// ---------- 2. protection keeper + 3. auto-trust ----------
function runPs(args, timeout = 120000) {
  return new Promise((resolve) => execFile(PS, args, { windowsHide: true, timeout, maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) => resolve({ err, stdout: String(stdout || ''), stderr: String(stderr || '') })));
}
// Defender's allow lists are admin-only to read; the dashboard shows them from this copy (read-only for users).
const DEFENDER_LISTS = path.join(DATA_DIR, 'defender-lists.json');
async function exportDefenderLists() {
  const cmd = "$p = Get-MpPreference; [ordered]@{ asr = @($p.AttackSurfaceReductionOnlyExclusions | Where-Object { $_ }); cfa = @($p.ControlledFolderAccessAllowedApplications | Where-Object { $_ }); folders = @($p.ControlledFolderAccessProtectedFolders | Where-Object { $_ }); exclusions = @($p.ExclusionPath | Where-Object { $_ }); processes = @($p.ExclusionProcess | Where-Object { $_ }) } | ConvertTo-Json -Compress";
  const r = await runPs(['-NoProfile', '-NonInteractive', '-Command', cmd], 60000);
  try { const j = JSON.parse(r.stdout.trim()); for (const k of Object.keys(j)) j[k] = arr(j[k]).filter((x) => typeof x === 'string'); writeJson(DEFENDER_LISTS, { time: new Date().toISOString(), ...j }); } catch { }
}
const { unapproved } = require('./lib/exclusions');
let keeping = false;
let lastReapply = 0;
const failedRemovals = new Set();
async function keepProtections(reason) {
  if (keeping) return; keeping = true;
  try {
    const r = await runPs(['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', `$p = Get-MpPreference; @{ asr = @($p.AttackSurfaceReductionRules_Ids).Count; cfa = [int]$p.EnableControlledFolderAccess; np = [int]$p.EnableNetworkProtection; rt = -not $p.DisableRealtimeMonitoring; exPath = @($p.ExclusionPath); exProc = @($p.ExclusionProcess); exExt = @($p.ExclusionExtension) } | ConvertTo-Json -Compress`]);
    let cur; try { cur = JSON.parse(r.stdout); } catch { return; }
    const approved = readJson(path.join(DATA_DIR, 'approved-exclusions.json'), { path: [], process: [], extension: [] });
    const before = readJson(PROFILE_BACKUP, {});
    const newEx = unapproved(cur, approved, before);
    for (const x of newEx) {
      const rm = await runPs(['-NoProfile', '-Command', `Remove-MpPreference -${x.kind} ${psQuote(x.v)}`]);
      // An exclusion set by Group Policy cannot be removed this way: report it once, not every 5 minutes.
      if (rm.err) { if (!failedRemovals.has(x.kind + x.v)) { failedRemovals.add(x.kind + x.v); log('protection', 'warn', { action: 'exclusion-remove-failed', kind: x.kind, value: x.v, detail: rm.stderr.slice(0, 300) }); } continue; }
      log('protection', 'critical', { action: 'exclusion-removed', kind: x.kind, value: x.v, reason, reasons: [{ code: 'NEW_EXCLUSION', ar: `حد ضاف استثناء في Defender (${x.v}) من غير موافقة K Guard. برامج السرقة بتعمل كده عشان Defender ما يفحصش فولدرها، فـ K Guard شاله` }] });
    }
    const applied = fs.existsSync(path.join(DATA_DIR, 'profile-applied.txt'));
    // At most once every 30 minutes: with Tamper Protection on, Set-MpPreference cannot turn real-time protection
    // back on (the change is silently ignored), so an unconditional re-apply would run harden.ps1 and alert the user
    // on every 5007/5001 event and every periodic check while the user has it switched off in Windows Security.
    if (applied && (cur.asr < 15 || cur.cfa !== 1 || cur.np !== 1 || !cur.rt) && Date.now() - lastReapply > 30 * 60000) {
      lastReapply = Date.now();
      const h = await runPs(['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(__dirname, 'ps', 'harden.ps1'), '-Mode', 'Apply', ...profileArgs()], 300000);
      log('protection', 'danger', { action: 'reapplied', reason, before: { asr: cur.asr, cfa: cur.cfa, np: cur.np, realtime: cur.rt }, ok: !h.err, reasons: [{ code: 'PROTECTION_WEAKENED', ar: 'حماية Defender اتقفل جزء منها من غير K Guard، فرجّعها تاني. لو إنت اللي قفلتها، استخدم لوحة K Guard عشان التغيير يتم بموافقتك' }] });
    }
  } finally { keeping = false; }
}
function profileArgs() {
  const prof = readJson(path.join(DATA_DIR, 'install.json'), {});
  const a = [];
  if (prof.userHome) a.push('-UserHome', prof.userHome);
  if (prof.localAppData) a.push('-LocalAppData', prof.localAppData);
  if (prof.protectFolders && prof.protectFolders.length) a.push('-ProtectFolders', prof.protectFolders.join('|'));
  return a;
}

const { psQuote } = require('./lib/firewall');
const LSASS_RULE = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2';
// Windows services Microsoft documents as harmless LSASS-rule noise. Named, so rundll32 comsvcs.dll MiniDump and
// other LOLBin dumps of LSASS still show as real blocks.
const LSASS_NOISE = new Set(['svchost.exe', 'wmiprvse.exe', 'taskhostw.exe', 'msmpeng.exe', 'mssense.exe', 'searchindexer.exe', 'searchprotocolhost.exe', 'nvcontainer.exe', 'csrss.exe', 'wininit.exe', 'services.exe', 'lsaiso.exe', 'smss.exe', 'sihost.exe', 'werfault.exe']);
/* ---------- K family: K Downloader's official installers ---------- */
const kfamily = require('./lib/kfamily');
const KFAMILY_FILE = path.join(DATA_DIR, 'kfamily-trusted.json');
const loadKf = () => { const j = readJson(KFAMILY_FILE, []); return Array.isArray(j) ? j : []; };
// Verified installer -> ASR exclusion for that exact file, kept only while the file stays the same.
async function trustInstaller(file, why) {
  // Already trusted and unchanged (same size and time): no need to hash 280 MB again on every sweep.
  let st = null; try { st = fs.statSync(file); } catch { return false; }
  if (loadKf().some((x) => lower(x.file) === lower(file) && x.size === st.size && x.mtime === st.mtimeMs)) return true;
  const v = await kfamily.verifyInstaller(file);
  if (!v.ok) {
    if (why === 'blocked') log('protection', 'warn', { action: 'asr-blocked', file, rule: 'kfamily', reasons: [{ code: 'KFAMILY_UNVERIFIED', ar: v.reason === 'checksum-differs' ? `ملف ${path.basename(file)} اسمه زي تسطيب K Downloader، بس بصمته مش زي النسخة الرسمية على GitHub، فـ K Guard ما سمحلوش` : `${path.basename(file)} مش موجود كنسخة رسمية على GitHub (نسخة تجريبية؟). لو إنت اللي عاملها اسمح له من سجل K Guard بموافقة مدير` }] });
    return false;
  }
  const list = loadKf();
  if (!list.some((x) => lower(x.file) === lower(file) && x.sha256 === v.sha256)) {
    await runPs(['-NoProfile', '-Command', `Add-MpPreference -AttackSurfaceReductionOnlyExclusions ${psQuote(file)}`]);
    writeJson(KFAMILY_FILE, list.filter((x) => lower(x.file) !== lower(file)).concat([{ file, sha256: v.sha256, version: v.version, size: st.size, mtime: st.mtimeMs, time: new Date().toISOString() }]));
    log('kfamily', why === 'blocked' ? 'warn' : 'info', { action: 'installer-trusted', file, version: v.version, reasons: [{ code: 'KFAMILY_OFFICIAL', ar: `اتأكدت إن ${path.basename(file)} هو K Downloader ${v.version} الرسمي (نفس البصمة المنشورة على GitHub)، فاتسمح له.${why === 'blocked' ? ' شغّل التسطيب تاني.' : ''}` }] });
  } else {
    // Same official file already trusted (an entry from 0.6.0 has no size/time yet): record them, so the sweep
    // keeps the exclusion instead of removing and re-adding it.
    writeJson(KFAMILY_FILE, list.map((x) => lower(x.file) === lower(file) ? { ...x, size: st.size, mtime: st.mtimeMs } : x));
  }
  return true;
}
// The installed K Downloader: its folders get an ASR exclusion (its programs are unsigned and updated often, so the
// prevalence rule would block them) and its downloaders may write into protected folders, but only while every
// program file in its install folder matches the checksums its GitHub release published. A changed or extra
// program file, or K Downloader uninstalled, takes them away again. kfamily-install.json remembers what K Guard
// added, so only those entries are ever removed.
const KF_INSTALL_FILE = path.join(DATA_DIR, 'kfamily-install.json');
// Programs that save downloads into the user's (protected) folders. Never its node.exe: an interpreter allowed into
// protected folders would let any script through.
const KD_WRITERS = new Set(['k downloader.exe', 'aria2c.exe', 'yt-dlp.exe', 'ffmpeg.exe', 'ffprobe.exe', 'whisper-cli.exe']);
let kdInstall = null; let kfDoubt = null; let kfUnsureLogged = false;
async function kfamilyInstallTrust() {
  const inst = readJson(path.join(DATA_DIR, 'install.json'), {});
  if (!inst.localAppData) return;
  if (!kdInstall) kdInstall = kfamily.createTrust({ localAppData: inst.localAppData, readVersion: (p) => urgent.call('version', { path: p }, 8000) });
  // Before 0.7.0 harden.ps1 added these for any K Downloader folder: take them over, so they go if it does not verify.
  const legacy = { asr: [kdInstall.installDir + '\\', path.join(inst.localAppData, 'K Downloader') + '\\'], cfa: [path.join(kdInstall.installDir, 'K Downloader.exe')] };
  const prev = readJson(KF_INSTALL_FILE, null) || legacy;
  const v = await kdInstall.install();
  // Never lock K Downloader out because of a moment: an update that is replacing files, a version or a file that cannot
  // be read, GitHub not answering. Only a verdict that stays the same for 5 minutes takes anything away (Dec 2026: an
  // update made the version unreadable, the exclusions went, and then ASR kept the app from ever starting again).
  const p = kfamily.plan(prev, v, kfDoubt);
  kfDoubt = p.doubt;
  if (p.action === 'keep') { if (v.reason === 'unsure' && !kfUnsureLogged) { kfUnsureLogged = true; log('kfamily', 'info', { action: 'install-unsure', detail: v.detail, file: v.file }); } return; }
  kfUnsureLogged = false;
  if (p.action === 'wait') { setTimeout(() => kfamilyInstallTrust().catch(() => {}), 5 * 60000 + 5000).unref(); return; }
  const dataDir = path.join(inst.localAppData, 'K Downloader') + '\\';
  // A good verdict also puts back what an earlier check took away.
  const want = v.ok
    ? { asr: [kdInstall.installDir + '\\', dataDir].filter((d) => fs.existsSync(d)), cfa: v.exes.filter((f) => KD_WRITERS.has(lower(path.basename(f)))) }
    : { asr: [], cfa: [] };
  const has = (list, x) => arr(list).some((y) => lower(y) === lower(x));
  const add = { asr: want.asr.filter((x) => !has(prev.asr, x)), cfa: want.cfa.filter((x) => !has(prev.cfa, x)) };
  const del = { asr: arr(prev.asr).filter((x) => !has(want.asr, x)), cfa: arr(prev.cfa).filter((x) => !has(want.cfa, x)) };
  const cmds = [
    ...add.asr.map((x) => `Add-MpPreference -AttackSurfaceReductionOnlyExclusions ${psQuote(x)}`),
    ...add.cfa.map((x) => `Add-MpPreference -ControlledFolderAccessAllowedApplications ${psQuote(x)}`),
    ...del.asr.map((x) => `Remove-MpPreference -AttackSurfaceReductionOnlyExclusions ${psQuote(x)}`),
    ...del.cfa.map((x) => `Remove-MpPreference -ControlledFolderAccessAllowedApplications ${psQuote(x)}`)
  ];
  // Re-assert existing ones too on a version change (an old harden.ps1 may have removed them on restore).
  if (cmds.length || (v.ok && prev.version !== v.version)) {
    const all = cmds.length ? cmds : [...want.asr.map((x) => `Add-MpPreference -AttackSurfaceReductionOnlyExclusions ${psQuote(x)}`), ...want.cfa.map((x) => `Add-MpPreference -ControlledFolderAccessAllowedApplications ${psQuote(x)}`)];
    if (all.length) await runPs(['-NoProfile', '-Command', all.map((c) => `try { ${c} -ErrorAction Stop } catch { }`).join('; ')]);
    writeJson(KF_INSTALL_FILE, { version: v.version || null, ok: v.ok, reason: v.reason || null, asr: want.asr, cfa: want.cfa, time: new Date().toISOString() });
    if (add.asr.length || add.cfa.length || del.asr.length || del.cfa.length) {
      log('kfamily', v.ok ? 'info' : 'warn', {
        action: v.ok ? 'install-trusted' : 'install-untrusted', version: v.version, reason: v.reason, file: v.file, added: add, removed: del,
        reasons: [{ code: v.ok ? 'KFAMILY_INSTALL_OK' : 'KFAMILY_INSTALL_CHANGED', ar: v.ok ? `K Downloader ${v.version} المتسطّب هو النسخة الرسمية (كل ملفاته زي GitHub)، فأدوات التحميل بتاعته مسموح لها تحفظ في الفولدرات المحمية` : v.reason === 'not-installed' ? 'K Downloader مش متسطّب، فـ K Guard شال السماح اللي كان عامله له' : `ملف في K Downloader المتسطّب مش زي النسخة الرسمية (${v.file || v.reason})، فـ K Guard شال السماح لحد ما يتأكد تاني` }]
      });
    }
  }
}
// Every 2 minutes: K Downloader's own update downloads are verified before its updater runs them, and any trusted
// installer that changed or is gone loses its exclusion.
let sweepN = 0;
async function kfamilySweep() {
  const full = sweepN++ % 8 === 0; // every 8th sweep (~16 min) re-hashes every trusted installer
  if (full) await kfamilyInstallTrust().catch((e) => log('engine', 'warn', { message: 'kfamily install check: ' + e.message }));
  const inst = readJson(path.join(DATA_DIR, 'install.json'), {});
  if (inst.localAppData) {
    const dir = path.join(inst.localAppData, 'K Downloader', 'updates');
    let names = []; try { names = fs.readdirSync(dir); } catch { }
    for (const n of names) if (kfamily.INSTALLER.test(n)) await trustInstaller(path.join(dir, n), 'update').catch(() => {});
  }
  // An exclusion lives only while the file is exactly the official one, and at most 2 days (the install is done).
  const keep = [];
  for (const x of loadKf()) {
    let st = null; try { st = fs.statSync(x.file); } catch { }
    let same = !!st && st.size === x.size && st.mtimeMs === x.mtime && Date.now() - Date.parse(x.time) < 2 * 86400000;
    if (same && full) { let sha = null; try { sha = await kfamily.sha256File(x.file); } catch { } same = sha === x.sha256; }
    if (same) { keep.push(x); continue; }
    await runPs(['-NoProfile', '-Command', `Remove-MpPreference -AttackSurfaceReductionOnlyExclusions ${psQuote(x.file)}`]);
  }
  writeJson(KFAMILY_FILE, keep);
}
async function autoTrust(id, d) {
  // Event fields (Defender provider manifest): 1121 ASR block -> Path = the blocked file, Process Name = the
  // process that triggered it; 1123 CFA block -> Path = the protected file, Process Name = the program that tried to
  // change it. The program to allow is Path for ASR and Process Name for CFA.
  const file = (id === 1123 ? d['Process Name'] : d.Path) || '';
  if (!file || !fs.existsSync(file)) return;
  // K Downloader's installer (same maker, not signed yet): let it through only when its checksum is the one the
  // official GitHub release published for that version.
  if (id === 1121 && kfamily.INSTALLER.test(path.basename(file))) { await trustInstaller(file, 'blocked'); return; }
  let sig = null; try { sig = await urgent.call('sig', { path: file }, 8000); } catch { }
  const signer = sig && sig.signer;
  const kind = id === 1121 ? 'asr' : 'cfa';
  // Never trust a script host / LOLBin or anything in Windows: an ASR exclusion applies to every rule, so trusting
  // rundll32 or powershell after one block would switch ASR off for every attack that uses them.
  // A renamed copy (powershell.exe -> %TEMP%\upd.exe keeps Microsoft's signature) is caught by the name Windows
  // compiled into the file. And only files where the user cannot write are trusted automatically: anything signed in
  // AppData or Downloads may be an interpreter that will run whatever script sits next to it.
  let ver = null; try { ver = await urgent.call('version', { path: file }, 8000); } catch { }
  const real = [ver && ver.original, ver && ver.internal].filter(Boolean).map((n) => lower(path.basename(String(n).trim())).replace(/\.mui$/, ''));
  const lolbin = SCRIPT_HOSTS.has(lower(path.basename(file))) || real.some((n) => SCRIPT_HOSTS.has(n) || SCRIPT_HOSTS.has(n + '.exe')) || /^c:\\windows\\/i.test(file);
  const adminOnly = /^c:\\program files( \(x86\))?\\/i.test(file) && !/^c:\\program files\\k guard\\bin\\node\.exe$/i.test(file);
  if (sig && sig.status === 'Valid' && TRUSTED_SIGNERS.test(signer || '') && !lolbin && adminOnly) {
    const ps = kind === 'asr' ? `Add-MpPreference -AttackSurfaceReductionOnlyExclusions ${psQuote(file)}` : `Add-MpPreference -ControlledFolderAccessAllowedApplications ${psQuote(file)}`;
    await runPs(['-NoProfile', '-Command', ps]);
    log('protection', 'info', { action: 'auto-trusted', kind, file, signer, target: id === 1123 ? d.Path : d['Process Name'] });
  } else if (kind === 'asr' && lower(d.ID || '') === LSASS_RULE && /^c:\\windows\\system32\\[^\\]+\.exe$/i.test(file) && LSASS_NOISE.has(lower(path.basename(file))) && sig && sig.status === 'Valid' && /^Microsoft Windows/.test(signer || '')) {
    // Windows' own services (svchost, WmiPrvSE) open LSASS all day; Microsoft documents these blocks as harmless
    // noise. Only kept as info so the feed shows real blocks.
    log('protection', 'info', { action: 'asr-noise', file, rule: d.ID, target: d['Process Name'] });
  } else {
    log('protection', 'warn', { action: kind + '-blocked', file, signer, signature: sig && sig.status, rule: d.ID, target: id === 1123 ? d.Path : d['Process Name'], reasons: [{ code: kind === 'asr' ? 'ASR_BLOCK' : 'CFA_BLOCK', ar: kind === 'asr' ? `Defender منع ${path.basename(file)} بقاعدة حماية متقدمة` : `Defender منع ${path.basename(file)} من تعديل ملفات في فولدر محمي` }] });
  }
}

function onDefender(id, d) {
  // 1116/1117 (detections) are shown by the user agent itself, which reads the Defender log too.
  if (id === 1116 || id === 1117) return;
  if (id === 1121 || id === 1123) autoTrust(id, d).catch(() => {});
  else if (id === 5001 || id === 5007) setTimeout(() => keepProtections('event ' + id).catch(() => {}), 3000);
  else if (id === 5013) log('protection', 'warn', { action: 'tamper-blocked', setting: d.Value, reasons: [{ code: 'TAMPER_BLOCKED', ar: 'حماية التلاعب في Defender منعت محاولة لتغيير إعداداته' }] });
}

// ---------- 5. ransomware bait ----------
// canaries.ps1 plants visible decoys (CFA would block hiding them) with a write/delete audit rule; Windows logs 4663 when anything changes one.
// Encrypting, renaming or deleting a decoy is what ransomware does first, so that program is killed at once.
const CANARY_LIST = path.join(DATA_DIR, 'canaries.json');
let canaries = new Set();
let restoringUntil = 0;
const loadCanaries = () => { canaries = new Set(arr(readJson(CANARY_LIST, [])).map(lower)); };
// Names sort first and last in a folder, the two ends ransomware usually starts from. No Desktop: decoys there
// would show as icons.
const CANARY_NAMES = ['!!! K Guard - do not touch.docx', 'zzz K Guard - do not touch.xlsx'];
const CANARY_BODY = 'K Guard ransomware bait. If this file changes, the program that changed it is stopped.\r\n' + 'K'.repeat(4096);
function canaryPaths(inst) {
  const dirs = ['Documents', 'Pictures'].map((d) => path.join(inst.userHome, d)).concat(arr(inst.protectFolders));
  const out = [];
  for (const d of dirs) { try { if (fs.statSync(d).isDirectory()) for (const n of CANARY_NAMES) out.push(path.join(d, n)); } catch { } }
  return out;
}
// A folder on the decoy's own drive where the audit rule is put on a new decoy before it is moved into place.
// canaries.ps1 (PowerShell) never touches a protected folder: Controlled Folder Access blocks powershell.exe there,
// with a Defender toast each time. A move on the same drive keeps the audit rule, and the move is done by this
// node.exe, which is allowed into protected folders. Admin-only, and never through a link.
function stagingDir(target) {
  const drive = path.parse(target).root;
  const dir = lower(drive) === lower(path.parse(DATA_DIR).root) ? path.join(DATA_DIR, 'staging') : path.join(drive, '.kguard-staging');
  if (require('./lib/core').hasReparse(dir)) throw new Error('link in staging path');
  const fresh = !fs.existsSync(dir);
  fs.mkdirSync(dir, { recursive: true });
  if (fresh || !stagedDirs.has(lower(dir))) {
    require('child_process').execFileSync('icacls.exe', [dir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '/Q'], { windowsHide: true, stdio: 'ignore' });
    if (lower(path.dirname(dir)) === lower(drive)) { try { require('child_process').execFileSync('attrib.exe', ['+h', dir], { windowsHide: true, stdio: 'ignore' }); } catch { } }
    stagedDirs.add(lower(dir));
  }
  return dir;
}
const stagedDirs = new Set();
async function plantCanaries(reason) {
  const inst = readJson(path.join(DATA_DIR, 'install.json'), {});
  if (!inst.userHome) return;
  restoringUntil = Date.now() + 120000;
  try {
    const files = []; const todo = []; // todo: { target, staged }
    const before = new Set(arr(readJson(CANARY_LIST, [])).map(lower));
    for (const f of canaryPaths(inst)) {
      try {
        // This runs as SYSTEM inside the user's folders: a junction swapped in would make it write elsewhere.
        if (require('./lib/core').hasReparse(f)) { log('engine', 'warn', { message: 'ransomware bait skipped: link in path', file: f }); continue; }
        let same = false; try { same = fs.readFileSync(f, 'utf8') === CANARY_BODY; } catch { }
        const exists = fs.existsSync(f);
        if (exists && before.has(lower(f))) {
          // Armed already: put the text back in place if it changed (the audit rule stays with the file).
          if (!same) { const fd = fs.openSync(f, 'r+'); fs.ftruncateSync(fd, 0); fs.writeSync(fd, CANARY_BODY, 0); fs.closeSync(fd); }
          files.push(f);
          continue;
        }
        // New, or there but without the audit rule: build it in the staging folder, arm it there, move it in below.
        const staged = path.join(stagingDir(f), crypto.randomBytes(8).toString('hex') + path.extname(f));
        fs.writeFileSync(staged, CANARY_BODY);
        todo.push({ target: f, staged });
      } catch (e) { log('engine', 'warn', { message: 'ransomware bait: ' + e.message, file: f }); }
    }
    const armed = files.slice();
    if (todo.length) {
      const r = await runPs(['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(__dirname, 'ps', 'canaries.ps1'), '-Files', todo.map((x) => x.staged).join('|'), '-Targets', todo.map((x) => x.target).join('|')], 120000);
      let ok = []; try { ok = arr(JSON.parse(String(r.stdout || '').trim() || '[]')).map(lower); } catch { }
      for (const x of todo) {
        try {
          if (ok.includes(lower(x.staged)) && !require('./lib/core').hasReparse(x.target)) {
            // A read-only or hidden old copy cannot be replaced by a move: clear its attributes first.
            if (fs.existsSync(x.target)) { try { fs.chmodSync(x.target, 0o666); } catch { } try { require('child_process').execFileSync('attrib.exe', ['-h', '-r', '-s', x.target], { windowsHide: true, stdio: 'ignore' }); } catch { } }
            fs.renameSync(x.staged, x.target);
            armed.push(x.target);
          }
        } catch (e) { log('engine', 'warn', { message: 'ransomware bait move: ' + e.message, file: x.target }); }
        try { fs.rmSync(x.staged, { force: true }); } catch { }
      }
      files.push(...todo.map((x) => x.target));
    }
    writeJson(CANARY_LIST, armed);
    loadCanaries();
    if (reason !== 'periodic' || armed.length !== files.length) log('engine', armed.length === files.length ? 'info' : 'warn', { message: 'ransomware bait planted', count: armed.length, wanted: files.length, reason });
  } finally { restoringUntil = Date.now() + 5000; }
}
// 4663 AccessMask bits: WriteData 0x2, AppendData 0x4, DELETE 0x10000.
const WRITE_MASK = 0x2 | 0x4 | 0x10000;
const canaryKills = new Map();
async function onCanaryTouch(d) {
  const mask = parseInt(String(d.AccessMask || '0'), 16) || 0;
  if (!(mask & WRITE_MASK)) return; // opened for reading (indexer, antivirus, backup)
  const proc = d.ProcessName || '';
  const pid = parseInt(d.ProcessId, 16) || parseInt(d.ProcessId, 10);
  const name = lower(path.basename(proc));
  // K Guard's own restore run, and the user deleting or moving a decoy by hand in Explorer: put it back, no kill.
  if (Date.now() < restoringUntil || !proc || !pid || pid <= 4) return;
  if (name === 'explorer.exe' && /^c:\\windows\\explorer\.exe$/i.test(proc)) {
    log('ransomware', 'info', { action: 'bait-touched-by-user', file: d.ObjectName });
    setTimeout(() => plantCanaries('user-touched').catch(() => {}), 5000);
    return;
  }
  const last = canaryKills.get(pid); if (last && Date.now() - last < 60000) return;
  canaryKills.set(pid, Date.now());
  let sig = null; try { sig = await urgent.call('sig', { path: proc }, 8000); } catch { }
  let killed = []; try { killed = arr(await urgent.call('kill', { pid, tree: true })); } catch { }
  killed = killed.map((k) => (k && typeof k === 'object' ? (k.pid || k.Id || k.ProcessId || JSON.stringify(k)) : k));
  const signedRuntime = sig && sig.status === 'Valid' && TRUSTED_SIGNERS.test(sig.signer || '');
  const q = /^c:\\(windows|program files|programdata\\microsoft\\)/i.test(proc) || signedRuntime ? null : await require('./lib/quarantine').put(proc, 'ransomware');
  log('ransomware', 'critical', {
    action: 'killed', file: d.ObjectName, process: proc, pid, killed, quarantined: q && q.id, signature: sig && sig.status, user: d.SubjectUserName,
    reasons: [{ code: 'RANSOMWARE_BAIT', ar: `البرنامج ده (${path.basename(proc)}) حاول يغيّر أو يمسح ملف طُعم K Guard حاطه عشان يمسك برامج الفدية. ده أول حاجة برامج تشفير الملفات بتعملها، فـ K Guard قتله فورًا قبل ما يكمّل على ملفاتك` }]
  });
  setTimeout(() => plantCanaries('after-attack').catch(() => {}), 3000);
}

// ---------- 4. watchdog ----------
// The agent writes a heartbeat into the user's own data folder; install.json says where that is.
function watchdog() {
  const inst = readJson(path.join(DATA_DIR, 'install.json'), {});
  if (!inst.localAppData) return;
  // Only while that user is signed in (explorer.exe running in a session).
  execFile('tasklist.exe', ['/FI', 'IMAGENAME eq explorer.exe', '/FO', 'CSV', '/NH'], { windowsHide: true }, (err, out) => {
    if (err || !/explorer\.exe/i.test(String(out))) return;
    const hb = readJson(path.join(inst.localAppData, 'K Guard', 'agent-heartbeat.json'), null);
    const stale = !hb || Date.now() - Date.parse(hb.time) > 3 * 60000;
    if (stale) {
      execFile('schtasks.exe', ['/Run', '/TN', 'K Guard\\Agent'], { windowsHide: true }, () => {});
      log('engine', 'warn', { action: 'agent-restarted', lastBeat: hb && hb.time });
    }
  });
}

// ---------- 6. net guard (smart outbound firewall) ----------
// Its own PowerShell worker, so reading the connection table every few seconds never delays a credential kill.
const NET_STATS = path.join(DATA_DIR, 'netguard-stats.json');
function startNetGuard() {
  const { Worker } = require('./lib/ps');
  const { createNetGuard } = require('./lib/netguard');
  const { createFirewall } = require('./lib/firewall');
  const worker = new Worker();
  // K Downloader's own engine files (aria2, yt-dlp, ffmpeg, its node helper) talk to file hosts all day; they are
  // allowed only when their checksum matches the official release's files.json.
  const inst = readJson(path.join(DATA_DIR, 'install.json'), {});
  const kd = kfamily.createTrust({ localAppData: inst.localAppData, readVersion: (p) => worker.call('version', { path: p }, 8000) });
  const ng = createNetGuard({ worker, log, firewall: createFirewall(), options: { trust: (p) => kd.file(p).catch(() => false) } });
  setInterval(() => ng.tick().catch(() => {}), 4000);
  setInterval(() => { try { writeJson(NET_STATS, { time: new Date().toISOString(), ...ng.stats() }); ng.flush(); } catch { } }, 60000);
  return ng;
}

// ---------- 7. strengthening requests from the user's agent (engine/lib/requests.js) ----------
// Only actions that make protection stronger, with arguments requests.js already checked. The same elevate.ps1 the
// UAC path uses does the work, so both paths behave the same; weakening actions are never accepted here.
const ELEVATE = path.join(__dirname, 'ps', 'elevate.ps1');
let lastHarden = 0;
async function elevateAsService(args, id) {
  const report = path.join(DATA_DIR, `request-${id}.json`);
  const r = await runPs(['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ELEVATE, ...args, '-Report', report, '-By', 'K Guard service (request)'], 300000);
  const rep = readJson(report, null); try { fs.rmSync(report, { force: true }); } catch { }
  return { code: r.err ? (typeof r.err.code === 'number' ? r.err.code : 1) : 0, report: rep };
}
async function handleRequest(action, a, id) {
  let out;
  switch (action) {
    case 'harden': {
      // Re-applying takes a minute and changes nothing the second time: once every 5 minutes is plenty.
      if (Date.now() - lastHarden < 5 * 60000) return { code: 0, report: { steps: [], note: 'recently-applied' } };
      lastHarden = Date.now();
      const rep = path.join(DATA_DIR, `request-${id}.json`);
      const r = await runPs(['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(__dirname, 'ps', 'harden.ps1'), '-Mode', 'Apply', ...profileArgs(), '-Report', rep], 300000);
      out = { code: r.err ? 1 : 0, report: readJson(rep, null) }; try { fs.rmSync(rep, { force: true }); } catch { }
      break;
    }
    case 'exception-remove': out = await elevateAsService(['-Action', 'RemoveException', '-File', a.id], id); break;
    case 'defender-allow-remove':
      // K Guard's own engine must stay allowed, or it could not quarantine a file out of a protected folder.
      if (/^c:\\program files\\k guard\\/i.test(a.file)) return { code: 2, error: 'k-guard' };
      out = await elevateAsService(['-Action', 'RemoveDefenderAllow', '-Kind', a.kind, '-File', a.file], id);
      setTimeout(() => exportDefenderLists().catch(() => {}), 2000);
      break;
    case 'protect-folder-add':
      out = await elevateAsService(['-Action', 'AddProtectedFolder', '-File', a.folder], id);
      if (out.code === 0) setTimeout(() => { plantCanaries('folder-added').catch(() => {}); exportDefenderLists().catch(() => {}); }, 2000);
      break;
    case 'browser-lockdown': out = await elevateAsService(['-Action', 'BrowserLockdown'], id); break;
    case 'browser-shield': out = await elevateAsService(['-Action', 'BrowserShield'], id); break;
    case 'set-mode': out = await elevateAsService(['-Action', 'SetMode', '-Mode', 'strict'], id); break;
    default: return { code: 2, error: 'not-allowed' };
  }
  log('request', 'info', { action: 'done', what: action, code: out.code, args: action === 'protect-folder-add' ? { folder: a.folder } : action === 'defender-allow-remove' ? { kind: a.kind, file: a.file } : undefined });
  return out;
}

// ---------- 8. self-update (engine/lib/selfupdate.js) ----------
// Only the installed copy updates itself: 10 minutes after start, then every 6 hours. Signed by K Guard's key or
// nothing happens; no window and no prompt either way.
let updating = false;
async function updateTick() {
  const core = require('./lib/core');
  if (!core.INSTALLED || updating) return;
  updating = true;
  try {
    const su = require('./lib/selfupdate');
    su.cleanup(ROOT);
    const r = await su.checkAndApply({ root: ROOT, dataDir: DATA_DIR, current: core.VERSION, log: (action, severity, d) => log('update', severity, { action, ...d }) });
    if (r.status === 'error') log('update', 'info', { action: 'check-failed', error: r.error });
  } finally { updating = false; }
}

// ---------- main ----------
function startEvents() {
  const child = spawn(PS, psArgs('watch-events.ps1'), { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let buf = '';
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buf += chunk; let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
      let m; try { m = JSON.parse(line); } catch { continue; }
      if (m.type === 'event') {
        if (m.id === 4663) {
          const obj = lower((m.data && m.data.ObjectName) || '');
          if (canaries.has(obj)) onCanaryTouch(m.data).catch(() => {});
          else onCredentialRead(m.data || {}).catch(() => {});
        }
        else onDefender(m.id, m.data || {});
      } else if (m.type === 'error' || m.type === 'ready' || m.type === 'watching') log('engine', m.type === 'error' ? 'warn' : 'info', { message: 'event watcher ' + m.type, log: m.log, detail: m.message });
    }
  });
  child.on('exit', (code) => { log('engine', 'warn', { message: 'event watcher restarted', code }); setTimeout(startEvents, 2000); });
}

function main() {
  // A crash would leave the machine without the service until the next boot (Task Scheduler's RestartOnFailure is
  // not a reliable restart for a process that exits by itself), so log and keep running.
  process.on('uncaughtException', (e) => log('engine', 'error', { message: 'uncaught: ' + (e && e.stack) }));
  process.on('unhandledRejection', (e) => log('engine', 'error', { message: 'unhandled: ' + (e && e.stack) }));
  fs.mkdirSync(DATA_DIR, { recursive: true });
  log('engine', 'info', { message: 'K Guard system service started', version: require('./lib/core').VERSION });
  // Read by the self-updater's health check (and the dashboard): which version is running, since when.
  try { writeJson(path.join(DATA_DIR, 'service-version.json'), { version: require('./lib/core').VERSION, pid: process.pid, time: new Date().toISOString() }); fs.writeFileSync(HEART, new Date().toISOString()); } catch { }
  startEvents();
  try { require('./lib/requests').serve(handleRequest, { log: (what, d) => log('request', 'warn', { action: what, ...d }) }); } catch (e) { log('engine', 'error', { message: 'request channel: ' + e.message }); }
  setInterval(() => fs.writeFileSync(HEART, new Date().toISOString()), 30000).unref;
  setInterval(() => keepProtections('periodic').catch(() => {}), 5 * 60000);
  setTimeout(() => exportDefenderLists().catch(() => {}), 50000);
  setTimeout(() => kfamilySweep().catch(() => {}), 70000);
  setInterval(() => kfamilySweep().catch(() => {}), 2 * 60000);
  setInterval(() => exportDefenderLists().catch(() => {}), 10 * 60000);
  setInterval(watchdog, 60000);
  setTimeout(() => updateTick().catch(() => {}), 10 * 60000);
  setInterval(() => updateTick().catch(() => {}), 6 * 3600000);
  // Keep the read-audit rule on the browser files (Chrome replaces "Local State" when it saves).
  const refreshAudit = async () => {
    const inst = readJson(path.join(DATA_DIR, 'install.json'), {});
    if (!inst.localAppData || !fs.existsSync(path.join(DATA_DIR, 'profile-applied.txt'))) return;
    const r = await runPs(['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(__dirname, 'ps', 'audit-creds.ps1'), '-LocalAppData', inst.localAppData], 60000);
    const n = parseInt(r.stdout, 10);
    if (n > 0) log('engine', 'info', { message: 'credential audit rules refreshed', files: n });
  };
  setInterval(() => refreshAudit().catch(() => {}), 2 * 60000);
  setTimeout(() => refreshAudit().catch(() => {}), 30000);
  setTimeout(() => keepProtections('start').catch(() => {}), 20000);
  // Ransomware bait: plant at start, check and restore every 30 minutes.
  loadCanaries();
  setTimeout(() => plantCanaries('start').catch(() => {}), 40000);
  setInterval(() => plantCanaries('periodic').catch(() => {}), 30 * 60000);
  // Net guard: after the start-up rush, so the first minute (warm-up) sees the programs already online.
  setTimeout(() => { try { startNetGuard(); log('engine', 'info', { message: 'net guard watching' }); } catch (e) { log('engine', 'error', { message: 'net guard: ' + e.message }); } }, 25000);
}

if (require.main === module) main();
module.exports = { profileArgs, microsoftReader, browserHelper, installedLocalStateReader, onCredentialRead, onDefender, onCanaryTouch, CRED_FILES, log, _canaries: () => canaries, _setCanaries: (list) => { canaries = new Set(list.map(lower)); } };
