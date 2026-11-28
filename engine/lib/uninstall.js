'use strict';
// Complete uninstaller (like Revo / IObit): run the program's own uninstaller, then find what it left behind
// (folders, registry, shortcuts, Run values, tasks, services, firewall rules) and remove only what the user ticks,
// elevated, with every item moved or exported into a backup first so it can be restored.
//
// The judging logic here is pure (tested by tests\uninstall-test.js). The same safety rules are applied again
// inside engine\ps\uninstall-clean.ps1, because the plan file it reads lives in a user-writable folder.
//
// Wiring (main session):
//   const un = require('./lib/uninstall');
//   await un.list()                                   -> programs (hidden ones removed unless {all:true})
//   await un.runUninstaller(app)                      -> vendor uninstaller result (user may see its wizard)
//   await un.scan(app)                                -> { items, groups, ... } leftovers, each with .checked
//   await un.clean(app, items, { runElevated })       -> elevated removal with backup, returns the report
//   await un.restore(backupDir, { runElevated })      -> elevated undo of one backup
//   await un.uninstall(app, { force })                -> runUninstaller (skipped when force) + scan
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');

const W = path.win32;
const ROOT = path.resolve(__dirname, '..', '..');
const PS_DIR = path.join(ROOT, 'engine', 'ps');
const PS = process.env.SystemRoot ? path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe') : 'powershell.exe';
const dataDir = () => process.env.KG_DATA || path.join(process.env.LOCALAPPDATA || os.homedir(), 'K Guard');
const backupRoot = () => path.join(process.env.ProgramData || 'C:\\ProgramData', 'K Guard', 'uninstall-backup');

const lower = (s) => String(s == null ? '' : s).toLowerCase();
// PowerShell single-quoted string: double ' and the curly single quotes PowerShell also treats as quotes.
const psQuote = (s) => "'" + String(s).replace(/['\u2018-\u201b]/g, (c) => c + c) + "'";
const BAD_PATH_CHARS = /[\0-\x1f"<>|*?`$\u2018-\u201b]/;
const isPlainPath = (p) => typeof p === 'string' && /^[a-zA-Z]:\\/.test(p) && !BAD_PATH_CHARS.test(p);
const trimSlash = (p) => String(p || '').trim().replace(/^"(.*)"$/, '$1').replace(/[\\/]+$/, '').replace(/\//g, '\\');
const norm = (s) => lower(s).replace(/[^\p{L}\p{N}+#]/gu, '');
const isGuid = (s) => /^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?(_is1)?$/i.test(String(s || ''));

// Folder or registry names that are shared by many programs or by Windows: never a leftover by name.
const GENERIC = new Set(['common files', 'commonfiles', 'microsoft', 'microsoft shared', 'microsoft.net', 'windows', 'windowsapps',
  'windows nt', 'windows defender', 'windows defender advanced threat protection', 'windows mail', 'windows media player',
  'windows photo viewer', 'windows portable devices', 'windows security', 'windows sidebar', 'windowspowershell',
  'internet explorer', 'reference assemblies', 'msbuild', 'dotnet', 'package cache', 'packages', 'installer', 'temp', 'tmp',
  'cache', 'caches', 'logs', 'log', 'data', 'app', 'apps', 'application', 'applications', 'bin', 'lib', 'tools', 'tool',
  'update', 'updater', 'updates', 'common', 'shared', 'software', 'classes', 'policies', 'wow6432node', 'clients', 'uninstall',
  'run', 'runonce', 'startup', 'programs', 'program files', 'program files (x86)', 'programdata', 'users', 'user', 'public',
  'default', 'all users', 'desktop', 'documents', 'downloads', 'pictures', 'music', 'videos', 'favorites', 'links',
  'saved games', 'onedrive', 'appdata', 'local', 'roaming', 'locallow', 'start menu', 'system', 'system32', 'syswow64',
  'drivers', 'driverstore', 'fonts', 'config', 'settings', 'setup', 'install', 'crashdumps', 'crashpad', 'crashreports',
  'google', 'mozilla', 'apple', 'adobe', 'intel', 'amd', 'nvidia', 'nvidia corporation', 'realtek', 'oracle', 'java',
  'k guard', 'kguard', 'registeredapplications', 'regedit', 'policies', 'npm', 'node', 'python', 'nuget', 'd3dscache',
  'connecteddevicesplatform', 'comms', 'history', 'inetcache', 'publishers', 'vendor', 'vendors', 'games', 'game', 'steam',
  'steamapps', 'common7', 'sdk', 'sdks', 'runtime', 'runtimes', 'redist', 'x64', 'x86', 'win32', 'win64', 'client', 'service',
  'services', 'helper', 'launcher', 'plugins', 'extensions', 'addons', 'profiles', 'profile', 'backup', 'backups',
  'documents and settings', 'recovery', 'perflogs', 'boot', '$recycle.bin', 'system volume information', 'onedrivetemp']);
const GENERIC_NORM = new Set([...GENERIC].map(norm));
// Publisher name endings that are not part of the folder name people use.
const CORP = /[,\s]+(inc\.?|incorporated|llc|l\.l\.c\.|ltd\.?|limited|corp\.?|corporation|co\.?|company|gmbh|ag|s\.?a\.?|s\.?r\.?l\.?|b\.?v\.?|plc|pty|oy|ab|as|srl|kk|k\.k\.|technologies|technology|software|systems|international|group|foundation)\.?$/i;

// Programs the user should not remove: runtimes other software needs, Windows parts, K Guard itself.
const PROTECTED = [
  [/microsoft visual c\+\+ .*(redistributable|runtime)/i, 'vcredist'],
  [/^microsoft visual c\+\+ \d{4}/i, 'vcredist'],
  [/(\.net|dotnet) (framework|runtime|desktop runtime|host|core|sdk)|^microsoft \.net|asp\.net core|windows desktop runtime/i, 'dotnet'],
  [/windows (software development kit|sdk)|^windows (app certification kit|kits)|^windows (driver|assessment)|^universal (crt|general mide)|^winrt intellisense|^kits configuration|^sdk arm|msi development tools/i, 'windows-sdk'],
  [/^microsoft edge( update| webview2.*)?$|webview2 runtime/i, 'edge'],
  [/^k guard\b/i, 'k-guard'],
  [/windows defender|microsoft defender|^update for windows|^security update for|^hotfix for|^microsoft update health tools|^windows pc health check|^microsoft (gameinput|windows desktop runtime)|^vs_|^vcpp_crt|^directx/i, 'windows'],
  [/^microsoft windows /i, 'windows'],
  [/\bredistributables?\b/i, 'runtime'],
  [/^(intel|amd|nvidia|realtek|qualcomm).*(driver|chipset|management engine|graphics|audio|ethernet|wireless|bluetooth|serial io|rapid storage)/i, 'driver'],
  [/^(?!.*(uninstaller|booster|easy|updater|genius|talent|manager|utility)).*(\bdriver\b|driver package)/i, 'driver']
];

// ---------- pure helpers ----------

// Decides how one Uninstall-key entry is shown: hidden (Windows component, update), protected (runtime/driver).
function classifyProgram(p) {
  const name = String(p.name || p.DisplayName || '').trim();
  if (!name) return { hidden: true, reason: 'no-name' };
  if (Number(p.systemComponent) === 1) return { hidden: true, reason: 'system-component' };
  if (p.parentKeyName) return { hidden: true, reason: 'update' };
  if (/^(update|security update|hotfix|service pack)\b/i.test(name) || /\(KB\d{5,}\)|\bKB\d{6,}\b/i.test(name) || /^KB\d+$/i.test(p.keyName || '')) return { hidden: true, reason: 'update' };
  if (/^(Update|Hotfix|Security Update)$/i.test(p.releaseType || '')) return { hidden: true, reason: 'update' };
  if (!p.uninstallString && !p.quietUninstallString && !p.installLocation) return { hidden: true, reason: 'no-uninstaller' };
  for (const [re, why] of PROTECTED) if (re.test(name) || (why === 'k-guard' && /^k guard/i.test(p.publisher || ''))) return { hidden: false, protected: true, reason: why };
  if (/^microsoft corporation$/i.test(p.publisher || '') && /^(microsoft|windows) .*(runtime|redistributable|components?|tools|sdk|update)/i.test(name)) return { hidden: false, protected: true, reason: 'windows' };
  return { hidden: false, protected: false };
}

function cleanName(displayName) {
  let s = String(displayName || '');
  s = s.replace(/\([^)]*\)|\[[^\]]*\]/g, ' '); // (x64 en-US), (Remove only), [ ViP ]
  s = s.replace(/\b(x64|x86|amd64|arm64|64[- ]?bit|32[- ]?bit)\b/gi, ' ');
  s = s.replace(/\b(version|ver\.?|v)\s*\d[\w.\-]*/gi, ' ');
  s = s.replace(/\s\d+(\.\d+)+[\w\-.]*/g, ' ').replace(/\s(19|20)\d\d\b/g, (m) => m); // keep "Office 2019"-like years
  s = s.replace(/[\u00ae\u2122\u00a9]/g, '').replace(/\s+-\s*$/, '').replace(/\s+/g, ' ').trim();
  return s;
}
function cleanPublisher(publisher) {
  let s = String(publisher || '').replace(/[\u00ae\u2122\u00a9]/g, '').trim();
  for (let i = 0; i < 3; i++) s = s.replace(CORP, '').trim();
  return s.replace(/[.,]+$/, '').trim();
}
const usable = (s) => { const n = norm(s); return n.length >= 3 && !GENERIC_NORM.has(n) && !/^\d+$/.test(n); };

// Name candidates a leftover folder or registry key may be called. Generic or tiny names are dropped, so a
// program called "Tools" or "Go" is only matched by its install path, never by name.
function nameTokens(displayName, publisher, extra = {}) {
  const product = cleanName(displayName);
  const pub = cleanPublisher(publisher);
  const strong = new Set(); const weak = new Set();
  if (usable(product)) strong.add(product);
  if (pub && lower(product).startsWith(lower(pub) + ' ')) { const rest = product.slice(pub.length).trim(); if (usable(rest) && rest.length >= 4) weak.add(rest); }
  const leaf = extra.installLocation ? W.basename(trimSlash(extra.installLocation)) : '';
  if (leaf && usable(leaf)) strong.add(leaf);
  if (extra.keyName && !isGuid(extra.keyName) && usable(extra.keyName.replace(/_is1$/i, ''))) weak.add(cleanName(extra.keyName.replace(/_is1$/i, '')));
  for (const s of strong) weak.delete(s);
  const pubOk = usable(pub) && !(norm(pub) === norm(product));
  return {
    product, publisher: pubOk ? pub : '',
    strong: [...strong], weak: [...weak].filter((w) => usable(w) && ![...strong].some((s) => norm(s) === norm(w))),
    publisherIsGoogle: /google/i.test(pub), publisherIsMicrosoft: /microsoft/i.test(pub)
  };
}

// "C:\x\unins000.exe" /SILENT  |  MsiExec.exe /I{GUID}  |  C:\Program Files\X\uninst.exe -x  ->  { exe, args, msiGuid }
function parseUninstallString(str) {
  const s = String(str || '').trim();
  if (!s) return { exe: '', args: '', msiGuid: null };
  const msi = /^"?(?:[a-z]:\\[^"]*\\)?msiexec(?:\.exe)?"?\s+(.*)$/i.exec(s);
  if (msi) {
    const g = /\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}/i.exec(msi[1]);
    return { exe: 'msiexec.exe', args: msi[1].trim(), msiGuid: g ? g[0].toUpperCase() : null };
  }
  if (s.startsWith('"')) {
    const end = s.indexOf('"', 1);
    if (end > 0) return { exe: s.slice(1, end), args: s.slice(end + 1).trim(), msiGuid: null };
    return { exe: s.slice(1), args: '', msiGuid: null };
  }
  // Unquoted path that may hold spaces: take the shortest prefix ending in .exe (rundll32-style strings too).
  const m = /^(.+?\.(?:exe|cmd|bat))(?=\s|$)(.*)$/i.exec(s);
  if (m) return { exe: m[1], args: m[2].trim(), msiGuid: null };
  const sp = s.indexOf(' ');
  return sp < 0 ? { exe: s, args: '', msiGuid: null } : { exe: s.slice(0, sp), args: s.slice(sp + 1).trim(), msiGuid: null };
}

// The vendor command to run. MSI is always "msiexec /x {GUID}" (an /I string would open repair, not removal).
function uninstallCommand(app, opts = {}) {
  const str = (opts.quiet && app.quietUninstallString) || app.uninstallString || app.quietUninstallString || '';
  const u = parseUninstallString(str);
  let guid = u.msiGuid;
  if (!guid && Number(app.windowsInstaller) === 1 && isGuid(app.keyName)) guid = app.keyName.toUpperCase();
  if (guid) return { file: 'msiexec.exe', args: '/x ' + guid + (opts.quiet ? ' /qb' : ''), msiGuid: guid };
  if (!u.exe) return { error: 'no-uninstaller' };
  const exe = trimSlash(u.exe);
  if (!isPlainPath(exe) && !/^[\w.\-]+\.exe$/i.test(exe)) return { error: 'bad-path' };
  if (/[`$]/.test(u.args)) return { error: 'bad-args' };
  return { file: exe, args: u.args, msiGuid: null };
}

// Best guess of the install folder when InstallLocation is empty: the folder of the uninstaller or icon, only if
// it is named after the program (so "C:\Windows\System32\rundll32.exe" never makes System32 the install folder).
function deriveInstallDir(app) {
  const loc = trimSlash(app.installLocation);
  if (loc && isPlainPath(loc)) return loc;
  const t = nameTokens(app.name, app.publisher, { keyName: app.keyName });
  const names = new Set([...t.strong, ...t.weak, t.publisher].filter(Boolean).map(norm));
  for (const src of [parseUninstallString(app.uninstallString).exe, String(app.displayIcon || '').replace(/,\s*-?\d+$/, '')]) {
    const exe = trimSlash(src);
    if (!isPlainPath(exe) || /msiexec|rundll32/i.test(exe)) continue;
    let dir = W.dirname(exe);
    if (/\\(uninstall|uninst|_uninst|bin|x64|x86)$/i.test(dir)) dir = W.dirname(dir);
    if (names.has(norm(W.basename(dir))) && !protectedRoot(dir, {})) return dir;
  }
  return '';
}

function profileRoots(ctx) {
  const home = trimSlash(ctx.userHome || process.env.USERPROFILE || '');
  const env = (k, d) => trimSlash(ctx[k] || process.env[k] || d);
  const pd = env('ProgramData', 'C:\\ProgramData');
  const roots = [home, home + '\\Desktop', home + '\\Documents', home + '\\Downloads', home + '\\Pictures', home + '\\Music', home + '\\Videos',
    home + '\\OneDrive', home + '\\Favorites', home + '\\Saved Games', home + '\\AppData', home + '\\AppData\\Local', home + '\\AppData\\Roaming',
    home + '\\AppData\\LocalLow', home + '\\AppData\\Local\\Programs', home + '\\AppData\\Local\\Temp', home + '\\AppData\\Local\\Packages',
    home + '\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu', home + '\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs',
    home + '\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup',
    env('ProgramFiles', 'C:\\Program Files'), env('ProgramFiles(x86)', 'C:\\Program Files (x86)'), pd,
    'C:\\Program Files\\Common Files', 'C:\\Program Files (x86)\\Common Files', 'C:\\Program Files\\WindowsApps',
    pd + '\\Microsoft\\Windows\\Start Menu', pd + '\\Microsoft\\Windows\\Start Menu\\Programs', pd + '\\Microsoft\\Windows\\Start Menu\\Programs\\Startup',
    'C:\\Users', 'C:\\Users\\Public', 'C:\\Users\\Public\\Desktop', 'C:\\Users\\Default'];
  return [...new Set(roots.filter(Boolean).map(lower))];
}

// Reason a path must never be touched, or null. Shared by every path-like kind.
function protectedRoot(p, ctx) {
  const l = lower(trimSlash(p));
  if (!isPlainPath(trimSlash(p))) return 'not-a-plain-path';
  if (/\\\.\.?(\\|$)/.test(l)) return 'relative-parts';
  if (/^[a-z]:$/.test(l)) return 'drive-root';
  const parts = l.split('\\');
  if (parts.length < 2 || !parts[1]) return 'drive-root';
  const win = lower(trimSlash(ctx.windir || process.env.windir || 'C:\\Windows'));
  if (l === win || l.startsWith(win + '\\') || /^[a-z]:\\windows(\\|$)/.test(l)) return 'windows';
  if (/^[a-z]:\\(\$recycle\.bin|system volume information|recovery|boot|perflogs|documents and settings|users|program files|program files \(x86\)|programdata|onedrivetemp)$/.test(l)) return 'system-folder';
  const kg = lower(trimSlash(ctx.kguardRoot || ROOT));
  if (l === kg || l.startsWith(kg + '\\') || /\\k guard(\\|$)/.test(l)) return 'k-guard';
  for (const r of profileRoots(ctx)) {
    if (l === r) return 'protected-folder';
    if (r.startsWith(l + '\\')) return 'contains-protected-folder';
  }
  if (parts.some((x, i) => i > 0 && (x === 'microsoft' || x === 'windows' || x === 'windowsapps') && i === parts.length - 1)) return 'generic-name';
  return null;
}

const isInside = (p, root) => { const a = lower(trimSlash(p)); const b = lower(trimSlash(root)); return !!b && (a === b || a.startsWith(b + '\\')); };

// Registry key that may be removed: under Software (HKCU/HKLM, WOW6432Node too), at least one specific level deep,
// never a generic vendor key; or the program's own Uninstall key.
function protectedRegKey(key, ctx) {
  const k = trimSlash(key).replace(/^HKEY_CURRENT_USER\\/i, 'HKCU\\').replace(/^HKEY_LOCAL_MACHINE\\/i, 'HKLM\\');
  if (!k || /[`$"\0-\x1f]/.test(k)) return 'not-a-plain-key';
  const l = lower(k);
  const un = /^hk(cu|lm)\\software\\(wow6432node\\)?microsoft\\windows\\currentversion\\uninstall\\([^\\]+)$/.exec(l);
  if (un) return (ctx.keyPath && lower(trimSlash(ctx.keyPath)) === l) ? null : 'other-uninstall-key';
  const m = /^hk(cu|lm)\\software\\(wow6432node\\)?(.+)$/.exec(l);
  if (!m) return 'outside-software';
  const segs = m[3].split('\\');
  if (segs.some((s) => !s)) return 'bad-key';
  if (segs.some((s) => GENERIC_NORM.has(norm(s)) && !(s === 'google' && ctx.publisherIsGoogle))) {
    // Software\Google\Chrome is fine when the program is Google's; Software\Microsoft\Anything never.
    if (segs[0] === 'microsoft' || segs[0] === 'classes' || segs[0] === 'policies' || segs[0] === 'wow6432node' || segs[0] === 'clients' || segs[0] === 'registeredapplications') return 'system-key';
    if (segs.length === 1) return 'generic-name';
    if (GENERIC_NORM.has(norm(segs[segs.length - 1]))) return 'generic-name';
  }
  return null;
}

// The one gate every leftover passes before it is shown ticked, and again before it is removed.
// ctx: { installDir, keyPath, userHome, otherInstallDirs: [], tokens, windir, kguardRoot }
function isSafeLeftover(item, ctx = {}) {
  const no = (reason) => ({ ok: false, checked: false, reason });
  if (!item || typeof item !== 'object') return no('bad-item');
  const kind = item.kind;
  const conf = ['high', 'medium', 'low'].includes(item.confidence) ? item.confidence : 'low';
  const yes = (extra) => ({ ok: true, checked: conf !== 'low' && !extra, reason: extra || null });
  const p = trimSlash(item.path);
  if (kind === 'folder' || kind === 'file' || kind === 'shortcut') {
    const r = protectedRoot(p, ctx);
    if (r) return no(r);
    const depth = p.split('\\').length - 1;
    const fromInstall = ctx.installDir && lower(p) === lower(trimSlash(ctx.installDir));
    if (depth < 2 && !fromInstall) return no('too-short');
    if (kind === 'folder') {
      if (GENERIC_NORM.has(norm(W.basename(p))) && !(fromInstall && depth >= 2)) return no('generic-name');
      if (item.otherProgram) return no('shared-with-other-program');
      for (const o of ctx.otherInstallDirs || []) if (o && isInside(o, p) && !isInside(p, o)) return no('contains-other-program');
      for (const o of ctx.otherInstallDirs || []) if (o && lower(trimSlash(o)) === lower(p) && !fromInstall) return no('other-program-folder');
      if (item.foreignExes) return yes('foreign-exes');
      if (depth < 2) return yes('short-path');
    }
    if (kind === 'shortcut' && !/\.(lnk|url)$/i.test(p) && !item.isFolder) return no('not-a-shortcut');
    return yes();
  }
  if (kind === 'regkey') { const r = protectedRegKey(p, ctx); return r ? no(r) : yes(); }
  if (kind === 'regvalue') {
    if (!/^hk(cu|lm)\\software\\(wow6432node\\)?microsoft\\windows\\currentversion\\(run|runonce)$/i.test(p)) return no('not-a-run-key');
    if (!item.name || /[\0-\x1f]/.test(item.name)) return no('bad-value-name');
    if (!ctx.installDir || !item.target || !isInside(item.target, ctx.installDir)) return yes('target-not-in-install-folder');
    return yes();
  }
  if (kind === 'task') {
    if (!/^\\/.test(p) || /^\\microsoft\\/i.test(p) || /[\0-\x1f`$"]/.test(p)) return no('system-task');
    if (item.target && /^[a-z]:\\windows\\/i.test(item.target)) return no('windows-target');
    return yes();
  }
  if (kind === 'service') {
    if (!/^[\w.\- ]{2,80}$/.test(p)) return no('bad-service-name');
    if (!item.target || /^[a-z]:\\windows\\/i.test(trimSlash(item.target))) return no('windows-service');
    if (!ctx.installDir || !isInside(item.target, ctx.installDir)) return no('target-not-in-install-folder');
    return yes();
  }
  if (kind === 'firewall') {
    if (!p || /[\0-\x1f`$"]/.test(p)) return no('bad-rule-name');
    if (!item.target || /^[a-z]:\\windows\\/i.test(trimSlash(item.target)) || /^system$/i.test(item.target)) return no('windows-rule');
    return yes();
  }
  return no('unknown-kind');
}

const KIND_AR = { folder: 'فولدرات', file: 'ملفات', shortcut: 'اختصارات', regkey: 'مفاتيح ريجستري', regvalue: 'تشغيل تلقائي', task: 'مهام مجدولة', service: 'خدمات', firewall: 'قواعد جدار الحماية' };
const KIND_ORDER = ['service', 'task', 'regvalue', 'firewall', 'shortcut', 'regkey', 'file', 'folder'];

// Judges every scanned item, drops unsafe ones, ticks the safe high/medium ones, groups them for the UI.
function judgeLeftovers(items, ctx) {
  const seen = new Set(); const kept = []; const refused = [];
  for (const it of items || []) {
    const id = it.kind + '|' + lower(trimSlash(it.path)) + '|' + lower(it.name || '');
    if (seen.has(id)) continue; seen.add(id);
    const j = isSafeLeftover(it, ctx);
    if (!j.ok) { refused.push(Object.assign({}, it, { refused: j.reason })); continue; }
    kept.push(Object.assign({}, it, { id: crypto.createHash('sha1').update(id).digest('hex').slice(0, 12), checked: j.checked, note: j.reason || undefined }));
  }
  // A folder inside another listed folder is covered by its parent.
  // A ticked parent covers its children; an unticked parent does not (the child may be the only safe part).
  const parents = kept.filter((x) => x.checked && (x.kind === 'folder' || (x.kind === 'shortcut' && x.isFolder)));
  const final = kept.filter((x) => !((x.kind === 'folder' || x.kind === 'file' || x.kind === 'shortcut') && parents.some((f) => f !== x && isInside(x.path, f.path) && lower(trimSlash(x.path)) !== lower(trimSlash(f.path)))));
  // Registry: a listed key covers its subkeys.
  const keys = final.filter((x) => x.kind === 'regkey' && x.checked);
  for (let i = final.length - 1; i >= 0; i--) { const x = final[i]; if (x.kind === 'regkey' && keys.some((k) => k !== x && lower(x.path).startsWith(lower(k.path) + '\\'))) final.splice(i, 1); }
  const groups = KIND_ORDER.map((k) => ({ kind: k, ar: KIND_AR[k], items: final.filter((x) => x.kind === k) })).filter((g) => g.items.length);
  return { items: final, groups, refused };
}

function judgeContext(app, scanOut = {}, programs = []) {
  const installDir = trimSlash(scanOut.installDir || deriveInstallDir(app));
  const me = lower(app.keyPath || '');
  const otherInstallDirs = programs.filter((p) => lower(p.keyPath || '') !== me).map((p) => trimSlash(p.installLocation)).filter((d) => d && isPlainPath(d) && !protectedRoot(d, {}));
  const t = nameTokens(app.name, app.publisher, { installLocation: installDir, keyName: app.keyName });
  return { installDir, keyPath: app.keyPath, userHome: scanOut.userHome || process.env.USERPROFILE, otherInstallDirs, tokens: t, publisherIsGoogle: t.publisherIsGoogle };
}

// ---------- runners (injectable) ----------

function runPsScript(script, params, timeout = 180000) {
  const cmd = `& ${psQuote(path.join(PS_DIR, script))} ` + Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== false)
    .map(([k, v]) => (v === true ? `-${k}` : `-${k} ${psQuote(v)}`)).join(' ');
  return new Promise((resolve) => execFile(PS, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(cmd, 'utf16le').toString('base64')],
    { windowsHide: true, timeout, maxBuffer: 32 * 1024 * 1024 }, (err, stdout, stderr) => resolve({ err, stdout: String(stdout || ''), stderr: String(stderr || '') })));
}
const parseJson = (s, fb) => { try { const i = s.indexOf('{'); return i < 0 ? fb : JSON.parse(s.slice(i)); } catch { return fb; } };

// Starts a program through Start-Process (so an uninstaller that needs admin gets its own UAC prompt) and
// waits for it and its children.
function runProcess(file, args) {
  const cmd = `try { $a = @{ FilePath = ${psQuote(file)}; Wait = $true; PassThru = $true; ErrorAction = 'Stop' }; ` +
    (args ? `$a.ArgumentList = ${psQuote(args)}; ` : '') + `$p = Start-Process @a; exit $p.ExitCode } catch { if ($_.Exception.Message -match 'canceled|cancelled|1223') { exit 1223 }; exit 9009 }`;
  return new Promise((resolve) => execFile(PS, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(cmd, 'utf16le').toString('base64')],
    { windowsHide: true, timeout: 3 * 3600 * 1000 }, (err) => resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0 })));
}

// ---------- API ----------

async function list(opts = {}) {
  const r = await (opts.runPs || runPsScript)('uninstall-scan.ps1', { List: true });
  const out = parseJson(r.stdout, { programs: [] });
  const seen = new Set(); const programs = [];
  for (const p of out.programs || []) {
    const c = classifyProgram(p);
    const dup = lower(p.name) + '|' + lower(p.version);
    if (!opts.all && (c.hidden || seen.has(dup))) continue;
    seen.add(dup);
    programs.push(Object.assign({}, p, { hidden: !!c.hidden, protected: !!c.protected, protectedReason: c.protected ? c.reason : undefined, hiddenReason: c.hidden ? c.reason : undefined }));
  }
  programs.sort((a, b) => lower(a.name).localeCompare(lower(b.name)));
  return programs;
}

function refuseApp(app, opts) {
  if (!app || !app.name) return 'no-app';
  const c = classifyProgram(app);
  if (c.protected && c.reason === 'k-guard') return 'k-guard';
  if (c.protected && !opts.allowProtected) return 'protected:' + c.reason;
  return null;
}

// Step (a): the program's own uninstaller. MSI 1605 = already gone, 3010/1641 = done, reboot needed.
async function runUninstaller(app, opts = {}) {
  const refused = refuseApp(app, opts); if (refused) return { ok: false, refused };
  const c = uninstallCommand(app, opts);
  if (c.error) return { ok: false, error: c.error };
  const r = await (opts.runProcess || runProcess)(c.file, c.args);
  const code = r.code;
  const ok = code === 0 || code === 3010 || code === 1641 || code === 1605;
  return { ok, code, rebootNeeded: code === 3010 || code === 1641, cancelled: code === 1602 || code === 1223, command: c };
}

// Step (b): leftovers, judged and grouped. Pass opts.programs (from list) so folders of other programs are spared.
async function scan(app, opts = {}) {
  const refused = refuseApp(app, opts); if (refused) return { ok: false, refused, items: [], groups: [] };
  const programs = opts.programs || await list({ all: true, runPs: opts.runPs }).catch(() => []);
  const installDir = deriveInstallDir(app);
  const t = nameTokens(app.name, app.publisher, { installLocation: installDir, keyName: app.keyName });
  const others = programs.filter((p) => lower(p.keyPath || '') !== lower(app.keyPath || '')).map((p) => trimSlash(p.installLocation)).filter((d) => d && isPlainPath(d));
  const r = await (opts.runPs || runPsScript)('uninstall-scan.ps1', {
    Name: app.name, Publisher: app.publisher || '', InstallLocation: installDir, KeyPath: app.keyPath || '',
    Names: t.strong.join('|'), WeakNames: t.weak.join('|'), PublisherName: t.publisher, OtherDirs: others.join('|')
  });
  const out = parseJson(r.stdout, null);
  if (!out) return { ok: false, error: (r.stderr || (r.err && r.err.message) || 'scan failed').slice(0, 300), items: [], groups: [] };
  const ctx = judgeContext(app, out, programs);
  const j = judgeLeftovers(out.items, ctx);
  return { ok: true, app: { name: app.name, keyPath: app.keyPath }, installDir: ctx.installDir, userSid: out.userSid, userHome: out.userHome, items: j.items, groups: j.groups, refused: j.refused, errors: out.errors || [] };
}

// Steps (a)+(b). opts.force skips the vendor uninstaller (missing or broken).
async function uninstall(app, opts = {}) {
  const refused = refuseApp(app, opts); if (refused) return { ok: false, refused };
  let vendor = { skipped: true };
  if (!opts.force) {
    vendor = await runUninstaller(app, opts);
    if (vendor.cancelled) return { ok: false, vendor, cancelled: true };
  }
  const leftovers = await scan(app, opts);
  return { ok: true, vendor, leftovers };
}

function writePlan(app, scanResult, selected) {
  const ts = new Date().toISOString().replace(/[:.]/g, '-');
  const plan = { version: 1, created: new Date().toISOString(), app: { name: app.name, publisher: app.publisher || '', keyPath: app.keyPath || '' },
    installDir: scanResult.installDir || '', userSid: scanResult.userSid || '', userHome: scanResult.userHome || process.env.USERPROFILE || '',
    otherDirs: (scanResult.otherDirs || []), items: selected.map((x) => ({ kind: x.kind, path: x.path, name: x.name, target: x.target, confidence: x.confidence })) };
  const dir = dataDir(); fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `uninstall-plan-${ts}.json`);
  const text = JSON.stringify(plan, null, 1);
  fs.writeFileSync(file, text, 'utf8');
  return { file, hash: crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex').toUpperCase(), backup: path.join(backupRoot(), ts) };
}

// Step (d): removes only the ticked items, elevated. items = scan().items filtered to what the user ticked.
async function clean(app, items, opts = {}) {
  if (typeof opts.runElevated !== 'function') throw new Error('runElevated required');
  const refused = refuseApp(app, opts); if (refused) return { ok: false, refused };
  const scanResult = opts.scanResult || {};
  const ctx = judgeContext(app, scanResult, opts.programs || []);
  const selected = (items || []).filter((x) => isSafeLeftover(x, ctx).ok);
  if (!selected.length) return { ok: false, error: 'nothing-selected' };
  const plan = writePlan(app, Object.assign({ installDir: ctx.installDir }, scanResult), selected);
  try {
    const r = await opts.runElevated('uninstall-clean', ['-Plan', plan.file, '-PlanHash', plan.hash, '-Backup', plan.backup]);
    return { ok: r.code === 0, partial: r.code === 2, declined: !!r.declined, code: r.code, backup: plan.backup, report: r.report || null };
  } finally { try { fs.rmSync(plan.file, { force: true }); } catch { } }
}

// Undo: moves the backed-up folders and files back, imports the .reg exports, re-creates tasks and values.
async function restore(backupDir, opts = {}) {
  if (typeof opts.runElevated !== 'function') throw new Error('runElevated required');
  if (!isInside(backupDir, backupRoot()) || lower(trimSlash(backupDir)) === lower(backupRoot())) return { ok: false, refused: 'not-a-backup' };
  const r = await opts.runElevated('uninstall-clean', ['-Restore', backupDir]);
  return { ok: r.code === 0, partial: r.code === 2, declined: !!r.declined, code: r.code, report: r.report || null };
}

function listBackups() {
  const root = backupRoot(); const out = [];
  let names = []; try { names = fs.readdirSync(root); } catch { return out; }
  for (const n of names) {
    try { const m = JSON.parse(fs.readFileSync(path.join(root, n, 'manifest.json'), 'utf8').replace(/^\uFEFF/, '')); out.push({ dir: path.join(root, n), app: m.app, created: m.created, restored: !!m.restored, count: (m.done || []).length }); } catch { }
  }
  return out.sort((a, b) => String(b.created).localeCompare(String(a.created)));
}

module.exports = {
  // pure
  isSafeLeftover, nameTokens, parseUninstallString, uninstallCommand, classifyProgram, deriveInstallDir, protectedRoot, protectedRegKey,
  judgeLeftovers, judgeContext, cleanName, cleanPublisher, psQuote, isPlainPath, GENERIC, KIND_AR,
  // async
  list, scan, runUninstaller, uninstall, clean, restore, listBackups, runPsScript, runProcess, backupRoot
};
