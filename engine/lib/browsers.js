'use strict';
// Browser protection: what is installed inside Chrome and Edge, read from the profile folders (no browser API, no
// password files). Flags extensions that did not come from the official store, extensions that can read every
// site together with cookies / traffic / other programs, and browser shortcuts changed to load a hidden extension
// (a stealer trick: --load-extension in the Chrome shortcut).
const fs = require('fs');
const path = require('path');
const os = require('os');

// uBlock Origin Lite (Raymond Hill, open source, no data collection). Chrome Web Store ID.
const UBOL_CHROME = 'ddkjiahejlhfcafbddmgiahcphecmpfh';
const LOCAL = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
const BROWSERS = [
  { id: 'chrome', name: 'Google Chrome', root: path.join(LOCAL, 'Google', 'Chrome', 'User Data'), store: /clients2\.google\.com|chromewebstore/i },
  { id: 'edge', name: 'Microsoft Edge', root: path.join(LOCAL, 'Microsoft', 'Edge', 'User Data'), store: /edge\.microsoft\.com|clients2\.google\.com/i }
];
const BROAD = /^(<all_urls>|\*:\/\/\*\/\*|https?:\/\/\*\/\*)$/;
const POWERFUL = { cookies: 'الكوكيز (جلسات الدخول)', webRequest: 'كل اللي بتبعته وبتستقبله', debugger: 'التحكم الكامل في الصفحات', nativeMessaging: 'تشغيل برامج على الجهاز', proxy: 'تحويل النت بتاعك', clipboardRead: 'قراية الحافظة', management: 'تقفيل إضافات تانية', declarativeNetRequestWithHostAccess: 'تغيير الصفحات' };
// Chrome's own components and well-known store extensions are not reported.
const QUIET = new Set(['nmmhkkegccagdldgiimedpiccmgmieda', 'ghbmnnjooekpmoecnnnilnnbdlolhkhi', 'mhjfbmdgcfjbbpaeojofohoefgiehjai', 'neajdppkdcdipfabeoofebfddakdcjhd', 'fignfifoniblkonapihmkfakmlgkbkcf', UBOL_CHROME]);

const readJson = (f) => { try { return JSON.parse(fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; } };
function profiles(root) {
  let names = []; try { names = fs.readdirSync(root); } catch { return []; }
  return names.filter((n) => n === 'Default' || /^Profile \d+$/.test(n)).map((n) => path.join(root, n));
}
function localName(dir, m) {
  const msg = /^__MSG_(.+)__$/.exec(m.name || '');
  if (!msg) return m.name || '';
  for (const loc of [m.default_locale, 'en', 'en_US', 'ar'].filter(Boolean)) {
    const j = readJson(path.join(dir, '_locales', loc, 'messages.json'));
    if (j) { const k = Object.keys(j).find((x) => x.toLowerCase() === msg[1].toLowerCase()); if (k && j[k].message) return j[k].message; }
  }
  return m.name;
}

// Extensions whose maker sold browsing data (FTC order against Avast, 2024: data from its browser extensions).
const DATA_SELLERS = /^(avast|avg) (online security|secureprivacy|safeprice)/i;
// Extensions the user trusted with an administrator approval (admin-only file, malware cannot add to it).
const TRUST_FILE = path.join(process.env.ProgramData || 'C:\\ProgramData', 'K Guard', 'trusted-extensions.json');
const trusted = () => { const j = readJson(TRUST_FILE); return new Set((Array.isArray(j) ? j : []).map((x) => String(x.id || x))); };

// One extension -> finding (pure, tested).
function judgeExtension(x, trust = new Set()) {
  if (trust.has(x.id)) return { ...x, severity: 'ok', trusted: true, reasons: [] };
  const reasons = [];
  if (DATA_SELLERS.test(String(x.name || ''))) reasons.push({ code: 'EXT_DATA_SELLER', sev: 'warn', ar: 'الشركة اللي عاملاها اتغرّمت سنة 2024 (FTC الأمريكية) لأنها باعت بيانات التصفح اللي إضافاتها جمعتها. K Guard بيقفل الإعلانات والتتبع بداله' });
  if (x.unpacked) reasons.push({ code: 'EXT_UNPACKED', sev: 'critical', ar: 'متسطبة من فولدر على الجهاز مش من المتجر. برامج السرقة بتزرع إضافات بالطريقة دي عشان تسرق جلسات الدخول' });
  else if (!x.fromStore) reasons.push({ code: 'EXT_NOT_STORE', sev: 'danger', ar: 'مش جاية من متجر كروم أو إيدج الرسمي' });
  const perms = [...(x.permissions || []), ...(x.hosts || [])];
  const broad = perms.some((p) => BROAD.test(String(p)));
  const power = perms.filter((p) => POWERFUL[p]).map((p) => POWERFUL[p]);
  if (broad && power.length) reasons.push({ code: 'EXT_POWERFUL', sev: 'warn', ar: `تقدر تشوف كل المواقع اللي بتفتحها، ومعاها: ${power.join('، ')}. اتأكد إنك إنت اللي سطّبتها وإنك محتاجها` });
  const sev = reasons.some((r) => r.sev === 'critical') ? 'critical' : reasons.some((r) => r.sev === 'danger') ? 'danger' : reasons.length ? 'warn' : 'ok';
  return { ...x, severity: sev, reasons };
}

function listExtensions() {
  const out = []; const trust = trusted();
  for (const b of BROWSERS) {
    for (const prof of profiles(b.root)) {
      const prefs = readJson(path.join(prof, 'Secure Preferences')) || {};
      const prefs2 = readJson(path.join(prof, 'Preferences')) || {};
      const settings = Object.assign({}, ((prefs2.extensions || {}).settings) || {}, ((prefs.extensions || {}).settings) || {});
      const extDir = path.join(prof, 'Extensions');
      const ids = new Set(Object.keys(settings));
      try { for (const id of fs.readdirSync(extDir)) ids.add(id); } catch { }
      for (const id of ids) {
        if (!/^[a-p]{32}$/.test(id)) continue;
        const s = settings[id] || {};
        if (s.location === 5 || s.location === 10 || s.was_installed_by_default || s.was_installed_by_oem) continue; // components, defaults
        let dir = s.path && path.isAbsolute(s.path) ? s.path : null;
        if (!dir) { try { const vers = fs.readdirSync(path.join(extDir, id)).sort(); if (vers.length) dir = path.join(extDir, id, vers[vers.length - 1]); } catch { } }
        const m = (dir && readJson(path.join(dir, 'manifest.json'))) || s.manifest || null;
        if (!m || m.theme) continue;
        const unpacked = s.location === 4 || (!!s.path && path.isAbsolute(s.path) && !String(s.path).toLowerCase().startsWith(extDir.toLowerCase()));
        const fromStore = s.from_webstore === true || b.store.test(String(m.update_url || '')) || s.location === 3 || s.location === 6 || s.location === 9;
        const perms = (m.permissions || []).filter((p) => typeof p === 'string');
        const hosts = [...(m.host_permissions || []), ...((m.content_scripts || []).flatMap((c) => c.matches || []))];
        if (QUIET.has(id) && !unpacked) continue;
        out.push(judgeExtension({ browser: b.id, browserName: b.name, profile: path.basename(prof), id, name: dir ? localName(dir, m) : m.name, version: m.version, enabled: s.state !== 0 && !(s.disable_reasons && (Array.isArray(s.disable_reasons) ? s.disable_reasons.length : s.disable_reasons)), unpacked, fromStore, forced: s.location === 3 || s.location === 9 || s.location === 10, path: unpacked ? s.path : null, permissions: perms, hosts: [...new Set(hosts)].slice(0, 20) }, trust));
      }
    }
  }
  const rank = { critical: 0, danger: 1, warn: 2, ok: 3 };
  return out.sort((a, b) => rank[a.severity] - rank[b.severity] || String(a.name).localeCompare(String(b.name)));
}

// Shortcut that starts a browser with a hidden extension or a remote-debugging port (both used by stealers).
function judgeShortcut(file, target, args) {
  if (!/\\(chrome|msedge|brave|opera|vivaldi)\.exe$/i.test(String(target || ''))) return null;
  const a = String(args || '');
  if (/--load-extension|--remote-debugging-port|--remote-allow-origins|--disable-extensions-except/i.test(a)) {
    return { file, target, args: a.slice(0, 300), severity: 'critical', ar: 'الاختصار ده بيفتح المتصفح ومعاه إضافة مخفية أو باب تحكم من بعيد. دي طريقة معروفة لبرامج السرقة' };
  }
  return null;
}
function shortcutPlaces() {
  const home = os.homedir(); const app = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const pd = process.env.ProgramData || 'C:\\ProgramData';
  return [path.join(home, 'Desktop'), path.join(process.env.PUBLIC || 'C:\\Users\\Public', 'Desktop'), path.join(app, 'Microsoft', 'Windows', 'Start Menu', 'Programs'), path.join(pd, 'Microsoft', 'Windows', 'Start Menu', 'Programs'), path.join(app, 'Microsoft', 'Internet Explorer', 'Quick Launch', 'User Pinned', 'TaskBar')];
}
async function checkShortcuts(worker) {
  const found = [];
  for (const dir of shortcutPlaces()) {
    let names = []; try { names = fs.readdirSync(dir); } catch { continue; }
    for (const n of names) {
      if (!/\.lnk$/i.test(n) || !/chrome|edge|brave|opera|vivaldi|browser|متصفح/i.test(n)) continue;
      const f = path.join(dir, n);
      try { const l = await worker.call('lnk', { path: f }, 8000); const j = judgeShortcut(f, l && l.target, l && l.args); if (j) found.push(j); } catch { }
    }
  }
  return found;
}

module.exports = { listExtensions, judgeExtension, judgeShortcut, checkShortcuts, UBOL_CHROME, BROWSERS, TRUST_FILE };
