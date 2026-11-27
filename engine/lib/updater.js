'use strict';
// Software updater: asks winget (Windows' own package manager) which installed programs have a newer version.
// Old browsers, archivers, PDF readers and chat apps are how attackers get in (WinRAR CVE-2025-8088, Chrome
// zero-days), so those are flagged "update now". Updating runs only when the user clicks, one program at a time.
const path = require('path');
const { execFile } = require('child_process');
const { record, DATA_DIR, readJson, writeJson } = require('./core');

const CACHE = path.join(DATA_DIR, 'updates.json');
// Programs that open files or web content from strangers: an old version is an open door.
const RISKY = [
  /^Google\.Chrome/i, /^Mozilla\.Firefox/i, /^Microsoft\.Edge$/i, /^Brave\./i, /^Opera\./i, /^Vivaldi\./i,
  /^7zip\./i, /^RARLab\.WinRAR/i, /^Bandisoft\./i, /^Adobe\.Acrobat/i, /^Foxit\./i, /^SumatraPDF/i,
  /^VideoLAN\.VLC/i, /^Telegram\./i, /^WhatsApp/i, /^Discord\./i, /^Zoom\./i, /^SlackTechnologies/i,
  /^Git\.Git$/i, /^OpenJS\.NodeJS/i, /^Python\.Python/i, /^Oracle\.JavaRuntime|^Oracle\.JDK|^EclipseAdoptium/i,
  /^Valve\.Steam/i, /^Notepad\+\+/i, /^Tonec\.InternetDownloadManager/i, /^AnyDesk/i, /^TeamViewer/i,
  /^Microsoft\.VCRedist/i, /^Microsoft\.DotNet\.(Runtime|DesktopRuntime|AspNetCore)/i, /^Microsoft\.Teams/i,
  /^Microsoft\.Office/i, /^Microsoft\.PowerShell$/i, /^PuTTY/i, /^WinSCP/i, /^FileZilla/i, /^qBittorrent/i
];
const ID_RE = /^[A-Za-z0-9][\w.+-]*$/;

function winget(args, timeout) {
  return new Promise((resolve) => execFile('winget.exe', args, { windowsHide: true, timeout, maxBuffer: 8 * 1024 * 1024, encoding: 'utf8' },
    (err, out, errOut) => resolve({ code: err ? (typeof err.code === 'number' ? err.code : -1) : 0, out: String(out || ''), err: String(errOut || '') })));
}

// winget prints a fixed-width table. Column starts come from the header line ("Name Id Version Available Source").
function parseTable(text) {
  const lines = String(text).replace(/\r/g, '').split('\n').map((l) => l.replace(/^.*\u0008/, '')); // spinner leftovers
  const h = lines.findIndex((l) => /^Name\s+Id\s+Version\s+Available/.test(l.trim()));
  if (h < 0) return [];
  const head = lines[h].slice(lines[h].indexOf('Name'));
  const cols = ['Id', 'Version', 'Available', 'Source'].map((c) => head.search(new RegExp('\\b' + c + '\\b')));
  const out = [];
  for (const raw of lines.slice(h + 2)) {
    const l = raw.slice(lines[h].indexOf('Name'));
    if (!l.trim() || /^-+$/.test(l.trim()) || /upgrades? available|package\(s\)|require explicit/i.test(l)) { if (/require explicit/i.test(l)) break; continue; }
    const cut = (a, b) => l.slice(a, b < 0 ? undefined : b).trim();
    const id = cut(cols[0], cols[1]);
    if (!ID_RE.test(id)) continue; // a name with wide characters shifted the row: skip rather than guess
    out.push({ name: cut(0, cols[0]) || id, id, version: cut(cols[1], cols[2]), available: cut(cols[2], cols[3]), source: cols[3] < 0 ? '' : cut(cols[3], -1), risky: RISKY.some((r) => r.test(id)) });
  }
  return out;
}

async function check() {
  const r = await winget(['upgrade', '--disable-interactivity'], 240000);
  const apps = parseTable(r.out);
  const res = { time: new Date().toISOString(), ok: r.code === 0 || apps.length > 0, apps, risky: apps.filter((a) => a.risky).length };
  if (!res.ok) res.error = (r.err || r.out).trim().slice(-300);
  try { writeJson(CACHE, res); } catch { }
  record('updates', res.risky ? 'warn' : 'info', { action: 'checked', count: apps.length, risky: res.risky });
  return res;
}
function last() { return readJson(CACHE, null); }

// One program, on the user's click. The publisher's own installer runs silently; some ask for admin (UAC).
async function update(id) {
  if (!ID_RE.test(String(id || ''))) return { ok: false, reason: 'bad-id' };
  const known = (last() || { apps: [] }).apps.find((a) => a.id === id);
  if (!known) return { ok: false, reason: 'not-listed' };
  const r = await winget(['upgrade', '--id', id, '--exact', '--silent', '--disable-interactivity', '--accept-package-agreements', '--accept-source-agreements'], 900000);
  const ok = r.code === 0;
  record('updates', ok ? 'info' : 'warn', { action: ok ? 'updated' : 'update-failed', id, name: known.name, from: known.version, to: known.available, code: r.code });
  if (ok) { const c = last(); if (c) { c.apps = c.apps.filter((a) => a.id !== id); c.risky = c.apps.filter((a) => a.risky).length; try { writeJson(CACHE, c); } catch { } } }
  return { ok, code: r.code, tail: ok ? '' : (r.out + r.err).trim().split('\n').slice(-3).join('\n') };
}

module.exports = { check, last, update, parseTable, RISKY };
