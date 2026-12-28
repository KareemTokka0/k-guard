'use strict';
// K family: K Guard and K Downloader come from the same maker, so K Guard must not stand in K Downloader's way,
// without ever trusting a name (any malware can call itself "K Downloader"). Trust comes from the official
// releases on GitHub:
//   - an installer is K Downloader's when its SHA-256 equals the one published in that version's latest.json;
//   - a file of an installed K Downloader is official when its SHA-256 equals the one in that version's
//     files.json (published by every release from 3.13.1 on: every exe, dll, script and extension file).
// Everything K Downloader downloads is still checked like any other file: only its own program files are trusted.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const REPO = 'KareemTokka0/k-downloader';
const RELEASE = (version, file) => `https://github.com/${REPO}/releases/download/v${version}/${file}`;
// "K Downloader Setup 3.13.0.exe" (local build) or "K-Downloader-Setup-3.13.0.exe" (GitHub, updater).
const INSTALLER = /^k[- ]downloader[- ]setup[- ](\d{1,3}\.\d{1,3}\.\d{1,3})\.exe$/i;

const lower = (s) => String(s || '').toLowerCase();
const cache = new Map(); // url -> { at, data }
async function fetchJson(url, fetcher) {
  const c = cache.get(url);
  if (c && Date.now() - c.at < 6 * 3600000) return c.data;
  const get = fetcher || (async (u) => { const r = await fetch(u, { redirect: 'follow', signal: AbortSignal.timeout(15000) }); if (!r.ok) throw new Error('http ' + r.status); return r.json(); });
  const data = await get(url).catch(() => null);
  // A miss is cached for 10 minutes only (no hammering GitHub, but a version published a minute later, or a
  // network hiccup, does not stay "unofficial" for hours).
  cache.set(url, { at: data ? Date.now() : Date.now() - 6 * 3600000 + 10 * 60000, data });
  return data;
}
function sha256File(file) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    fs.createReadStream(file).on('data', (d) => h.update(d)).on('end', () => resolve(h.digest('hex'))).on('error', reject);
  });
}

// { ok, version, sha256, reason } for an installer file.
async function verifyInstaller(file, { fetcher } = {}) {
  const m = INSTALLER.exec(path.basename(String(file || '')));
  if (!m) return { ok: false, reason: 'not-an-installer-name' };
  // Right after an ASR block Defender may still hold the file for its own scan: try again for ~15 seconds.
  let sha = null;
  for (let i = 0; i < 6 && !sha; i++) {
    try { sha = await sha256File(file); } catch { await new Promise((r) => setTimeout(r, i ? 3000 : 1000)); }
  }
  if (!sha) return { ok: false, reason: 'unreadable' };
  const latest = await fetchJson(RELEASE(m[1], 'latest.json'), fetcher);
  if (!latest || !/^[a-f0-9]{64}$/i.test(latest.sha256 || '')) return { ok: false, version: m[1], sha256: sha, reason: 'no-official-release' };
  return lower(latest.sha256) === sha ? { ok: true, version: m[1], sha256: sha } : { ok: false, version: m[1], sha256: sha, reason: 'checksum-differs' };
}

// The published file list of one installed version: { "<relative path>": "<sha256>" }, or null.
async function manifest(version, { fetcher } = {}) {
  if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(String(version || ''))) return null;
  const j = await fetchJson(RELEASE(version, 'files.json'), fetcher);
  return j && j.files && typeof j.files === 'object' ? j.files : null;
}

// Is this file part of the official K Downloader installed in installDir (version = its version)?
const hashCache = new Map(); // path|size|mtime -> sha
async function isOfficialFile(file, installDir, version, opts = {}) {
  const root = path.resolve(installDir) + path.sep;
  const full = path.resolve(String(file || ''));
  if (!lower(full).startsWith(lower(root))) return false;
  const files = await manifest(version, opts);
  if (!files) return false;
  const rel = full.slice(root.length).split(path.sep).join('/');
  const want = files[rel] || files[lower(rel)];
  if (!want) return false;
  const sha = await shaOf(full);
  return typeof sha === 'string' && lower(want) === sha;
}
// The file's SHA-256, null when it is not there, or the error code when it is there but cannot be read now.
async function shaOf(full) {
  let st; try { st = fs.statSync(full); } catch { return null; }
  const key = `${lower(full)}|${st.size}|${st.mtimeMs}`;
  let sha = hashCache.get(key);
  if (!sha) { try { sha = await sha256File(full); } catch (e) { return { unreadable: e.code || 'error' }; } hashCache.set(key, sha); if (hashCache.size > 2000) hashCache.clear(); }
  return sha;
}

// Every file in a folder (the K Downloader browser extension) is official: none extra, none changed.
async function isOfficialFolder(dir, installDir, version, opts = {}) {
  let names; try { names = fs.readdirSync(dir, { recursive: true }).filter((n) => { try { return fs.statSync(path.join(dir, n)).isFile(); } catch { return false; } }); } catch { return false; }
  if (!names.length || names.length > 400) return false;
  for (const n of names) if (!(await isOfficialFile(path.join(dir, n), installDir, version, opts))) return false;
  return true;
}

// The whole installed K Downloader: every program file (.exe, .dll, .node) the release lists matches its checksum,
// and the install folder holds no program file the release does not list (NSIS writes its own uninstaller at install
// time, so that one name is expected). Only then may its folders get Defender exclusions.
// { ok, version, exes (full paths of the official .exe files), reason, file }
const PROGRAM_FILE = /\.(exe|dll|node)$/i;
const INSTALL_EXTRA = new Set(['uninstall k downloader.exe']);
// reason: 'not-installed' only when its exe is really gone; 'unsure' when something could not be read or looks half
// written (an update in progress): that is never a reason to take anything away.
async function verifyInstall(installDir, version, opts = {}) {
  if (!fs.existsSync(path.join(installDir, 'K Downloader.exe'))) return { ok: false, reason: 'not-installed' };
  if (!version) return { ok: false, reason: 'unsure', detail: 'no-version' };
  const files = await manifest(version, opts);
  if (!files) return { ok: false, version, reason: 'no-manifest' };
  const listed = new Set(Object.keys(files).map(lower));
  let found = []; try { found = fs.readdirSync(installDir, { recursive: true }).filter((n) => PROGRAM_FILE.test(n)); } catch { return { ok: false, version, reason: 'unsure', detail: 'folder-unreadable' }; }
  // An installer or updater writing files right now: look again later.
  const fresh = found.some((n) => { try { return Date.now() - fs.statSync(path.join(installDir, n)).mtimeMs < 5 * 60000; } catch { return true; } });
  if (fresh) return { ok: false, version, reason: 'unsure', detail: 'being-written' };
  for (const n of found) {
    const rel = lower(String(n).split(path.sep).join('/'));
    if (!listed.has(rel) && !INSTALL_EXTRA.has(rel)) return { ok: false, version, reason: 'extra', file: n };
  }
  const exes = [];
  for (const rel of Object.keys(files).filter((r) => PROGRAM_FILE.test(r))) {
    const full = path.join(installDir, ...rel.split('/'));
    if (!fs.existsSync(full)) continue; // an optional part not installed is not a risk
    const sha = await shaOf(full); const want = lower(files[rel]);
    if (sha && typeof sha === 'object') return { ok: false, version, reason: 'unsure', detail: 'unreadable:' + sha.unreadable, file: rel };
    if (sha !== want) return { ok: false, version, reason: 'changed', file: rel };
    if (/\.exe$/i.test(rel)) exes.push(full);
  }
  return { ok: true, version, exes };
}

// "version" of K Downloader's package.json, read from the asar archive's own index. null when it cannot be read.
function asarVersion(file) {
  let fd; try { fd = fs.openSync(file, 'r'); } catch { return null; }
  try {
    const h = Buffer.alloc(16); if (fs.readSync(fd, h, 0, 16, 0) !== 16) return null;
    const size = h.readUInt32LE(4); const len = h.readUInt32LE(12); if (len > 64 << 20 || size < len) return null;
    const j = Buffer.alloc(len); fs.readSync(fd, j, 0, len, 16); const e = JSON.parse(j.toString('utf8')).files['package.json'];
    if (!e || !Number.isInteger(e.size) || e.size > 1 << 20) return null;
    const b = Buffer.alloc(e.size); fs.readSync(fd, b, 0, e.size, 8 + size + Number(e.offset)); const p = JSON.parse(b.toString('utf8'));
    return p.name === 'k-downloader' && /^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(p.version) ? p.version : null;
  } catch { return null; } finally { fs.closeSync(fd); }
}

// What to do with the Defender entries K Guard made for K Downloader, after one check. Contract.
// Requires: prev, what K Guard added before; verdict from verifyInstall; doubt, a negative verdict seen before.
// Ensures: an entry is taken away only when the same negative verdict ("changed", "extra", or a really missing
// program) was seen twice at least 5 minutes apart; "unsure" and a GitHub that does not answer keep everything; a
// good verdict puts back whatever is missing. Entries K Guard did not make are never in any list it returns.
function plan(prev, verdict, doubt, now = Date.now()) {
  const keep = { action: 'keep', doubt: null };
  if (verdict.ok) return { action: 'trust', doubt: null };
  if (verdict.reason === 'unsure' || verdict.reason === 'no-manifest') return { ...keep, doubt };
  const had = (prev.asr || []).length + (prev.cfa || []).length; if (!had) return keep;
  const same = doubt && doubt.reason === verdict.reason && doubt.version === (verdict.version || null);
  if (!same) return { action: 'wait', doubt: { reason: verdict.reason, version: verdict.version || null, since: now } };
  return now - doubt.since >= 5 * 60000 ? { action: 'remove', doubt: null } : { action: 'wait', doubt };
}

// A trust check bound to this PC's K Downloader: localAppData of the user, and a way to read the exe's version
// (the worker's 'version' call). Re-reads the version every 10 minutes (updates).
function createTrust({ localAppData, readVersion, fetcher } = {}) {
  const installDir = path.join(localAppData || process.env.LOCALAPPDATA || '', 'Programs', 'K Downloader');
  let info = { at: 0, version: null };
  async function version() {
    if (Date.now() - info.at < 10 * 60000) return info.version;
    let v = asarVersion(path.join(installDir, 'resources', 'app.asar'));
    if (!v && readVersion) { try { const r = await readVersion(path.join(installDir, 'K Downloader.exe')); v = (/(\d+\.\d+\.\d+)/.exec(String((r && (r.product || r.file)) || '')) || [])[1] || null; } catch { } }
    // Not found: not remembered, so the next check reads it again.
    info = { at: v ? Date.now() : 0, version: v };
    return v;
  }
  return {
    installDir,
    async file(p) { if (!lower(p).startsWith(lower(installDir) + '\\')) return false; const v = await version(); return v ? isOfficialFile(p, installDir, v, { fetcher }) : false; },
    async folder(d) { if (!lower(d).startsWith(lower(installDir) + '\\')) return false; const v = await version(); return v ? isOfficialFolder(d, installDir, v, { fetcher }) : false; },
    async install() { return verifyInstall(installDir, await version(), { fetcher }); },
    version
  };
}

module.exports = { plan, asarVersion, REPO, INSTALLER, verifyInstaller, verifyInstall, manifest, isOfficialFile, isOfficialFolder, createTrust, sha256File, _cache: cache };
