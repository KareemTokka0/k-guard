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
  let st; try { st = fs.statSync(full); } catch { return false; }
  const key = `${lower(full)}|${st.size}|${st.mtimeMs}`;
  let sha = hashCache.get(key);
  if (!sha) { try { sha = await sha256File(full); } catch { return false; } hashCache.set(key, sha); if (hashCache.size > 2000) hashCache.clear(); }
  return lower(want) === sha;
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
async function verifyInstall(installDir, version, opts = {}) {
  if (!version) return { ok: false, reason: 'not-installed' };
  const files = await manifest(version, opts);
  if (!files) return { ok: false, version, reason: 'no-manifest' };
  const listed = new Set(Object.keys(files).map(lower));
  let found = []; try { found = fs.readdirSync(installDir, { recursive: true }).filter((n) => PROGRAM_FILE.test(n)); } catch { return { ok: false, version, reason: 'unreadable' }; }
  for (const n of found) {
    const rel = lower(String(n).split(path.sep).join('/'));
    if (!listed.has(rel) && !INSTALL_EXTRA.has(rel)) return { ok: false, version, reason: 'extra', file: n };
  }
  const exes = [];
  for (const rel of Object.keys(files).filter((r) => PROGRAM_FILE.test(r))) {
    const full = path.join(installDir, ...rel.split('/'));
    if (!fs.existsSync(full)) continue; // an optional part not installed is not a risk
    if (!(await isOfficialFile(full, installDir, version, opts))) return { ok: false, version, reason: 'changed', file: rel };
    if (/\.exe$/i.test(rel)) exes.push(full);
  }
  return { ok: true, version, exes };
}

// A trust check bound to this PC's K Downloader: localAppData of the user, and a way to read the exe's version
// (the worker's 'version' call). Re-reads the version every 10 minutes (updates).
function createTrust({ localAppData, readVersion, fetcher } = {}) {
  const installDir = path.join(localAppData || process.env.LOCALAPPDATA || '', 'Programs', 'K Downloader');
  let info = { at: 0, version: null };
  async function version() {
    if (Date.now() - info.at < 10 * 60000) return info.version;
    let v = null;
    try { const r = await readVersion(path.join(installDir, 'K Downloader.exe')); v = (/(\d+\.\d+\.\d+)/.exec(String((r && (r.product || r.file)) || '')) || [])[1] || null; } catch { /* not installed */ }
    info = { at: Date.now(), version: v };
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

module.exports = { REPO, INSTALLER, verifyInstaller, verifyInstall, manifest, isOfficialFile, isOfficialFolder, createTrust, sha256File, _cache: cache };
