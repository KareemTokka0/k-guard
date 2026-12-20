'use strict';
// K Vault: the local password manager. One encrypted file (<DATA_DIR>\vault.kgv), opened only with the master
// password. The master is never stored; the derived key lives only in this process while the vault is unlocked.
//   key  = scrypt(master, 32-byte salt, N=2^17, r=8, p=1) -> 32 bytes
//   data = AES-256-GCM(key, fresh 12-byte IV per save, AAD = header) over the whole JSON entries array
// Malware that copies the file gets ciphertext it can only attack by guessing the master, and scrypt makes every
// guess cost ~128 MB of memory. Passwords and the master never go to record(), console or any file in plain text.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const core = require('./core');

const FILE = path.join(core.DATA_DIR, 'vault.kgv');
const BAK = FILE + '.bak';
const FORMAT = 'kguard-vault';
const FORMAT_VERSION = 1;
const MIN_MASTER = 12;
const LIMITS = { site: 200, url: 2048, username: 512, password: 1024, notes: 8192 };
const FIELDS = ['site', 'url', 'username', 'password', 'notes'];

// Production cost. Tests lower it with setKdfCost(); every vault stores its own parameters, so an old vault keeps
// opening after the default changes.
const options = { kdfN: 2 ** 17, kdfR: 8, kdfP: 1, autoLockMinutes: 10 };

// ---------- errors ----------
// The dashboard turns a thrown error into { error: message }, so the message is a short stable code.
function fail(code) { const e = new Error(code); e.code = code; return e; }

// ---------- crypto helpers ----------
function checkKdf(kdf) {
  // A tampered header must not make us burn gigabytes or accept a near-free KDF.
  const ok = kdf && kdf.name === 'scrypt' && Number.isInteger(kdf.N) && kdf.N >= 2 ** 10 && kdf.N <= 2 ** 20 &&
    (kdf.N & (kdf.N - 1)) === 0 && Number.isInteger(kdf.r) && kdf.r >= 1 && kdf.r <= 16 &&
    Number.isInteger(kdf.p) && kdf.p >= 1 && kdf.p <= 4 && kdf.keyLen === 32;
  if (!ok) throw fail('vault-damaged');
}
function deriveKey(master, salt, kdf) {
  checkKdf(kdf);
  const pw = Buffer.from(String(master).normalize('NFC'), 'utf8');
  const maxmem = 256 * kdf.N * kdf.r * kdf.p + 32 * 1024 * 1024;
  return new Promise((resolve, reject) => {
    crypto.scrypt(pw, salt, kdf.keyLen, { N: kdf.N, r: kdf.r, p: kdf.p, maxmem }, (err, key) => {
      pw.fill(0);
      if (err) reject(err); else resolve(key);
    });
  });
}
// The header is authenticated (GCM additional data), so changing the KDF parameters or salt breaks the tag.
function aad(h) { return Buffer.from(JSON.stringify([h.format, h.version, h.kdf.name, h.kdf.N, h.kdf.r, h.kdf.p, h.kdf.keyLen, h.salt]), 'utf8'); }

// Contract of seal and open. Requires: a 32-byte key, and entries that are plain JSON data.
// Ensures: open(key, seal(key, ...entries)) gives the same entries, and open never returns anything else: one changed
// bit in the data, its tag, the IV or the header (format, KDF cost, salt) is refused. "saved" is only a date to show
// and is not protected.
function seal(key, salt, kdf, entries) {
  const header = { format: FORMAT, version: FORMAT_VERSION, kdf, salt: salt.toString('base64') };
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(aad(header));
  const plain = Buffer.from(JSON.stringify(entries), 'utf8');
  let data;
  try { data = Buffer.concat([c.update(plain), c.final()]); } finally { plain.fill(0); }
  return { ...header, iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), data: data.toString('base64'), saved: new Date().toISOString() };
}
function open(key, env) {
  const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(env.iv, 'base64'));
  d.setAAD(aad(env));
  d.setAuthTag(Buffer.from(env.tag, 'base64'));
  let plain;
  try { plain = Buffer.concat([d.update(Buffer.from(env.data, 'base64')), d.final()]); }
  catch { throw fail('vault-bad-master'); } // wrong master and a tampered file look the same, on purpose
  try { const list = JSON.parse(plain.toString('utf8')); if (!Array.isArray(list)) throw fail('vault-damaged'); return list; }
  finally { plain.fill(0); }
}

function readEnvelope() {
  let env;
  try { env = JSON.parse(fs.readFileSync(FILE, 'utf8').replace(/^\uFEFF/, '')); } catch (e) { throw fail(e.code === 'ENOENT' ? 'vault-missing' : 'vault-damaged'); }
  if (!env || env.format !== FORMAT || env.version !== FORMAT_VERSION || typeof env.salt !== 'string' || typeof env.iv !== 'string' || typeof env.tag !== 'string' || typeof env.data !== 'string') throw fail('vault-damaged');
  const iv = Buffer.from(env.iv, 'base64'); const tag = Buffer.from(env.tag, 'base64'); const salt = Buffer.from(env.salt, 'base64');
  if (iv.length !== 12 || tag.length !== 16 || salt.length !== 32) throw fail('vault-damaged');
  checkKdf(env.kdf);
  return env;
}

// Atomic write: the new file is complete and flushed before it replaces the old one, and the old one is kept as
// vault.kgv.bak. A crash mid-save leaves either the old vault or the new one, never half of one.
function writeEnvelope(env) {
  const tmp = FILE + '.' + process.pid + '.tmp';
  const fd = fs.openSync(tmp, 'w');
  try { fs.writeSync(fd, JSON.stringify(env)); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  try {
    if (fs.existsSync(FILE)) fs.copyFileSync(FILE, BAK);
    // Windows refuses the rename while another program (antivirus, backup) has the vault open for a moment: try again
    // briefly, as core.writeJson does, instead of losing the save.
    for (let i = 0; ; i++) {
      try { fs.renameSync(tmp, FILE); break; } catch (e) {
        if (i >= 8 || !['EPERM', 'EBUSY', 'EACCES'].includes(e.code)) throw e;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25 * (i + 1));
      }
    }
  } catch (e) { try { fs.rmSync(tmp, { force: true }); } catch { } throw e; }
}

// ---------- the session (memory only) ----------
let S = null; // { key, salt, kdf, entries, lastUse, timer }
let failures = 0;
let nextTry = 0;

function idleMs() { return Math.max(1000, options.autoLockMinutes * 60000); }
function touch() {
  if (!S) return;
  S.lastUse = Date.now();
  clearTimeout(S.timer);
  S.timer = setTimeout(() => lock('idle'), idleMs());
  if (S.timer.unref) S.timer.unref();
}
function requireOpen() {
  if (!S) throw fail('vault-locked');
  // Timers can be late after sleep/hibernate: check the clock too.
  if (Date.now() - S.lastUse > idleMs()) { lock('idle'); throw fail('vault-locked'); }
  touch();
}
function startSession(key, salt, kdf, entries) {
  if (S) lock('replaced');
  S = { key, salt, kdf, entries, lastUse: Date.now(), timer: null };
  touch();
}
// Copy-on-write: memory changes only after the file write succeeded.
function commit(entries) {
  writeEnvelope(seal(S.key, S.salt, S.kdf, entries));
  S.entries = entries;
}

// Runs async vault operations one at a time (unlock, create, change master).
let chain = Promise.resolve();
function serial(fn) { const p = chain.then(fn, fn); chain = p.catch(() => {}); return p; }

// ---------- entries ----------
const clean = (v, max) => String(v == null ? '' : v).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').slice(0, max);
// A cut password or note looks saved but is useless or incomplete: refuse it instead, so the page can say so.
function refuseTooLong(input) { for (const f of ['password', 'notes']) if (String(input[f] == null ? '' : input[f]).length > LIMITS[f]) throw fail('vault-too-long-' + f); }
function siteFrom(url) { try { return new URL(url).hostname.replace(/^www\./, ''); } catch { return ''; } }
function normUrl(u) { return core.lower(String(u || '').trim()).replace(/\/+$/, ''); }
const dupKey = (e) => normUrl(e.url) + '\n' + core.lower(String(e.username || '').trim());
function publicEntry(e) {
  return { id: e.id, site: e.site, url: e.url, username: e.username, hasNotes: !!e.notes, created: e.created, updated: e.updated, breached: e.breached == null ? null : e.breached, checked: e.checked || null, passwordChanged: e.passwordChanged || null };
}
function makeEntry(input, now) {
  refuseTooLong(input);
  const e = { id: crypto.randomBytes(8).toString('hex'), created: now, updated: now, breached: null, checked: null };
  for (const f of FIELDS) e[f] = clean(input[f], LIMITS[f]);
  if (!e.site) e.site = siteFrom(e.url) || e.url || e.username;
  if (!e.password) throw fail('vault-no-password');
  return e;
}

// ---------- public API ----------
function exists() { return fs.existsSync(FILE); }
function isUnlocked() { return !!S && Date.now() - S.lastUse <= idleMs(); }
function status() {
  return { exists: exists(), unlocked: isUnlocked(), count: isUnlocked() ? S.entries.length : null, autoLockMinutes: options.autoLockMinutes, backup: fs.existsSync(BAK), waitSeconds: Math.max(0, Math.ceil((nextTry - Date.now()) / 1000)) };
}

function create(master) {
  return serial(async () => {
    if (exists()) throw fail('vault-exists');
    if (typeof master !== 'string' || [...master].length < MIN_MASTER) throw fail('vault-master-too-short');
    const kdf = { name: 'scrypt', N: options.kdfN, r: options.kdfR, p: options.kdfP, keyLen: 32 };
    const salt = crypto.randomBytes(32);
    const key = await deriveKey(master, salt, kdf);
    writeEnvelope(seal(key, salt, kdf, [])); // the file first: if this write fails, no "open" vault without a file
    startSession(key, salt, kdf, []);
    core.record('vault', 'info', { action: 'vault-created' });
    return { ok: true };
  });
}

function unlock(master) {
  return serial(async () => {
    const now = Date.now();
    if (now < nextTry) return { ok: false, reason: 'wait', waitSeconds: Math.ceil((nextTry - now) / 1000) };
    const env = readEnvelope();
    const salt = Buffer.from(env.salt, 'base64');
    const key = await deriveKey(String(master || ''), salt, env.kdf);
    let entries;
    try { entries = open(key, env); }
    catch (e) {
      key.fill(0);
      if (e.code !== 'vault-bad-master') throw e;
      failures++;
      // Slows down guessing through the dashboard: after 5 misses, 2s, 4s, 8s ... up to 5 minutes.
      if (failures >= 5) nextTry = Date.now() + Math.min(300000, 1000 * 2 ** (failures - 4));
      core.record('vault', failures >= 5 ? 'warn' : 'info', { action: 'unlock-failed', attempts: failures });
      return { ok: false, reason: 'bad-master', waitSeconds: Math.max(0, Math.ceil((nextTry - Date.now()) / 1000)) };
    }
    failures = 0; nextTry = 0;
    startSession(key, salt, env.kdf, entries);
    core.record('vault', 'info', { action: 'unlocked', count: entries.length });
    return { ok: true, count: entries.length };
  });
}

function lock(why) {
  if (!S) return { ok: true };
  clearTimeout(S.timer);
  S.key.fill(0);
  S.entries = null;
  S = null;
  core.record('vault', 'info', { action: 'locked', why: why || 'user' });
  return { ok: true };
}

function setAutoLock(minutes) {
  const m = Number(minutes);
  if (!(m > 0) || m > 24 * 60) throw fail('vault-bad-autolock');
  options.autoLockMinutes = m;
  touch();
  return options.autoLockMinutes;
}
function setKdfCost(N) {
  if (!Number.isInteger(N) || N < 2 ** 10 || N > 2 ** 20 || (N & (N - 1))) throw fail('vault-bad-kdf');
  options.kdfN = N;
}

function list() {
  requireOpen();
  return S.entries.map(publicEntry).sort((a, b) => a.site.localeCompare(b.site));
}
function get(id) {
  requireOpen();
  const e = S.entries.find((x) => x.id === id);
  if (!e) throw fail('vault-not-found');
  return { ...publicEntry(e), password: e.password, notes: e.notes };
}
function add(input) {
  requireOpen();
  const e = makeEntry(input || {}, new Date().toISOString());
  commit([...S.entries, e]);
  core.record('vault', 'info', { action: 'entry-added', count: S.entries.length });
  return publicEntry(e);
}
function update(id, patch) {
  requireOpen();
  const i = S.entries.findIndex((x) => x.id === id);
  if (i < 0) throw fail('vault-not-found');
  refuseTooLong(patch || {});
  const next = { ...S.entries[i] };
  for (const f of FIELDS) if (patch && patch[f] !== undefined) next[f] = clean(patch[f], LIMITS[f]);
  if (!next.password) throw fail('vault-no-password');
  if (next.password !== S.entries[i].password) { next.breached = null; next.checked = null; next.passwordChanged = new Date().toISOString(); }
  next.updated = new Date().toISOString();
  const entries = S.entries.slice(); entries[i] = next;
  commit(entries);
  core.record('vault', 'info', { action: 'entry-updated' });
  return publicEntry(next);
}
function remove(id) {
  requireOpen();
  if (!S.entries.some((x) => x.id === id)) throw fail('vault-not-found');
  commit(S.entries.filter((x) => x.id !== id));
  core.record('vault', 'info', { action: 'entry-removed', count: S.entries.length });
  return { ok: true };
}

function changeMaster(oldMaster, newMaster) {
  return serial(async () => {
    if (typeof newMaster !== 'string' || [...newMaster].length < MIN_MASTER) throw fail('vault-master-too-short');
    const env = readEnvelope();
    const oldKey = await deriveKey(String(oldMaster || ''), Buffer.from(env.salt, 'base64'), env.kdf);
    let entries;
    try { entries = open(oldKey, env); } catch (e) { if (e.code === 'vault-bad-master') return { ok: false, reason: 'bad-master' }; throw e; } finally { oldKey.fill(0); }
    // New salt, and the current default cost (so an old low-cost vault gets upgraded).
    const kdf = { name: 'scrypt', N: options.kdfN, r: options.kdfR, p: options.kdfP, keyLen: 32 };
    const salt = crypto.randomBytes(32);
    const key = await deriveKey(newMaster, salt, kdf);
    writeEnvelope(seal(key, salt, kdf, entries));
    startSession(key, salt, kdf, entries);
    core.record('vault', 'info', { action: 'master-changed' });
    return { ok: true };
  });
}

// Random password from crypto.randomInt, with at least one character of every chosen class. Look-alike characters
// (O/0, l/1/I) are left out so it can be typed from the screen.
function generate(opts = {}) {
  const length = Math.min(128, Math.max(8, Number.isInteger(opts.length) ? opts.length : 20));
  const symbols = opts.symbols !== false;
  const sets = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789'];
  if (symbols) sets.push('!@#$%^&*()-_=+[]{};:,.?');
  const all = sets.join('');
  const out = sets.map((s) => s[crypto.randomInt(s.length)]);
  while (out.length < length) out.push(all[crypto.randomInt(all.length)]);
  for (let i = out.length - 1; i > 0; i--) { const j = crypto.randomInt(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
  return out.join('');
}

// ---------- Chrome / Edge "Export passwords" CSV ----------
// RFC 4180: quoted fields may hold commas, doubled quotes and line breaks. Handles BOM and CRLF.
function parseCsv(text) {
  const s = String(text || '').replace(/^\uFEFF/, '');
  const rows = []; let row = []; let field = ''; let q = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === '"') { if (s[i + 1] === '"') { field += '"'; i++; } else q = false; }
      else field += c;
    } else if (c === '"' && field === '') q = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\r' || c === '\n') { if (c === '\r' && s[i + 1] === '\n') i++; row.push(field); rows.push(row); row = []; field = ''; }
    else field += c;
  }
  if (field !== '' || row.length) { row.push(field); rows.push(row); }
  return rows.filter((r) => r.some((f) => f !== ''));
}

function importChromeCsv(text) {
  requireOpen();
  const rows = parseCsv(text);
  if (!rows.length) throw fail('vault-csv-empty');
  const head = rows[0].map((h) => core.lower(h.trim()));
  const col = (...names) => head.findIndex((h) => names.includes(h));
  const ci = { name: col('name', 'title'), url: col('url', 'origin', 'website'), username: col('username', 'login', 'user'), password: col('password'), note: col('note', 'notes') };
  if (ci.password < 0 || (ci.url < 0 && ci.name < 0)) throw fail('vault-csv-header');
  const at = (r, i) => (i >= 0 && i < r.length ? r[i] : '');
  const now = new Date().toISOString();
  const entries = S.entries.slice();
  const byKey = new Map(entries.map((e) => [dupKey(e), e]));
  const counts = { rows: rows.length - 1, imported: 0, duplicates: 0, conflicts: 0, skipped: 0, tooLong: 0 };
  const conflicts = [];
  for (const r of rows.slice(1)) {
    const input = { site: at(r, ci.name), url: at(r, ci.url), username: at(r, ci.username), password: at(r, ci.password), notes: at(r, ci.note) };
    if (!input.password) { counts.skipped++; continue; }
    let e;
    try { e = makeEntry(input, now); } catch (err) { if (/^vault-too-long/.test(err.code)) counts.tooLong++; else counts.skipped++; continue; }
    const k = dupKey(e);
    const old = byKey.get(k);
    if (old) {
      // Never overwrite silently: an old export could undo a password the owner already changed in the vault.
      if (old.password === e.password) counts.duplicates++;
      else { counts.conflicts++; conflicts.push({ id: old.id, site: old.site, username: old.username }); }
      continue;
    }
    entries.push(e); byKey.set(k, e); counts.imported++;
  }
  if (counts.imported) commit(entries);
  core.record('vault', 'info', { action: 'chrome-import', ...counts });
  return { ...counts, total: S.entries.length, conflictList: conflicts.slice(0, 200) };
}

// ---------- what breach.js and the audit need ----------
// A small handle instead of the raw session: it serialises to nothing secret if someone JSON-encodes it.
const handle = Object.freeze({
  get unlocked() { return isUnlocked(); },
  secrets() { requireOpen(); return S.entries.map((e) => ({ id: e.id, site: e.site, username: e.username, password: e.password })); },
  markBreached(counts) {
    requireOpen();
    const now = new Date().toISOString();
    let changed = 0;
    const entries = S.entries.map((e) => {
      if (!Object.prototype.hasOwnProperty.call(counts, e.id) || counts[e.id] == null) return e;
      changed++;
      return { ...e, breached: Number(counts[e.id]) || 0, checked: now };
    });
    if (changed) commit(entries);
    return changed;
  },
  toJSON() { return { unlocked: isUnlocked() }; }
});
function session() { return isUnlocked() ? handle : null; }

// ---------- stop Chrome and Edge from saving passwords (user policy, no admin) ----------
// Chrome and Edge read HKCU\Software\Policies too; the browser shows "managed by your organisation" and the save
// prompt disappears after a restart. Passwords already saved in the browser stay there until deleted in it.
const BROWSER_LOCKDOWN_PS = [
  "$ErrorActionPreference = 'Stop'",
  "foreach ($k in 'HKCU:\\Software\\Policies\\Google\\Chrome', 'HKCU:\\Software\\Policies\\Microsoft\\Edge') {",
  "  if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }",
  "  New-ItemProperty -Path $k -Name 'PasswordManagerEnabled' -PropertyType DWord -Value 0 -Force | Out-Null",
  "  $v = (Get-ItemProperty -Path $k -Name 'PasswordManagerEnabled').PasswordManagerEnabled",
  "  Write-Output ($k + '=' + $v)",
  "}"
].join('\n');
function lockDownBrowsers() {
  return new Promise((resolve) => {
    const exe = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const child = spawn(exe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', BROWSER_LOCKDOWN_PS], { windowsHide: true });
    let out = ''; let err = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { err += d; });
    child.on('error', (e) => resolve({ ok: false, code: -1, error: e.message }));
    child.on('exit', (code) => {
      const ok = code === 0 && /Chrome=0/.test(out) && /Edge=0/.test(out);
      core.record('fix', ok ? 'info' : 'warn', { action: 'browser-password-manager-off', code });
      resolve({ ok, code, output: out.trim(), error: err.trim().slice(0, 500) });
    });
  });
}

module.exports = {
  FILE, BAK, MIN_MASTER, options, exists, status, create, unlock, lock, isUnlocked, setAutoLock, setKdfCost,
  list, get, add, update, remove, changeMaster, generate, parseCsv, importChromeCsv, session,
  BROWSER_LOCKDOWN_PS, lockDownBrowsers,
  _test: { resetFailures() { failures = 0; nextTry = 0; } }
};
