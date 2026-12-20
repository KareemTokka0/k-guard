'use strict';
// Shared paths, settings, the event log and small helpers used by every module.
require('./envguard');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { EventEmitter } = require('events');

const VERSION = '0.7.3';
const ROOT = path.resolve(__dirname, '..', '..');
const ENGINE = path.join(ROOT, 'engine');
const DATA_DIR = process.env.KG_DATA || path.join(process.env.LOCALAPPDATA || os.homedir(), 'K Guard');
const QUARANTINE = path.join(DATA_DIR, 'Quarantine');
const EVENTS = path.join(DATA_DIR, 'events.jsonl');
const STATE = path.join(DATA_DIR, 'state.json');
const SETTINGS = path.join(DATA_DIR, 'settings.json');
for (const d of [DATA_DIR, QUARANTINE]) fs.mkdirSync(d, { recursive: true });

const threats = JSON.parse(fs.readFileSync(path.join(ENGINE, 'data', 'threats.json'), 'utf8'));

const bus = new EventEmitter();
bus.setMaxListeners(50);

const DEFAULT_SETTINGS = {
  // Folders whose new archives and executables are inspected the moment they land.
  watchDownloads: [path.join(os.homedir(), 'Downloads'), path.join(os.homedir(), 'Desktop')],
  // strict: suspend and ask; audit: only record (used by tests and the first days on a new PC).
  mode: 'strict',
  // Seconds a suspended program waits for an answer before it is killed.
  decisionTimeout: 120,
  // Seconds the "run it anyway" button stays disabled, so the choice is made deliberately.
  allowDelay: 8,
  quarantineCritical: true,
  removeMaliciousPersistence: true,
  // Cracked games the user decided to keep. The check-up lists them as "kept" without lowering the score; the
  // process guard still asks once per game file and still kills any attack chain a kept game starts.
  keptCracked: [],
  testAutoAnswer: process.env.KG_TEST_ANSWER || ''
};

// True when the file or any folder above it is a symbolic link or junction. Code running as SYSTEM inside folders
// the user controls (quarantine, decoys) refuses such paths: swapping a folder for a junction at the right moment
// would make SYSTEM move, overwrite or delete a file somewhere else.
function hasReparse(p) {
  let cur = path.resolve(String(p || ''));
  for (let i = 0; i < 64; i++) {
    try { if (fs.lstatSync(cur).isSymbolicLink()) return true; } catch (e) { if (e.code !== 'ENOENT') return true; }
    const up = path.dirname(cur); if (up === cur) return false; cur = up;
  }
  return true;
}
function readJson(file, fallback) {
  // Windows PowerShell 5.1's Set-Content -Encoding UTF8 writes a BOM, which JSON.parse rejects.
  try { return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '')); } catch { return fallback; }
}
function writeJson(file, value) {
  const tmp = file + '.' + process.pid + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2));
  // Windows refuses the rename while another program (Defender, a backup or sync client) has the file open for a
  // moment: try again briefly instead of losing the write.
  for (let i = 0; ; i++) {
    try { fs.renameSync(tmp, file); return; } catch (e) {
      if (i >= 8 || !['EPERM', 'EBUSY', 'EACCES'].includes(e.code)) { try { fs.rmSync(tmp, { force: true }); } catch { } throw e; }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25 * (i + 1));
    }
  }
}

const settings = Object.assign({}, DEFAULT_SETTINGS, readJson(SETTINGS, {}));
// A broken setting must never leave the downloads unwatched: fall back to the default folders.
const badWatch = !Array.isArray(settings.watchDownloads) || !settings.watchDownloads.some((d) => d && fs.existsSync(d));
if (badWatch) settings.watchDownloads = DEFAULT_SETTINGS.watchDownloads;
settings.watchDownloads = settings.watchDownloads.filter((d) => typeof d === 'string' && d && fs.existsSync(d));
if (!['strict', 'audit'].includes(settings.mode)) settings.mode = 'strict';
// The installed K Guard takes its protection mode from %ProgramData%\K Guard\policy.json, which only an
// administrator can write (Users have read access). settings.json is the user's own file, so malware running as the
// user could switch it to "audit" and walk past every guard; the copy there is ignored once K Guard is installed.
const POLICY = process.env.KG_POLICY || path.join(process.env.ProgramData || 'C:\\ProgramData', 'K Guard', 'policy.json');
const INSTALLED = /^[a-z]:\\program files\\k guard$/i.test(ROOT) || !!process.env.KG_POLICY;
let policyCache = { at: 0, mode: 'strict' };
function policyMode() {
  if (Date.now() - policyCache.at < 5000) return policyCache.mode;
  const p = readJson(POLICY, {});
  policyCache = { at: Date.now(), mode: p && p.mode === 'audit' ? 'audit' : 'strict' };
  return policyCache.mode;
}
const userMode = settings.mode;
if (INSTALLED) {
  Object.defineProperty(settings, 'mode', { get: policyMode, set() { }, enumerable: false });
}
// Keys that would loosen protection are fixed to their strong value in the installed copy, whatever settings.json
// says (malware running as the user can write that file, then kill the agent so the watchdog restarts it).
// testAutoAnswer only exists for the test suite, from an environment variable, never in the installed copy.
const LOCKED = { allowNeedsAdmin: true, quarantineCritical: true, removeMaliciousPersistence: true, testAutoAnswer: '' };
// Contract for the installed copy. Requires: nothing; settings.json may hold anything.
// Ensures: the mode is "audit" only when the admin-only policy.json says so, the LOCKED keys keep their strong value,
// and Downloads and Desktop stay watched (the dashboard already refuses to watch less; the file must not allow it).
if (INSTALLED) {
  for (const d of DEFAULT_SETTINGS.watchDownloads) if (fs.existsSync(d) && !settings.watchDownloads.some((w) => w.toLowerCase() === d.toLowerCase())) settings.watchDownloads.push(d);
  for (const [k, v] of Object.entries(LOCKED)) Object.defineProperty(settings, k, { value: v, writable: false, enumerable: false, configurable: false });
} else if (settings.testAutoAnswer && !process.env.KG_TEST_ANSWER) settings.testAutoAnswer = '';
function saveSettings(patch) { const p = { ...patch }; if (INSTALLED) delete p.mode; Object.assign(settings, p); writeJson(SETTINGS, { ...settings, ...(INSTALLED ? {} : { mode: settings.mode }) }); }

const state = Object.assign({ trusted: [], persistenceBaseline: null, alerts: 0 }, readJson(STATE, {}));
function saveState() { writeJson(STATE, state); }

// Every finding goes to events.jsonl (one JSON object per line) and to the in-process bus for the dashboard.
let seq = 0;
function record(type, severity, data) {
  const ev = { id: Date.now().toString(36) + '-' + (++seq), time: new Date().toISOString(), type, severity, ...data };
  try {
    const st = fs.existsSync(EVENTS) ? fs.statSync(EVENTS) : null;
    if (st && st.size > 20 * 1024 * 1024) fs.renameSync(EVENTS, EVENTS + '.1');
    fs.appendFileSync(EVENTS, JSON.stringify(ev) + '\n');
  } catch { /* the log must never stop protection */ }
  bus.emit('event', ev);
  return ev;
}

function recentEvents(limit = 200) {
  try {
    const lines = fs.readFileSync(EVENTS, 'utf8').trim().split('\n');
    return lines.slice(-limit).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean).reverse();
  } catch { return []; }
}

const lower = (s) => String(s || '').toLowerCase();
const regexList = (list) => list.map((p) => new RegExp(p, 'i'));
const sha256File = (file) => new Promise((resolve, reject) => {
  const h = crypto.createHash('sha256');
  fs.createReadStream(file).on('error', reject).on('data', (c) => h.update(c)).on('end', () => resolve(h.digest('hex')));
});

// Shannon entropy (bits per byte) of a sample of the file: packed or encrypted payloads sit near 8.
function entropyOf(buf) {
  if (!buf.length) return 0;
  const counts = new Array(256).fill(0);
  for (const b of buf) counts[b]++;
  let e = 0;
  for (const c of counts) if (c) { const p = c / buf.length; e -= p * Math.log2(p); }
  return e;
}
function sampleEntropy(file, size) {
  const fd = fs.openSync(file, 'r');
  try {
    const st = fs.fstatSync(fd);
    const len = Math.min(size || 1024 * 1024, st.size);
    const buf = Buffer.alloc(len);
    // Middle of the file: headers are low-entropy, and padding usually sits at the end.
    fs.readSync(fd, buf, 0, len, Math.max(0, Math.floor(st.size / 2 - len / 2)));
    return entropyOf(buf);
  } finally { fs.closeSync(fd); }
}

module.exports = { POLICY, INSTALLED, policyMode, userMode: () => userMode,
  VERSION, ROOT, ENGINE, DATA_DIR, QUARANTINE, EVENTS, threats, bus, settings, saveSettings, state, saveState, hasReparse,
  record, recentEvents, readJson, writeJson, lower, regexList, sha256File, entropyOf, sampleEntropy
};
