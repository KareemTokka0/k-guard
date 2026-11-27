'use strict';
// Breach check for K Vault passwords with Have I Been Pwned "Pwned Passwords" (k-anonymity range API).
// Only the first 5 hex characters of the password's SHA-1 leave the PC; the match against the ~800 returned
// suffixes happens here. "Add-Padding: true" makes every response the same size, so even the response length tells
// an observer nothing. The password itself, its full hash and the results never go to record().
const crypto = require('crypto');
const core = require('./core');

const API = 'https://api.pwnedpasswords.com/range/';
const UA = 'K-Guard';

const sha1 = (pw) => crypto.createHash('sha1').update(String(pw), 'utf8').digest('hex').toUpperCase();

async function fetchRange(prefix, opts = {}) {
  if (!/^[0-9A-F]{5}$/.test(prefix)) throw new Error('bad-prefix');
  const f = opts.fetch || globalThis.fetch;
  const res = await f(API + prefix, { headers: { 'Add-Padding': 'true', 'User-Agent': UA }, signal: AbortSignal.timeout(opts.timeout || 10000) });
  if (!res || !res.ok) throw new Error('hibp-http-' + (res ? res.status : 'none'));
  const map = new Map();
  for (const line of String(await res.text()).split(/\r?\n/)) {
    const m = /^([0-9A-Fa-f]{35}):(\d+)/.exec(line.trim());
    if (m) { const n = Number(m[2]); if (n > 0) map.set(m[1].toUpperCase(), n); } // padding lines have count 0
  }
  return map;
}

// How many times this password appears in known breaches (0 = not found).
async function checkPassword(pw, opts = {}) {
  const h = sha1(pw);
  const map = await fetchRange(h.slice(0, 5), opts);
  return map.get(h.slice(5)) || 0;
}

// Checks every entry of an unlocked vault (pass vault.session()). Identical passwords are hashed once, passwords
// that share a prefix share one request, and at most `concurrency` requests run at a time.
async function checkVault(session, opts = {}) {
  if (!session || !session.unlocked) throw new Error('vault-locked');
  const concurrency = Math.min(8, Math.max(1, opts.concurrency || 4));
  const byPrefix = new Map(); // prefix -> Map(suffix -> [ids])
  for (const s of session.secrets()) {
    const h = sha1(s.password);
    const p = h.slice(0, 5);
    if (!byPrefix.has(p)) byPrefix.set(p, new Map());
    const m = byPrefix.get(p);
    if (!m.has(h.slice(5))) m.set(h.slice(5), []);
    m.get(h.slice(5)).push(s.id);
  }
  const results = {};
  let errors = 0;
  const queue = [...byPrefix.keys()];
  async function worker() {
    while (queue.length) {
      const prefix = queue.shift();
      const wanted = byPrefix.get(prefix);
      try {
        const map = await fetchRange(prefix, opts);
        for (const [suffix, ids] of wanted) for (const id of ids) results[id] = map.get(suffix) || 0;
      } catch {
        errors++;
        for (const ids of wanted.values()) for (const id of ids) results[id] = null;
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, queue.length) }, worker));
  const found = {};
  for (const [id, n] of Object.entries(results)) if (n != null) found[id] = n;
  if (session.unlocked) session.markBreached(found);
  const breached = Object.values(found).filter((n) => n > 0).length;
  core.record('vault', breached ? 'warn' : 'info', { action: 'breach-check', checked: Object.keys(found).length, breached, errors, requests: byPrefix.size });
  return { checked: Object.keys(found).length, breached, errors, results };
}

// ---------- offline audit: weak and reused passwords ----------
const COMMON = new Set(['password', 'passw0rd', 'p@ssw0rd', 'p@ssword', 'qwerty', 'qwertyuiop', 'azerty', 'letmein', 'welcome', 'admin',
  'administrator', 'iloveyou', 'monkey', 'dragon', 'football', 'baseball', 'master', 'shadow', 'sunshine', 'princess', 'login',
  'abc123', 'trustno1', 'superman', 'batman', 'starwars', 'whatever', 'freedom', 'secret', 'changeme', 'default', 'test', 'guest',
  'egypt', 'cairo', 'mohamed', 'ahmed', 'mahmoud', 'allah', 'bismillah', 'facebook', 'google', 'instagram', 'whatsapp']);
const SEQUENCES = ['0123456789', 'abcdefghijklmnopqrstuvwxyz', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1qaz2wsx3edc'];

function weakReasons(pw, entry) {
  const reasons = [];
  const s = String(pw);
  const low = s.toLowerCase();
  const core4 = low.replace(/[^a-z0-9@]/g, '').replace(/\d+$/, '').replace(/^\d+/, '');
  if ([...s].length < 10) reasons.push('short');
  if (/^\d+$/.test(s)) reasons.push('digits-only');
  else if (/^[a-z]+$/i.test(s)) reasons.push('letters-only');
  if (COMMON.has(low) || COMMON.has(core4)) reasons.push('common');
  if (/(.)\1\1/.test(s)) reasons.push('repeated');
  for (const seq of SEQUENCES) {
    for (let i = 0; i + 4 <= seq.length; i++) {
      const part = seq.slice(i, i + 4);
      if (low.includes(part) || low.includes([...part].reverse().join(''))) { reasons.push('sequence'); break; }
    }
    if (reasons.includes('sequence')) break;
  }
  if (/(19[4-9]\d|20[0-3]\d)/.test(s) && [...s].length < 14) reasons.push('year');
  const user = String(entry && entry.username || '').toLowerCase().split('@')[0];
  if (user.length >= 3 && low.includes(user)) reasons.push('has-username');
  const site = String(entry && entry.site || '').toLowerCase().replace(/^www\./, '').split('.')[0];
  if (site.length >= 4 && low.includes(site)) reasons.push('has-site-name');
  return reasons;
}

// entries: [{ id, password, username?, site? }] (vault.session().secrets()). Output never contains a password.
function weakAndReused(entries) {
  const groups = new Map();
  const weak = [];
  for (const e of entries || []) {
    if (!e || !e.password) continue;
    const h = crypto.createHash('sha256').update(String(e.password), 'utf8').digest('hex');
    if (!groups.has(h)) groups.set(h, []);
    groups.get(h).push(e.id);
    const reasons = weakReasons(e.password, e);
    if (reasons.length) weak.push({ id: e.id, reasons });
  }
  const reused = [...groups.values()].filter((ids) => ids.length > 1).map((ids) => ({ ids, count: ids.length }));
  return { reused, weak, reusedEntries: reused.reduce((n, g) => n + g.count, 0), weakEntries: weak.length };
}

module.exports = { API, checkPassword, checkVault, weakAndReused, weakReasons, _sha1: sha1 };
