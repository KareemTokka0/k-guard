'use strict';
// K Vault tests. bin\node.exe tests\vault-test.js
// Everything happens in a fresh %TEMP% folder; no real network (fetch is mocked) and no registry changes.
const path = require('path');
const os = require('os');
const fs = require('fs');
const crypto = require('crypto');
process.env.KG_DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'kguard-vault-'));

const LIB = path.resolve(__dirname, '..', 'engine', 'lib');
const core = require(path.join(LIB, 'core'));
let vault = require(path.join(LIB, 'vault'));
const breach = require(path.join(LIB, 'breach'));
vault.setKdfCost(2 ** 10); // fast for tests; production default stays 2^17

const MASTER = 'correct horse battery staple';
const MASTER2 = 'another long master phrase 42';
const SECRET = 'S3cret-Gmail-Pass!x';

const results = [];
const t = async (name, fn) => {
  try { const r = await fn(); results.push(true); console.log('PASS ', name, r ? '- ' + r : ''); }
  catch (e) { results.push(false); console.log('FAIL ', name, '-', e && (e.stack || e.message)); }
};
const assert = (c, m) => { if (!c) throw new Error(m || 'assertion failed'); };
const throwsCode = async (fn, code) => {
  try { await fn(); } catch (e) { assert(e.code === code || e.message === code, `expected ${code}, got ${e.message}`); return; }
  throw new Error('expected error ' + code);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const reload = () => { vault.lock('test'); delete require.cache[require.resolve(path.join(LIB, 'vault'))]; vault = require(path.join(LIB, 'vault')); vault.setKdfCost(2 ** 10); };

(async () => {
  let gmail, bank;
  await t('data folder is under %TEMP%', () => { assert(core.DATA_DIR.startsWith(os.tmpdir()), core.DATA_DIR); assert(vault.FILE.startsWith(os.tmpdir())); });
  await t('no vault at start', () => { assert(!vault.exists()); assert(!vault.status().unlocked); });
  await t('short master refused', () => throwsCode(() => vault.create('short-pass1'), 'vault-master-too-short'));
  await t('create', async () => {
    const r = await vault.create(MASTER);
    assert(r.ok && vault.exists() && vault.isUnlocked());
    const env = JSON.parse(fs.readFileSync(vault.FILE, 'utf8'));
    assert(env.kdf.name === 'scrypt' && env.kdf.N === 1024 && env.kdf.r === 8 && env.kdf.p === 1, 'kdf params');
    assert(Buffer.from(env.salt, 'base64').length === 32 && Buffer.from(env.iv, 'base64').length === 12 && Buffer.from(env.tag, 'base64').length === 16);
  });
  await t('create refuses to overwrite an existing vault', () => throwsCode(() => vault.create(MASTER), 'vault-exists'));
  await t('add, list hides passwords, get returns it', () => {
    gmail = vault.add({ site: 'Gmail', url: 'https://accounts.google.com/', username: 'me@gmail.com', password: SECRET, notes: 'recovery: phone' });
    bank = vault.add({ url: 'https://bank.example.com/login', username: 'karim', password: 'bank-Pass-77-long' });
    const l = vault.list();
    assert(l.length === 2);
    assert(l.every((e) => !('password' in e) && !('notes' in e)), 'list leaked a secret field');
    assert(!JSON.stringify(l).includes(SECRET));
    assert(l.find((e) => e.id === bank.id).site === 'bank.example.com', 'site from url');
    const g = vault.get(gmail.id);
    assert(g.password === SECRET && g.notes === 'recovery: phone' && g.hasNotes);
  });
  await t('a too long password or note is refused, never cut', async () => {
    const n = vault.list().length;
    await throwsCode(() => vault.add({ site: 'x', password: 'p'.repeat(1025) }), 'vault-too-long-password');
    await throwsCode(() => vault.add({ site: 'x', password: 'p', notes: 'n'.repeat(8193) }), 'vault-too-long-notes');
    const e = vault.add({ site: 'x', password: 'p'.repeat(1024), notes: 'n'.repeat(8192) });
    await throwsCode(() => vault.update(e.id, { notes: 'n'.repeat(8193) }), 'vault-too-long-notes');
    assert(vault.get(e.id).password.length === 1024 && vault.get(e.id).notes.length === 8192, 'changed');
    const r = vault.importChromeCsv('name,url,username,password\nlong,https://long.example/,u,' + 'p'.repeat(1025));
    assert(r.tooLong === 1 && r.imported === 0, JSON.stringify(r));
    vault.remove(e.id); assert(vault.list().length === n, 'left over');
  });
  await t('empty password refused', () => throwsCode(() => vault.add({ site: 'x', password: '' }), 'vault-no-password'));
  await t('file holds no plain text', () => {
    const raw = fs.readFileSync(vault.FILE, 'utf8');
    for (const s of [SECRET, MASTER, 'me@gmail.com', 'Gmail', 'bank.example.com']) assert(!raw.includes(s), 'plain text in file: ' + s);
  });
  await t('update and remove', () => {
    vault.update(bank.id, { username: 'karim2', password: 'new-bank-Pass-88' });
    const b = vault.get(bank.id);
    assert(b.username === 'karim2' && b.password === 'new-bank-Pass-88' && b.passwordChanged);
    const tmp = vault.add({ site: 'temp', password: 'temp-password-123' });
    assert(vault.list().length === 3);
    vault.remove(tmp.id);
    assert(vault.list().length === 2);
    return throwsCode(() => vault.get(tmp.id), 'vault-not-found');
  });
  await t('backup file is the previous version', () => {
    assert(fs.existsSync(vault.BAK));
    const a = JSON.parse(fs.readFileSync(vault.FILE, 'utf8')); const b = JSON.parse(fs.readFileSync(vault.BAK, 'utf8'));
    assert(a.iv !== b.iv && a.data !== b.data, 'fresh IV per save');
    assert(!fs.readdirSync(core.DATA_DIR).some((f) => f.endsWith('.tmp')), 'tmp file left behind');
  });
  await t('lock blocks everything', async () => {
    vault.lock();
    assert(!vault.isUnlocked() && vault.session() === null);
    await throwsCode(() => vault.list(), 'vault-locked');
    await throwsCode(() => vault.get(gmail.id), 'vault-locked');
    await throwsCode(() => vault.add({ site: 'x', password: 'y-long-pass' }), 'vault-locked');
  });
  await t('wrong master fails', async () => {
    const r = await vault.unlock('wrong master password!!');
    assert(!r.ok && r.reason === 'bad-master' && !vault.isUnlocked());
  });
  await t('persists across reload (new process state)', async () => {
    reload();
    assert(!vault.isUnlocked());
    const r = await vault.unlock(MASTER);
    assert(r.ok && r.count === 2, JSON.stringify(r));
    assert(vault.get(gmail.id).password === SECRET);
    assert(vault.get(bank.id).username === 'karim2');
  });
  await t('tamper detection: flipped data byte', async () => {
    vault.lock();
    const orig = fs.readFileSync(vault.FILE, 'utf8');
    try {
      const env = JSON.parse(orig);
      const d = Buffer.from(env.data, 'base64'); d[Math.floor(d.length / 2)] ^= 0x01; env.data = d.toString('base64');
      fs.writeFileSync(vault.FILE, JSON.stringify(env));
      const r = await vault.unlock(MASTER);
      assert(!r.ok && !vault.isUnlocked(), 'tampered vault opened');
    } finally { fs.writeFileSync(vault.FILE, orig); }
  });
  await t('tamper detection: tag, iv and header (kdf params)', async () => {
    const orig = fs.readFileSync(vault.FILE, 'utf8');
    try {
      for (const mutate of [
        (e) => { const b = Buffer.from(e.tag, 'base64'); b[0] ^= 0x80; e.tag = b.toString('base64'); },
        (e) => { const b = Buffer.from(e.iv, 'base64'); b[3] ^= 0x10; e.iv = b.toString('base64'); },
        (e) => { e.kdf.N = 2048; },
        (e) => { e.kdf.N = 2 ** 30; }
      ]) {
        const env = JSON.parse(orig); mutate(env); fs.writeFileSync(vault.FILE, JSON.stringify(env));
        let opened = false;
        try { opened = (await vault.unlock(MASTER)).ok; } catch { opened = false; }
        assert(!opened && !vault.isUnlocked(), 'tampered vault opened');
      }
      fs.writeFileSync(vault.FILE, '{not json');
      await throwsCode(() => vault.unlock(MASTER), 'vault-damaged');
    } finally { fs.writeFileSync(vault.FILE, orig); vault._test.resetFailures(); }
    const r = await vault.unlock(MASTER);
    assert(r.ok, 'restored vault opens');
  });
  await t('change master', async () => {
    const bad = await vault.changeMaster('not the master at all', MASTER2);
    assert(!bad.ok && bad.reason === 'bad-master');
    await throwsCode(() => vault.changeMaster(MASTER, 'short'), 'vault-master-too-short');
    const before = JSON.parse(fs.readFileSync(vault.FILE, 'utf8')).salt;
    const r = await vault.changeMaster(MASTER, MASTER2);
    assert(r.ok && vault.isUnlocked());
    assert(JSON.parse(fs.readFileSync(vault.FILE, 'utf8')).salt !== before, 'new salt');
    vault.lock();
    assert(!(await vault.unlock(MASTER)).ok, 'old master still works');
    assert((await vault.unlock(MASTER2)).ok, 'new master fails');
    assert(vault.get(gmail.id).password === SECRET);
  });
  await t('CSV parser: BOM, quotes, commas, newlines, CRLF', () => {
    const rows = vault.parseCsv('﻿a,b,c\r\n"x, y","say ""hi""","line1\nline2"\r\n,,\nlast,"",z');
    assert(rows.length === 3, 'rows ' + rows.length);
    assert(rows[0][0] === 'a', 'BOM stripped');
    assert(rows[1][0] === 'x, y' && rows[1][1] === 'say "hi"' && rows[1][2] === 'line1\nline2', JSON.stringify(rows[1]));
    assert(rows[2][0] === 'last' && rows[2][1] === '' && rows[2][2] === 'z');
  });
  await t('Chrome CSV import with tricky quoting and dedupe', () => {
    const csv = '﻿name,url,username,password,note\r\n' +
      'facebook.com,https://www.facebook.com/,karim@x.com,"pa,ss""word\n2",\r\n' +
      '"Shop, Inc",https://shop.example/login,buyer,"q""uoted",\"multi\nline note\"\r\n' +
      'facebook.com,https://www.facebook.com,karim@x.com,"pa,ss""word\n2",\r\n' + // duplicate (trailing slash differs)
      'nopass.com,https://nopass.com/,u,,\r\n' +                                       // no password -> skipped
      'accounts.google.com,https://accounts.google.com/,ME@gmail.com,other-pass,\r\n' + // same url+user as existing, different password
      'android,android://abc@com.whatsapp/,0100,wa-pass-123,\r\n';
    const r = vault.importChromeCsv(csv);
    assert(r.rows === 6 && r.imported === 3 && r.duplicates === 1 && r.skipped === 1 && r.conflicts === 1, JSON.stringify(r));
    assert(r.total === 5 && r.conflictList.length === 1 && r.conflictList[0].id === gmail.id, JSON.stringify(r.conflictList));
    const l = vault.list();
    const fb = l.find((e) => e.site === 'facebook.com');
    assert(vault.get(fb.id).password === 'pa,ss"word\n2', 'quoted password');
    const shop = l.find((e) => e.site === 'Shop, Inc');
    const g = vault.get(shop.id);
    assert(g.password === 'q"uoted' && g.notes === 'multi\nline note', JSON.stringify(g));
    assert(vault.get(gmail.id).password === SECRET, 'existing entry overwritten');
    assert(!JSON.stringify(r).includes('other-pass'), 'result leaks a password');
    const again = vault.importChromeCsv(csv);
    assert(again.imported === 0 && again.duplicates === 4, JSON.stringify(again));
  });
  await t('Chrome CSV with a bad header is refused', () => throwsCode(() => vault.importChromeCsv('a,b\n1,2'), 'vault-csv-header'));
  await t('generator', () => {
    const seen = new Set();
    for (let i = 0; i < 200; i++) {
      const p = vault.generate();
      assert(p.length === 20 && /[A-Z]/.test(p) && /[a-z]/.test(p) && /[0-9]/.test(p) && /[^A-Za-z0-9]/.test(p), p);
      seen.add(p);
    }
    assert(seen.size === 200, 'repeats');
    const n = vault.generate({ length: 32, symbols: false });
    assert(n.length === 32 && /^[A-Za-z0-9]+$/.test(n));
    assert(vault.generate({ length: 3 }).length === 8, 'min length');
    assert(!/[O0lI1]/.test(Array.from({ length: 50 }, () => vault.generate()).join('')), 'look-alikes');
  });
  await t('weak and reused (offline)', () => {
    const entries = [
      { id: 'a', site: 'x', username: 'u', password: 'abc' },
      { id: 'b', site: 'y', username: 'u', password: 'Password2024' },
      { id: 'c', site: 'z', username: 'u', password: 'Password2024' },
      { id: 'd', site: 'w', username: 'u', password: vault.generate() },
      { id: 'e', site: 'v', username: 'u', password: '12345678901' },
      { id: 'f', site: 'facebook.com', username: 'karimw', password: 'Karimw-is-cool!' }
    ];
    const r = breach.weakAndReused(entries);
    assert(r.reused.length === 1 && r.reused[0].ids.join() === 'b,c', JSON.stringify(r.reused));
    const ids = r.weak.map((w) => w.id);
    assert(ids.includes('a') && ids.includes('b') && ids.includes('e') && ids.includes('f') && !ids.includes('d'), JSON.stringify(r.weak));
    assert(r.weak.find((w) => w.id === 'b').reasons.includes('common'));
    assert(!JSON.stringify(r).includes('Password2024'), 'audit leaked a password');
  });
  await t('breach check with mocked fetch (only 5-char prefix leaves)', async () => {
    const realFetch = globalThis.fetch;
    const calls = [];
    const sha = (p) => crypto.createHash('sha1').update(p).digest('hex').toUpperCase();
    const pwned = { [sha(SECRET)]: 42, [sha('wa-pass-123')]: 7 };
    globalThis.fetch = async (url, init) => {
      calls.push({ url, headers: init.headers });
      const prefix = url.slice(breach.API.length);
      const lines = ['0000000000000000000000000000000000A:0'];
      for (const [h, n] of Object.entries(pwned)) if (h.startsWith(prefix)) lines.push(h.slice(5) + ':' + n);
      return { ok: true, status: 200, text: async () => lines.join('\r\n') };
    };
    try {
      assert((await breach.checkPassword(SECRET)) === 42);
      assert((await breach.checkPassword('definitely-not-pwned-xyz')) === 0);
      for (const c of calls) {
        assert(/^https:\/\/api\.pwnedpasswords\.com\/range\/[0-9A-F]{5}$/.test(c.url), c.url);
        assert(c.headers['Add-Padding'] === 'true' && c.headers['User-Agent'] === 'K-Guard');
      }
      // Two entries share one password: one request for it.
      vault.add({ site: 'dup', username: 'u2', password: SECRET });
      calls.length = 0;
      const s = vault.session();
      assert(JSON.stringify(s) === '{"unlocked":true}', 'session serialises a secret');
      const unique = new Set(s.secrets().map((e) => sha(e.password).slice(0, 5))).size;
      const r = await breach.checkVault(s, { concurrency: 3 });
      assert(calls.length === unique, `requests ${calls.length} vs ${unique}`);
      assert(r.errors === 0 && r.breached === 3 && r.checked === vault.list().length, JSON.stringify(r));
      const l = vault.list();
      assert(l.find((e) => e.id === gmail.id).breached === 42 && l.find((e) => e.site === 'dup').breached === 42);
      assert(l.find((e) => e.id === bank.id).breached === 0 && l.every((e) => e.checked));
      // Network failure: counts stay unknown, nothing is marked safe.
      globalThis.fetch = async () => { throw new Error('offline'); };
      vault.update(bank.id, { password: 'changed-again-pass-99' });
      const r2 = await breach.checkVault(vault.session());
      assert(r2.errors > 0 && r2.results[bank.id] === null && vault.list().find((e) => e.id === bank.id).breached === null);
    } finally { globalThis.fetch = realFetch; }
  });
  await t('auto-lock after idle', async () => {
    vault.setAutoLock(1 / 60); // 1 second
    assert(vault.isUnlocked());
    await sleep(1400);
    assert(!vault.isUnlocked(), 'still unlocked');
    await throwsCode(() => vault.list(), 'vault-locked');
    vault.setAutoLock(10);
  });
  await t('repeated wrong masters slow down guessing', async () => {
    vault._test.resetFailures();
    let last;
    for (let i = 0; i < 6; i++) last = await vault.unlock('wrong-master-guess-' + i);
    assert(last.reason === 'wait' && last.waitSeconds > 0, JSON.stringify(last));
    const blocked = await vault.unlock(MASTER2);
    assert(!blocked.ok && blocked.reason === 'wait', 'right master accepted during wait');
    vault._test.resetFailures();
    assert((await vault.unlock(MASTER2)).ok);
    vault.lock();
  });
  await t('browser lock-down script (not executed)', () => {
    const s = vault.BROWSER_LOCKDOWN_PS;
    assert(s.includes('HKCU:\\Software\\Policies\\Google\\Chrome') && s.includes('HKCU:\\Software\\Policies\\Microsoft\\Edge'));
    assert(s.includes("'PasswordManagerEnabled'") && /DWord/.test(s) && s.includes('-Value 0'));
    assert(!/HKLM/i.test(s));
    assert(typeof vault.lockDownBrowsers === 'function');
  });
  await t('event log never holds a password or the master', () => {
    const log = fs.readFileSync(core.EVENTS, 'utf8');
    for (const s of [SECRET, MASTER, MASTER2, 'pa,ss', 'wa-pass-123', 'bank-Pass', 'other-pass']) assert(!log.includes(s), 'leaked: ' + s);
    assert(log.includes('"type":"vault"'), 'vault events recorded');
  });

  try { fs.rmSync(core.DATA_DIR, { recursive: true, force: true }); } catch { }
  const failed = results.filter((r) => !r).length;
  console.log(`\n${results.length - failed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})();
