'use strict';
// K Downloader is never locked out by K Guard because of a moment: an update, a version or file it cannot read,
// GitHub not answering. Only a verdict that stays for 5 minutes takes K Guard's own Defender entries away, and a good
// one puts them back. bin\node.exe tests\kfamily-test.js (temp folders and a pretend GitHub only)
const path = require('path');
const os = require('os');
const fs = require('fs');
const crypto = require('crypto');
const kf = require('../engine/lib/kfamily');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'kguard-kf-'));
const results = [];
const t = async (name, fn) => { try { await fn(); results.push(true); console.log('PASS ', name); } catch (e) { results.push(false); console.log('FAIL ', name, '-', e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(`${m || ''} got ${JSON.stringify(a)}, expected ${JSON.stringify(b)}`); };
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const old = (f) => { const d = new Date(Date.now() - 3600000); fs.utimesSync(f, d, d); };

// A made-up K Downloader install: an exe, a dll and app.asar holding package.json, plus the files.json GitHub would have.
function install(version = '3.17.1', name = 'k-downloader') {
  const dir = fs.mkdtempSync(path.join(TMP, 'kd-')); const files = {};
  const put = (rel, body) => { const f = path.join(dir, ...rel.split('/')); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, body); old(f); files[rel] = sha(body); };
  put('K Downloader.exe', 'exe ' + version); put('ffmpeg.dll', 'dll'); put('resources/bin/aria2c.exe', 'aria2');
  const pkg = Buffer.from(JSON.stringify({ name, version })); const index = Buffer.from(JSON.stringify({ files: { 'package.json': { size: pkg.length, offset: '0' } } }));
  const head = Buffer.alloc(16); head.writeUInt32LE(4, 0); head.writeUInt32LE(index.length + 8, 4); head.writeUInt32LE(index.length + 4, 8); head.writeUInt32LE(index.length, 12);
  const asar = path.join(dir, 'resources', 'app.asar'); fs.writeFileSync(asar, Buffer.concat([head, index, Buffer.alloc(8 + index.length + 8 - 16 - index.length), pkg])); old(asar);
  // the file list is fetched per version; this pretend GitHub knows only these
  const fetcher = async (u) => { if (!u.includes(`v${version}/files.json`) || fetcher.down) throw new Error('404'); return { files }; };
  return { dir, files, fetcher, version };
}
const trustOf = (x, readVersion) => kf.createTrust({ localAppData: path.dirname(path.dirname(x.dir)), readVersion, fetcher: x.fetcher });
const at = (x) => { const lad = fs.mkdtempSync(path.join(TMP, 'lad-')); fs.mkdirSync(path.join(lad, 'Programs')); fs.renameSync(x.dir, path.join(lad, 'Programs', 'K Downloader')); x.dir = path.join(lad, 'Programs', 'K Downloader'); return x; };

(async () => {
  await t('the version comes from the app itself, without opening the exe', async () => {
    const x = at(install()); eq(kf.asarVersion(path.join(x.dir, 'resources', 'app.asar')), '3.17.1');
    let asked = 0; const tr = trustOf(x, async () => { asked++; throw new Error('ASR'); }); eq(await tr.version(), '3.17.1'); eq(asked, 0, 'read the exe');
    eq(kf.asarVersion(path.join(at(install('1.2.3', 'something-else')).dir, 'resources', 'app.asar')), null, 'another app');
    for (const junk of ['', 'abc', Buffer.alloc(16, 255), Buffer.concat([Buffer.from([4, 0, 0, 0, 9, 0, 0, 0, 5, 0, 0, 0, 5, 0, 0, 0]), Buffer.from('{bad}')])]) { const f = path.join(TMP, 'junk.asar'); fs.writeFileSync(f, junk); eq(kf.asarVersion(f), null, 'junk'); }
  });
  await t('an official install is trusted', async () => { const x = at(install()); const v = await trustOf(x).install(); eq([v.ok, v.version, v.exes.length], [true, '3.17.1', 2]); });
  await t('a version that cannot be read is "unsure", never "not installed", and is read again next time', async () => {
    const x = at(install()); fs.rmSync(path.join(x.dir, 'resources', 'app.asar')); const tr = trustOf(x, async () => ({ product: '' }));
    const v = await tr.install(); eq([v.ok, v.reason], [false, 'unsure']); fs.writeFileSync(path.join(x.dir, 'resources', 'app.asar'), fs.readFileSync(path.join(at(install()).dir, 'resources', 'app.asar'))); eq((await tr.install()).ok, true, 'did not look again');
  });
  await t('a program file that cannot be read is "unsure", not "changed"', async () => { const x = at(install()); const f = path.join(x.dir, 'ffmpeg.dll'); fs.rmSync(f); fs.mkdirSync(f); old(f); const v = await trustOf(x).install(); eq([v.reason, v.detail.startsWith('unreadable')], ['unsure', true]); });
  await t('files being written right now: "unsure"', async () => { const x = at(install()); fs.writeFileSync(path.join(x.dir, 'resources', 'bin', 'aria2c.exe'), 'half'); eq((await trustOf(x).install()).reason, 'unsure'); });
  await t('a really changed file, an extra program, and a real uninstall are each named as such', async () => {
    const a = at(install()); const f = path.join(a.dir, 'ffmpeg.dll'); fs.writeFileSync(f, 'evil'); old(f); eq((await trustOf(a).install()).reason, 'changed');
    const b = at(install()); const g = path.join(b.dir, 'extra.exe'); fs.writeFileSync(g, 'x'); old(g); eq((await trustOf(b).install()).reason, 'extra');
    const c = at(install()); fs.rmSync(path.join(c.dir, 'K Downloader.exe')); eq((await trustOf(c).install()).reason, 'not-installed');
  });
  await t('GitHub not answering keeps everything', async () => { const x = at(install()); x.fetcher.down = true; kf._cache.clear(); const v = await trustOf(x).install(); eq(v.reason, 'no-manifest'); eq(kf.plan({ asr: ['a'] }, v, null).action, 'keep'); });

  // ---------- the decision ----------
  const prev = { asr: ['C:\\KD\\'], cfa: ['C:\\KD\\K Downloader.exe'] }; const M = 60000; const T0 = Date.parse('2026-12-27T23:52:00Z');
  await t('the night of Dec 27: version unreadable during an update -> nothing is taken away, however long it lasts', () => {
    let d = null; for (let i = 0; i < 50; i++) { const p = kf.plan(prev, { ok: false, reason: 'unsure', detail: 'no-version' }, d, T0 + i * 16 * M); eq(p.action, 'keep'); d = p.doubt; }
  });
  await t('mid-update the exe is missing for a moment: wait, and keep when it is back', () => {
    let p = kf.plan(prev, { ok: false, reason: 'not-installed' }, null, T0); eq(p.action, 'wait'); p = kf.plan(prev, { ok: false, reason: 'unsure' }, p.doubt, T0 + 2 * M); eq(p.action, 'keep');
    p = kf.plan(prev, { ok: true, version: '3.17.2' }, p.doubt, T0 + 6 * M); eq([p.action, p.doubt], ['trust', null]);
  });
  await t('a real uninstall: taken away after it stays gone 5 minutes', () => { let p = kf.plan(prev, { ok: false, reason: 'not-installed' }, null, T0); p = kf.plan(prev, { ok: false, reason: 'not-installed' }, p.doubt, T0 + 4 * M); eq(p.action, 'wait'); p = kf.plan(prev, { ok: false, reason: 'not-installed' }, p.doubt, T0 + 5 * M); eq(p.action, 'remove'); });
  await t('a changed file: taken away only when the same verdict stays; a different one starts over', () => { let p = kf.plan(prev, { ok: false, reason: 'changed', version: '3.17.1' }, null, T0); p = kf.plan(prev, { ok: false, reason: 'extra', version: '3.17.1' }, p.doubt, T0 + 6 * M); eq(p.action, 'wait'); p = kf.plan(prev, { ok: false, reason: 'extra', version: '3.17.1' }, p.doubt, T0 + 12 * M); eq(p.action, 'remove'); });
  await t('nothing of ours left: nothing to take away (a manual exclusion is never in our list)', () => eq(kf.plan({ asr: [], cfa: [] }, { ok: false, reason: 'not-installed' }, null, T0).action, 'keep'));
  await t('recovery: once it verifies again, the entries are put back', () => eq(kf.plan({ asr: [], cfa: [] }, { ok: true, version: '3.17.1', exes: [] }, null, T0).action, 'trust'));
  await t('the service uses this decision for every check, and puts back what is missing on a good one', () => {
    const s = fs.readFileSync(path.join(__dirname, '..', 'engine', 'system.js'), 'utf8'); const fn = s.slice(s.indexOf('async function kfamilyInstallTrust'), s.indexOf('async function kfamilySweep'));
    if (!/kfamily\.plan\(prev, v, kfDoubt\)/.test(fn) || !/p\.action === 'keep'/.test(fn) || !/p\.action === 'wait'/.test(fn)) throw new Error('decision not used'); if (/reason === 'no-manifest' && prev\.version/.test(fn)) throw new Error('old rule still there');
  });

  fs.rmSync(TMP, { recursive: true, force: true });
  const failed = results.filter((x) => !x).length; console.log(`\n${results.length - failed}/${results.length} passed`); process.exit(failed ? 1 : 0);
})();
