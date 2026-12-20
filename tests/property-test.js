'use strict';
// Contract tests with thousands of random inputs. bin\node.exe tests\property-test.js
//   KG_PROP_SEED=<number>   another seed (printed at the start, so any failure can be repeated)
//   KG_PROP_SCALE=<number>  more (or fewer) cases
//   KG_PROP_ONLY=<part>     only one part, by its function name below
//   KG_PROP_ROOT=<folder>   test another copy of the code (used to prove that a broken function is caught)
// Each target's contract (requires / ensures) is written above the function itself. Everything happens in a fresh
// %TEMP% folder with made-up data. This looks for bugs; passing is not a proof.
const path = require('path');
const os = require('os');
const fs = require('fs');
const crypto = require('crypto');
const { SEED, text, shrinkText, shrinkList, one, contract, kept, judge, results } = require('./property-kit');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'kguard-prop-'));
process.env.KG_DATA = path.join(TMP, 'data');
process.env.KG_EXCEPTIONS = path.join(TMP, 'exceptions.json');
delete process.env.KG_POLICY;
const LIB = path.join(process.env.KG_PROP_ROOT || path.resolve(__dirname, '..'), 'engine', 'lib');
const lib = (n) => require(path.join(LIB, n));
console.log(`seed ${SEED} (repeat with KG_PROP_SEED=${SEED})`);

// ---------- 1. quoting ----------
async function quoting() {
  for (const [file, label] of [['firewall', 'service'], ['uninstall', 'uninstaller']]) {
    const { psQuote } = lib(file);
    const prop = async (xs) => judge(TMP, 'quote', xs.map((s) => ({ code: `Remove-MpPreference -ExclusionPath ${psQuote(s)}`, want: [s] })));
    await contract(`quoting (${label}): the text stays one argument, unchanged`, 5000, (r) => text(r), prop, shrinkText);
  }
  const { elevatedCommand } = lib('ps');
  const SCRIPT = 'C:\\Program Files\\K Guard\\engine\\ps\\elevate.ps1';
  const prop = async (xs) => judge(TMP, 'elevate', xs.map((a) => ({ code: elevatedCommand(SCRIPT, a), want: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', SCRIPT, ...a] })));
  await contract('elevated command: the script gets exactly the arguments it was given', 4000, (r) => r.many(5, () => text(r, 8)), prop, (a) => shrinkList(a, shrinkText));
  await kept('elevated command', [['"'], [''], [' \\'], ['x" -Kind cfa "'], ['D:\\my work\\', '-Report', 'r.json']], prop);
}

// ---------- 2. nothing is weakened without UAC ----------
async function requestChannel() {
  const { validate } = lib('requests');
  // The folder Windows would really use for a spelling (.NET's GetFullPath, as elevate.ps1 calls it).
  const real = (p) => path.win32.resolve(p).split('\\').map((s, i) => (i ? s.replace(/[. ]+$/, '') : s)).filter(Boolean).join('\\').toLowerCase();
  const SYSTEM_DIRS = ['c:\\windows', 'c:\\program files', 'c:\\program files (x86)', 'c:\\programdata'];
  const within = (p, d) => p === d || p.startsWith(d + '\\');
  const breaksPrograms = (f) => /^[a-z]:$/.test(f) || SYSTEM_DIRS.some((d) => within(f, d)) || /\\appdata(\\|$)/.test(f) || /^[a-z]:\\users(\\[^\\]+)?$/.test(f);
  const ALLOWED = { harden: [], 'exception-remove': ['id'], 'defender-allow-remove': ['kind', 'file'], 'protect-folder-add': ['folder'], 'browser-lockdown': [], 'browser-shield': [], 'set-mode': ['mode'] };
  const SEG = ['Windows', 'WINDOWS', 'System32', 'Program Files', 'Program Files (x86)', 'ProgramData', 'Users', 'karim', 'AppData', 'appdata', 'Local', 'Documents', 'Work', 'شغل', '.', '..', '..', 'a b', "it's", 'x.', 'y '];
  const anyPath = (r) => r.pick(['C:', 'c:', 'D:', 'C:', '\\\\srv\\s', '']) + r.many(6, () => r.pick(['\\', '\\', '\\', '\\', '/', '\\\\']) + r.pick(SEG)).join('') + r.pick(['', '', '\\', '"', '\n', '*', ':s']);
  const value = (r) => r.pick([() => anyPath(r), () => text(r, 4), () => 'strict', () => 'audit', () => 'asr', () => 'cfa', () => null, () => true, () => false, () => r.int(99), () => ['audit'], () => ({ mode: 'audit' }), () => r.int(1e9).toString(16) + 'abcdef'])();
  const GOOD = ['protect-folder-add', 'protect-folder-add', 'set-mode', 'browser-shield', 'defender-allow-remove', 'exception-remove', 'harden', 'browser-lockdown'];
  const BAD = ['unharden', 'protect-folder-remove', 'defender-allow-add', 'exception-add', 'SetMode', 'AllowFile', 'constructor', '__proto__', 'toString', 'hasOwnProperty', '', null, 7, ['harden', 'x']];
  const gen = (r) => ({
    action: r.pick(r.bool(0.8) ? GOOD : BAD),
    args: r.bool(0.95) ? Object.fromEntries(r.many(4, () => [r.pick(['folder', 'folder', 'file', 'kind', 'mode', 'id', 'on', '__proto__', 'x']), value(r)])) : r.pick([null, undefined, 'audit', 5, []])
  });
  const prop = one(({ action, args }) => {
    const c = validate(action, args);
    if (c === null) return null;
    if (typeof action !== 'string' || !Object.hasOwn(ALLOWED, action)) return 'an action that is not on the list was accepted';
    if (Object.keys(c).some((k) => !ALLOWED[action].includes(k) || typeof c[k] !== 'string')) return 'passed on something unexpected: ' + JSON.stringify(c);
    if (action === 'set-mode' && c.mode !== 'strict') return 'mode ' + c.mode;
    if (action === 'browser-shield' && args && args.on === false) return 'switches the shield off';
    if (action === 'exception-remove' && !/^[0-9a-f]{6,40}$/i.test(c.id)) return 'id ' + c.id;
    if (action === 'defender-allow-remove' && (!['asr', 'cfa'].includes(c.kind) || !/^[a-z]:\\[^"\r\n\0]+$/i.test(c.file))) return JSON.stringify(c);
    if (action === 'protect-folder-add' && breaksPrograms(real(c.folder))) return `would lock ${real(c.folder)}`;
    return null;
  });
  const shrink = ({ action, args }) => (args && typeof args === 'object' && !Array.isArray(args) ? [
    ...Object.keys(args).map((k) => ({ action, args: Object.fromEntries(Object.entries(args).filter(([x]) => x !== k)) })),
    ...Object.entries(args).filter(([, v]) => typeof v === 'string').flatMap(([k, v]) => [...v.split('\\').map((_, i, l) => l.filter((__, j) => j !== i).join('\\')), ...shrinkText(v)].filter((s) => s.length < v.length).map((s) => ({ action, args: { ...args, [k]: s } })))] : []);
  await contract('request channel: whatever is asked, only strengthening comes out', 20000, gen, prop, shrink);
  await contract('request channel: no spelling of a folder other programs need gets protected', 10000, (r) => ({ action: 'protect-folder-add', args: { folder: r.pick(['C:', 'c:', 'D:']) + r.many(5, () => r.pick(['\\', '\\', '\\', '\\', '/', '\\\\']) + r.pick(SEG)).join('') + r.pick(['', '\\']) } }), prop, shrink);
  const ask = (folder) => ({ action: 'protect-folder-add', args: { folder } });
  await kept('request channel', ['C:\\a\\..\\Windows', 'C:\\a\\..', 'C:\\/Windows', 'C:\\Windows.', 'C:\\Users', 'C:\\Users\\karim', 'C:\\Users\\karim\\x\\..\\AppData'].map(ask), prop);
  const FOLDERS = ['Documents', 'شغل العملاء', "it's mine", 'Work 2026', 'v1.2', 'Windows XP pics', '.git', 'a & b', 'صور (قديم)'];
  await contract('request channel: an ordinary folder is accepted as it is', 3000, (r) => r.pick(['C:\\Users\\karim\\', 'D:\\', 'E:\\Backup\\']) + [r.pick(FOLDERS), ...r.many(3, () => r.pick(FOLDERS))].join('\\'),
    one((f) => { const c = validate('protect-folder-add', { folder: f + '\\' }); return c && c.folder === f ? null : 'refused or changed: ' + JSON.stringify(c); }));
}

// The user's own settings.json (any malware can write it) against what the installed copy keeps locked.
async function lockedSettings() {
  const core = lib('core');
  const defaults = core.settings.watchDownloads.map(core.lower);
  const id = require.resolve(path.join(LIB, 'core'));
  const dir = path.join(TMP, 'inst'); fs.mkdirSync(dir);
  const loadInstalled = (file, policy) => {
    fs.writeFileSync(path.join(dir, 'settings.json'), file);
    const pol = path.join(dir, 'policy.json'); fs.rmSync(pol, { force: true }); if (policy !== undefined) fs.writeFileSync(pol, policy);
    const cached = require.cache[id]; const data = process.env.KG_DATA;
    delete require.cache[id]; process.env.KG_DATA = dir; process.env.KG_POLICY = pol;
    try { const c = require(id); return { mode: c.settings.mode, settings: c.settings }; } finally { require.cache[id] = cached; process.env.KG_DATA = data; delete process.env.KG_POLICY; }
  };
  const empty = path.join(TMP, 'empty'); fs.mkdirSync(empty);
  const KEYS = ['mode', 'allowNeedsAdmin', 'quarantineCritical', 'removeMaliciousPersistence', 'testAutoAnswer', 'watchDownloads', '__proto__', 'decisionTimeout'];
  const VALUES = ['audit', 'strict', 'allow', '', false, true, 0, null, [], {}, [empty], ['C:\\nowhere'], empty, { mode: 'audit' }];
  const gen = (r) => ({
    file: r.bool(0.93) ? `{${r.many(5, () => JSON.stringify(r.pick(KEYS)) + ':' + JSON.stringify(r.pick(VALUES))).join(',')}}` : r.pick(['', '[]', 'null', '"audit"', '{', '\ufeff{"mode":"audit"}']),
    policy: r.pick([undefined, undefined, '', '{', 'null', '[]', '{"mode":"strict"}', '{"mode":"AUDIT"}', '{"mode":["audit"]}', '{"mode":true}', '{"__proto__":{"mode":"audit"}}', '{"mode":"audit"}'])
  });
  const prop = one(({ file, policy }) => {
    const { mode, settings: s } = loadInstalled(file, policy);
    if (mode !== (policy === '{"mode":"audit"}' ? 'audit' : 'strict')) return 'mode ' + mode;
    if (s.allowNeedsAdmin !== true || s.quarantineCritical !== true || s.removeMaliciousPersistence !== true || s.testAutoAnswer !== '') return 'a locked setting changed';
    const watched = s.watchDownloads.map(core.lower); const lost = defaults.filter((d) => !watched.includes(d));
    return lost.length ? 'stopped watching ' + path.basename(lost[0]) : null;
  });
  await contract('settings.json cannot loosen the installed K Guard', 2000, gen, prop, ({ file, policy }) => {
    let j; try { j = JSON.parse(file); } catch { return []; }
    if (!j || typeof j !== 'object' || Array.isArray(j)) return [];
    return [...Object.keys(j).map((k) => ({ file: JSON.stringify(Object.fromEntries(Object.entries(j).filter(([x]) => x !== k))), policy })), ...(policy === undefined ? [] : [{ file, policy: undefined }])];
  });
  await kept('settings.json', [{ file: JSON.stringify({ watchDownloads: [empty] }), policy: undefined }], prop);
}

// ---------- 3. quarantine ----------
async function quarantineTests() {
  const core = lib('core'); const quarantine = lib('quarantine'); const Q = core.QUARANTINE;
  const home = path.join(TMP, 'files'); fs.mkdirSync(home);
  const wipe = (...dirs) => { for (const d of dirs) for (const n of fs.readdirSync(d)) fs.rmSync(path.join(d, n), { recursive: true, force: true }); };
  const bytes = (c) => crypto.createHash('shake256', { outputLength: Math.max(1, c.size) }).update(String(c.fill)).digest().subarray(0, c.size);
  // A file on another drive: Windows refuses to rename across drives (EXDEV), so it has to be copied.
  const acrossDrives = async (on, f) => {
    const keep = fs.renameSync; const inQ = (p) => path.resolve(p).startsWith(Q + path.sep);
    if (on) fs.renameSync = (a, b) => { if (inQ(a) !== inQ(b)) { const e = new Error('EXDEV: cross-device link not permitted'); e.code = 'EXDEV'; throw e; } return keep(a, b); };
    try { return await f(); } finally { fs.renameSync = keep; }
  };
  const NAMES = ['Setup', 'ملف', "it's", 'a b', '.', '\u2019;x;\u2019', '[1]', '%TEMP%', '$x', '😀', '#', '&', 'Z'];
  const gen = (r) => ({ name: r.pick(['', 'sub\\', 'فولدر\\x y\\']) + r.pick(['f', 'ب']) + r.many(5, () => r.pick(NAMES)).join('') + r.pick(['.exe', '.zip', '.txt', 'x']), size: r.pick([0, 1, r.int(64), r.int(5000), r.int(200000)]), fill: r.int(1 << 30), otherDrive: r.bool(0.3), readOnly: r.bool(0.15) });
  const prop = one((c) => acrossDrives(c.otherDrive, async () => {
    const f = path.join(home, c.name); const data = bytes(c);
    try {
      fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, data); if (c.readOnly) fs.chmodSync(f, 0o444);
      const meta = await quarantine.put(f, 'test');
      if (!meta) return fs.existsSync(f) && fs.readdirSync(Q).length === 0 ? 'not quarantined' : 'failed half way';
      if (fs.existsSync(f)) return 'still in its place after quarantine';
      if (!quarantine.list().some((x) => x.id === meta.id && x.original === f)) return 'not in the list';
      quarantine.restore(meta.id);
      if (!fs.readFileSync(f).equals(data)) return 'different bytes came back';
      return fs.existsSync(path.join(Q, meta.id)) ? 'left a copy behind' : null;
    } finally { wipe(home, Q); }
  }));
  const shrink = (c) => [...(c.readOnly ? [{ ...c, readOnly: false }] : []), ...(c.otherDrive ? [{ ...c, otherDrive: false }] : []), ...(c.size ? [{ ...c, size: 0 }, { ...c, size: c.size >> 1 }] : []), ...(c.name !== 'f.txt' ? [{ ...c, name: 'f.txt' }] : [])];
  await contract('quarantine then restore: the same file, byte for byte', 2000, gen, prop, shrink);
  await kept('quarantine', [{ name: 'f.txt', size: 1, fill: 1, otherDrive: true, readOnly: false }, { name: 'f.txt', size: 0, fill: 1, otherDrive: true, readOnly: true }], prop);

  await contract('quarantine: a file changed while in quarantine is not given back as the original', 300, (r) => ({ size: 1 + r.int(3000), fill: r.int(1 << 30), at: r.next(), cut: r.bool(0.3) }), one(async (c) => {
    const f = path.join(home, 'v.exe'); fs.writeFileSync(f, bytes(c));
    try {
      const m = await quarantine.put(f, 'test'); const q = path.join(Q, m.id, 'file.kgq');
      const b = fs.readFileSync(q); b[Math.floor(c.at * b.length)] ^= 1; fs.writeFileSync(q, c.cut ? b.subarray(0, b.length - 1) : b);
      try { quarantine.restore(m.id); } catch { return fs.existsSync(q) && !fs.existsSync(f) ? null : 'refused, but the file moved anyway'; }
      return 'restored';
    } finally { wipe(home, Q); }
  }), (c) => (c.size > 1 ? [{ ...c, size: 1 }] : c.cut ? [{ ...c, cut: false }] : []));

  const IDS = ['', '.', '..', '...', '/', '\\', 'a', 'x\\..', '../..', 'file.kgq', 'meta.json', ' ', '..\\', 'C:'];
  const inside = one(async (id) => {
    const mine = path.join(Q, 'mine0001'); const beside = path.join(core.DATA_DIR, 'beside.txt');
    fs.mkdirSync(mine, { recursive: true }); fs.writeFileSync(path.join(mine, 'meta.json'), '{}'); fs.writeFileSync(beside, 'x');
    for (const f of [quarantine.remove, quarantine.restore]) { try { f(id); } catch { } if (!fs.existsSync(beside) || !fs.existsSync(mine)) return f.name + ' deleted something else'; }
    return null;
  });
  await contract("quarantine: an odd id never touches another item or K Guard's own folder", 500, (r) => (r.bool(0.6) ? r.pick([...IDS, null, undefined, 5]) : r.many(3, () => r.pick(IDS)).join(r.pick(['', '\\', '/']))), inside, (s) => (typeof s === 'string' ? shrinkText(s) : []));
  await kept('quarantine ids', ['', '.', '..'], inside);
  fs.mkdirSync(Q, { recursive: true });
}

// ---------- 4. vault ----------
async function vaultTests() {
  const vault = lib('vault'); vault.setKdfCost(2 ** 10);
  const MASTER = 'made up master phrase 1'; const FIELDS = ['site', 'url', 'username', 'password', 'notes'];
  const entry = (r) => Object.fromEntries(FIELDS.map((f) => [f, (f === 'password' ? 'p' : f === 'site' ? 's' : '') + text(r, 10).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '')]));
  await vault.create(MASTER);
  await contract('vault: what went in comes out after closing and opening', 600, (r) => [entry(r), ...r.many(2, () => entry(r))], one(async (list) => {
    const ids = [];
    try {
      for (const e of list) ids.push(vault.add(e).id);
      vault.lock(); if (!(await vault.unlock(MASTER)).ok) return 'did not open';
      for (let i = 0; i < list.length; i++) { const b = vault.get(ids[i]); for (const f of FIELDS) if (b[f] !== list[i][f]) return 'field ' + f; }
      return null;
    } finally { if (!vault.isUnlocked()) await vault.unlock(MASTER); for (const id of ids) vault.remove(id); }
  }), (l) => [...(l.length > 1 ? shrinkList(l) : []), ...FIELDS.flatMap((f) => shrinkText(l[0][f]).filter((s) => s || (f !== 'password' && f !== 'site')).map((s) => [{ ...l[0], [f]: s }, ...l.slice(1)]))]);

  vault.add({ site: 'example.com', username: 'made-up', password: 'not-a-real-password', notes: 'ملاحظة' });
  const dump = () => JSON.stringify(vault.list().map((e) => vault.get(e.id)));
  const before = dump(); vault.lock();
  const good = fs.readFileSync(vault.FILE); const env = JSON.parse(good.toString('utf8'));
  // 'rejected', 'same' (opened with identical contents) or 'DIFFERENT'.
  const tryOpen = async (buf) => {
    fs.writeFileSync(vault.FILE, buf); vault._test.resetFailures();
    let r; try { r = await vault.unlock(MASTER); } catch { return 'rejected'; }
    if (!r.ok) return 'rejected';
    const now = dump(); vault.lock(); return now === before ? 'same' : 'DIFFERENT';
  };
  await contract('vault: one changed bit in the encrypted data, its tag, IV or salt is rejected', 2500, (r) => ({ part: r.pick(['data', 'data', 'tag', 'iv', 'salt']), at: r.next(), bit: r.int(8) }), one(async (c) => {
    const b = Buffer.from(env[c.part], 'base64'); b[Math.floor(c.at * b.length)] ^= 1 << c.bit;
    const x = await tryOpen(Buffer.from(JSON.stringify({ ...env, [c.part]: b.toString('base64') }))); return x === 'rejected' ? null : x;
  }));
  let same = 0; const dateAt = good.indexOf('"saved"'); let sameElsewhere = 0;
  await contract('vault: any changed byte of the file is rejected, or changes nothing that is stored', 2500, (r) => ({ at: r.int(good.length), to: 1 + r.int(255) }), one(async (c) => {
    const b = Buffer.from(good); b[c.at] ^= c.to; const x = await tryOpen(b);
    if (x === 'same') { same++; if (c.at < dateAt) sameElsewhere++; }
    return x === 'DIFFERENT' ? x : null;
  }));
  console.log(`      (${same} of them still opened with identical contents: ${same - sameElsewhere} in the unprotected "saved" date, ${sameElsewhere} where another spelling gives the same bytes)`);
}

// ---------- 5. what the user allowed ----------
async function allowed() {
  const { unapproved } = lib('exclusions');
  const EX = ['C:\\Games', 'C:\\Games\\', 'c:\\games', 'D:\\شغل', 'D:\\شغل\\', 'D:\\Work\\a b', 'D:\\Work', 'C:\\Users\\k\\AppData\\evil', 'x.exe', 'C:\\t\\x.exe', '.iso', 'iso', 'C', ':', 'a', 'N/A: Must be an administrator'];
  // PowerShell writes a list of one as a bare string, and an empty one as null.
  const asPs = (r, l) => (l.length === 1 && r.bool() ? l[0] : l.length === 0 && r.bool() ? null : l);
  const some = (r, keys) => Object.fromEntries(keys.filter(() => r.bool(0.9)).map((k) => [k, asPs(r, r.many(4, () => r.pick(EX)))]));
  const CUR = ['exPath', 'exProc', 'exExt']; const APPROVED = ['path', 'process', 'extension']; const BEFORE = ['exclusionPath', 'exclusionProcess', 'exclusionExtension'];
  const gen = (r) => ({ cur: some(r, CUR), approved: r.bool(0.95) ? some(r, APPROVED) : r.pick([null, [], {}]), before: some(r, BEFORE) });
  const list = (x) => (x == null ? [] : Array.isArray(x) ? x : [x]);
  const key = (s) => { let x = s.toLowerCase(); while (x.length > 3 && x.endsWith('\\')) x = x.slice(0, -1); return x; };
  const prop = one(({ cur, approved, before }) => {
    const want = [];
    CUR.forEach((c, i) => {
      const ok = [...list(approved && approved[APPROVED[i]]), ...list(before[BEFORE[i]])].map(key);
      for (const v of list(cur[c])) if (!v.startsWith('N/A') && !ok.includes(key(v))) want.push(['ExclusionPath', 'ExclusionProcess', 'ExclusionExtension'][i] + ' ' + v);
    });
    const got = unapproved(cur, approved, before).map((x) => x.kind + ' ' + x.v);
    const extra = got.filter((x) => !want.includes(x)); const missed = want.filter((x) => !got.includes(x));
    return extra.length ? 'would remove an approved one: ' + extra[0] : missed.length ? 'left an unapproved one: ' + missed[0] : null;
  });
  const shrink = (c) => ['cur', 'approved', 'before'].flatMap((k) => Object.keys(c[k] || {}).flatMap((f) => [
    { ...c, [k]: Object.fromEntries(Object.entries(c[k]).filter(([x]) => x !== f)) },
    ...(Array.isArray(c[k][f]) ? shrinkList(c[k][f]).map((l) => ({ ...c, [k]: { ...c[k], [f]: l } })) : [])]));
  await contract('Defender exclusions: approved ones stay, every other one goes', 10000, gen, prop, shrink);
  await kept('Defender exclusions', [
    { cur: { exPath: 'C:\\Games' }, approved: { path: 'C:\\Games' }, before: {} }, { cur: { exPath: ['C:\\Games\\'] }, approved: { path: ['C:\\Games'] }, before: {} },
    { cur: { exPath: 'a' }, approved: { path: 'C:\\a' }, before: {} }, { cur: { exPath: 'a' }, approved: null, before: {} }], prop);

  const exceptions = lib('exceptions');
  const PATHS = ['C:\\Program Files\\App\\a.exe', 'C:\\Program Files\\App\\b.exe', 'C:\\Program Files (x86)\\x.exe', 'C:\\Program FilesX\\a.exe', 'D:\\Games\\g.exe', 'D:\\Games\\g.exe.bak', 'D:\\Games', 'C:\\Users\\k\\Downloads\\ملف.exe', 'C:\\Windows\\x.exe'];
  const HASH = ['a', 'b', 'c'].map((c) => c.repeat(64)); const KINDS = ['process', 'net', 'cam', 'file'];
  const mix = (r, s) => (r.bool() ? s.toUpperCase() : s);
  const write = (l) => { fs.rmSync(exceptions.FILE, { force: true }); fs.writeFileSync(exceptions.FILE, '\ufeff' + JSON.stringify(l)); };
  await contract('exceptions: what the user allowed is allowed, and nothing else', 3000, (r) => ({
    list: r.many(4, () => ({ kind: r.pick(KINDS), path: r.bool(0.9) ? mix(r, r.pick(PATHS)) : '', sha256: r.bool(0.7) ? mix(r, r.pick(HASH)) : '' })),
    kind: r.pick(KINDS), path: mix(r, r.pick(PATHS)), sha256: r.bool(0.7) ? r.pick(HASH) : undefined
  }), one((c) => {
    write(c.list);
    const p = c.path.toLowerCase(); const admin = ['c:\\program files\\', 'c:\\program files (x86)\\', 'c:\\windows\\'].some((d) => p.startsWith(d));
    const want = c.list.some((x) => x.kind === c.kind && ((x.sha256 && c.sha256 && x.sha256.toLowerCase() === c.sha256) || (x.path.toLowerCase() === p && (admin || !x.sha256))));
    const got = exceptions.has(c.kind, { path: c.path, sha256: c.sha256 }); return got === want ? null : `has() = ${got}`;
  }), (c) => shrinkList(c.list).map((l) => ({ ...c, list: l })));
  await contract('exceptions: a program swapped under an allowed name is not allowed', 400, (r) => ({ fill: r.int(1e9), swap: r.bool() }), one(async (c) => {
    const f = path.join(TMP, 'tool.exe'); fs.writeFileSync(f, 'v' + c.fill);
    write([{ kind: 'process', path: f, sha256: crypto.createHash('sha256').update('v' + c.fill).digest('hex') }]);
    if (c.swap) fs.writeFileSync(f, 'w' + c.fill);
    return (await exceptions.check('process', f)) === !c.swap ? null : 'wrong answer';
  }));

  const { isProtectedPath } = lib('firewall');
  const spell = (r, p) => p.split('\\').map((s, i) => (i === 0 ? s : r.pick(['', '', '', '.\\', 'x\\..\\', '\\']) + mix(r, s))).join('\\');
  const never = one((p) => (isProtectedPath(p) ? null : 'K Guard could block it'));
  await contract('firewall: Windows and K Guard are never blocked, however the path is spelled', 5000, (r) => spell(r, r.pick(['C:\\Windows\\System32\\svchost.exe', 'C:\\Program Files\\K Guard\\bin\\node.exe', 'C:\\Windows\\explorer.exe'])), never,
    (p) => p.split('\\').map((_, i, l) => l.filter((__, j) => j !== i).join('\\')).filter((x) => /^c:\\(windows|program files\\k guard)\\.*exe$/i.test(path.win32.resolve(x))));
  await kept('firewall', ['C:\\\\Windows\\x.exe', 'C:\\.\\Windows\\x.exe', 'C:\\x\\..\\Windows\\x.exe'], never);
}

(async () => {
  const only = process.env.KG_PROP_ONLY; // one part by name, e.g. vaultTests
  for (const part of [quoting, requestChannel, lockedSettings, quarantineTests, vaultTests, allowed].filter((p) => !only || p.name === only)) {
    try { await part(); } catch (e) { results.push(false); console.log(`FAIL  ${part.name} stopped - ${e.stack}`); }
  }
  fs.rmSync(TMP, { recursive: true, force: true });
  const failed = results.filter((x) => !x).length;
  console.log(`\n${results.length - failed}/${results.length} passed`);
  process.exit(failed ? 1 : 0);
})();
