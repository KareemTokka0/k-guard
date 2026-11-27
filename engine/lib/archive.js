'use strict';
// Looks inside an archive without running anything: what it holds, whether it is password-protected or padded,
// where it was downloaded from, and whether the programs inside are signed. Returns a scored verdict.
const fs = require('fs');
const path = require('path');
const os = require('os');
const zlib = require('zlib');
const { execFile } = require('child_process');
const { threats, lower, regexList, DATA_DIR } = require('./core');
const { readZone, sourceRisk } = require('./reputation');

const EXEC = new Set(threats.executableExtensions);
const SCRIPT = new Set(threats.scriptExtensions);
const ARCH = new Set(threats.archiveExtensions);
const RISKY_NAMES = regexList(threats.riskyFileNamePatterns);
const MB = 1024 * 1024;

const ext = (n) => lower(path.extname(n));
const isArchive = (n) => ARCH.has(ext(n)) || /\.(part\d+\.rar|r\d\d|z\d\d|7z\.\d{3})$/i.test(n);

// ---------- ZIP, read natively from the central directory (ZIP64 aware) ----------
function readZipEntries(file) {
  const fd = fs.openSync(file, 'r');
  try {
    const size = fs.fstatSync(fd).size;
    const tailLen = Math.min(size, 65557 + 20);
    const tail = Buffer.alloc(tailLen);
    fs.readSync(fd, tail, 0, tailLen, size - tailLen);
    let eocd = -1;
    for (let i = tailLen - 22; i >= 0; i--) if (tail.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
    if (eocd < 0) throw new Error('not a zip (no end record)');
    let count = tail.readUInt16LE(eocd + 10);
    let cdSize = tail.readUInt32LE(eocd + 12);
    let cdOff = tail.readUInt32LE(eocd + 16);
    if (cdOff === 0xffffffff || count === 0xffff) {
      const loc = eocd - 20;
      if (loc >= 0 && tail.readUInt32LE(loc) === 0x07064b50) {
        const z64Off = Number(tail.readBigUInt64LE(loc + 8));
        const z64 = Buffer.alloc(56); fs.readSync(fd, z64, 0, 56, z64Off);
        if (z64.readUInt32LE(0) === 0x06064b50) {
          count = Number(z64.readBigUInt64LE(32)); cdSize = Number(z64.readBigUInt64LE(40)); cdOff = Number(z64.readBigUInt64LE(48));
        }
      }
    }
    if (cdSize > 64 * MB) throw new Error('central directory too large');
    const cd = Buffer.alloc(cdSize); fs.readSync(fd, cd, 0, cdSize, cdOff);
    const entries = [];
    let p = 0;
    while (p + 46 <= cd.length && cd.readUInt32LE(p) === 0x02014b50 && entries.length < 200000) {
      const flags = cd.readUInt16LE(p + 8), method = cd.readUInt16LE(p + 10);
      let csize = cd.readUInt32LE(p + 20), usize = cd.readUInt32LE(p + 24);
      const nlen = cd.readUInt16LE(p + 28), xlen = cd.readUInt16LE(p + 30), clen = cd.readUInt16LE(p + 32);
      let lho = cd.readUInt32LE(p + 42);
      const utf8 = flags & 0x800;
      const name = cd.slice(p + 46, p + 46 + nlen).toString(utf8 ? 'utf8' : 'latin1');
      let x = p + 46 + nlen; const xend = x + xlen;
      while (x + 4 <= xend) {
        const id = cd.readUInt16LE(x), len = cd.readUInt16LE(x + 2); let q = x + 4;
        if (id === 0x0001) {
          if (usize === 0xffffffff && q + 8 <= x + 4 + len) { usize = Number(cd.readBigUInt64LE(q)); q += 8; }
          if (csize === 0xffffffff && q + 8 <= x + 4 + len) { csize = Number(cd.readBigUInt64LE(q)); q += 8; }
          if (lho === 0xffffffff && q + 8 <= x + 4 + len) { lho = Number(cd.readBigUInt64LE(q)); }
        }
        x += 4 + len;
      }
      entries.push({ name, size: usize, packed: csize, encrypted: !!(flags & 1) || method === 99, method, offset: lho, dir: name.endsWith('/') });
      p += 46 + nlen + xlen + clen;
    }
    return entries;
  } finally { fs.closeSync(fd); }
}

function extractZipEntry(file, entry, dest) {
  if (entry.encrypted || entry.packed > 80 * MB) return null;
  const fd = fs.openSync(file, 'r');
  try {
    const lh = Buffer.alloc(30); fs.readSync(fd, lh, 0, 30, entry.offset);
    if (lh.readUInt32LE(0) !== 0x04034b50) return null;
    const start = entry.offset + 30 + lh.readUInt16LE(26) + lh.readUInt16LE(28);
    const data = Buffer.alloc(entry.packed); fs.readSync(fd, data, 0, entry.packed, start);
    let out;
    if (entry.method === 0) out = data; else if (entry.method === 8) out = zlib.inflateRawSync(data, { maxOutputLength: 200 * MB }); else return null;
    fs.writeFileSync(dest, out);
    return dest;
  } finally { fs.closeSync(fd); }
}

// ---------- RAR, 7z, ISO, CAB...: 7-Zip when installed, else Windows' own tar (libarchive) ----------
const SEVENZIP = ['C:\\Program Files\\7-Zip\\7z.exe', 'C:\\Program Files (x86)\\7-Zip\\7z.exe'].find((p) => fs.existsSync(p));
const TAR = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe');
const run = (exe, args, timeout = 60000) => new Promise((resolve) => {
  execFile(exe, args, { windowsHide: true, timeout, maxBuffer: 64 * MB, encoding: 'utf8' }, (err, stdout, stderr) => resolve({ err, stdout: stdout || '', stderr: stderr || '' }));
});

async function listWith7z(file) {
  // A dummy password stops 7-Zip from waiting on a prompt; "Wrong password" then means encrypted headers.
  const r = await run(SEVENZIP, ['l', '-slt', '-ba', '-pKGUARD-NO-PASSWORD', '-sccUTF-8', file]);
  const text = r.stdout + r.stderr;
  if (/Wrong password|Can not open encrypted archive/i.test(text) && !/Path = /.test(r.stdout)) return { entries: [], headersEncrypted: true };
  const entries = [];
  for (const block of r.stdout.split(/\r?\n\r?\n/)) {
    const m = {}; for (const line of block.split(/\r?\n/)) { const i = line.indexOf(' = '); if (i > 0) m[line.slice(0, i)] = line.slice(i + 3); }
    if (!m.Path) continue;
    entries.push({ name: m.Path.replace(/\\/g, '/'), size: Number(m.Size) || 0, packed: Number(m['Packed Size']) || 0, encrypted: m.Encrypted === '+', dir: m.Folder === '+' || /D/.test(m.Attributes || '') });
  }
  if (!entries.length && r.err) throw new Error((r.stderr || String(r.err)).split('\n')[0]);
  return { entries };
}

async function listWithTar(file) {
  const r = await run(TAR, ['-tvf', file]);
  if (r.err && !r.stdout) {
    if (/encrypt|passphrase/i.test(r.stderr)) return { entries: [], headersEncrypted: true };
    throw new Error((r.stderr || String(r.err)).split('\n')[0]);
  }
  const entries = [];
  for (const line of r.stdout.split(/\r?\n/)) {
    // bsdtar: "-rw-rw-r--  0 0      0     12345 Jan 01  2026 dir/name.exe"
    const m = line.match(/^(\S+)\s+\d+\s+\S+\s+\S+\s+(\d+)\s+\w{3}\s+\d+\s+[\d:]+\s+(.+)$/);
    if (m) entries.push({ name: m[3], size: Number(m[2]), packed: 0, encrypted: /encrypt/i.test(r.stderr), dir: m[1].startsWith('d') });
  }
  return { entries, encryptedHint: /encrypt/i.test(r.stderr) };
}

async function extractWithTool(file, entry, dest) {
  const dir = path.dirname(dest);
  if (SEVENZIP) {
    const r = await run(SEVENZIP, ['e', '-y', '-pKGUARD-NO-PASSWORD', `-o${dir}`, file, entry.name.replace(/\//g, '\\')], 120000);
    const out = path.join(dir, path.basename(entry.name));
    if (!r.err && fs.existsSync(out)) { if (out !== dest) fs.renameSync(out, dest); return dest; }
    return null;
  }
  const r = await run(TAR, ['-xf', file, '-C', dir, entry.name], 120000);
  const out = path.join(dir, entry.name);
  if (!r.err && fs.existsSync(out)) { fs.renameSync(out, dest); return dest; }
  return null;
}

async function listEntries(file) {
  if (ext(file) === '.zip' || ext(file) === '.jar' || ext(file) === '.apk') {
    try { return { entries: readZipEntries(file), engine: 'zip' }; } catch (e) { /* fall through: maybe not really a zip */ }
  }
  if (SEVENZIP) return { ...(await listWith7z(file)), engine: '7z' };
  return { ...(await listWithTar(file)), engine: 'tar' };
}

// ---------- scoring ----------
const SETUP_NAME = /(^|[\\/])(setup|install(er)?|launcher|start|run|game|play|crack|patch|loader|activator|keygen|update)[\\/]|(setup|install|launcher|crack|patch|loader|activator|keygen)[^\\/]*\.(exe|msi|bat|cmd|lnk)$|(^|[\\/])(start|run|game|play|update)[^\\/]*\.(exe|msi|bat|cmd|lnk)$/i;
const CRACK_MARKERS = regexList(threats.crackMarkers || []);
const DOUBLE_EXT = /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|mp4|mp3|txt|zip|rar)\s*\.(exe|scr|com|pif|bat|cmd|vbs|vbe|js|hta|lnk|msi)$/i;
const RENPY = /(^|\/)(renpy|lib\/py|lib\/python|.*\.rpa$|.*\.rpyc$)/i;
const IOC_FILES = new Set(threats.incidentIOCs.fileNames.map(lower));

async function analyzeArchive(file, opts = {}) {
  const st = fs.statSync(file);
  const res = { file, name: path.basename(file), size: st.size, signals: [], score: 0, entries: 0, executables: [], engine: null };
  const add = (code, weight, ar, detail) => { res.signals.push({ code, weight, ar, detail }); res.score += weight; };

  const zone = readZone(file);
  res.source = zone;
  const src = sourceRisk(zone);
  if (src) add(src.code, src.weight, src.ar, src.detail);
  if (RISKY_NAMES.some((r) => r.test(res.name))) add('RISKY_NAME', 2, 'اسم الملف شبه أسماء الألعاب والبرامج المكركة', res.name);

  let listing;
  try { listing = await listEntries(file); } catch (e) { res.error = e.message; add('UNREADABLE', 1, 'الملف ما اتفتحش للفحص، ممكن يكون تالف أو متلغم', e.message); return finish(res); }
  res.engine = listing.engine;
  if (listing.headersEncrypted) {
    add('ENCRYPTED_HEADERS', 4, 'الملف مقفول بباسورد لدرجة إن أسماء الملفات اللي جواه مخفية، ودي حيلة معروفة لتفادي برامج الحماية');
    return finish(res);
  }
  const files = listing.entries.filter((e) => !e.dir);
  res.entries = files.length;
  const exe = files.filter((e) => EXEC.has(ext(e.name)));
  const scripts = files.filter((e) => SCRIPT.has(ext(e.name)));
  const lnks = files.filter((e) => ext(e.name) === '.lnk');
  const encrypted = files.filter((e) => e.encrypted);
  const nested = files.filter((e) => isArchive(e.name));
  res.executables = exe.slice(0, 50).map((e) => ({ name: e.name, size: e.size, encrypted: e.encrypted }));

  const crackFiles = files.filter((e) => CRACK_MARKERS.some((r) => r.test(path.basename(e.name))));
  if (crackFiles.length) add('CRACK_MARKER', exe.length ? 4 : 2, 'جواه ملفات بتقول صراحة إن ده برنامج مكرك (crack أو keygen أو activator)، والبرامج المكركة هي أكبر باب لبرامج سرقة الباسوردات', crackFiles.slice(0, 3).map((e) => e.name).join(', '));
  if (exe.length) add('EXEC_INSIDE', 1, `جواه ${exe.length} برنامج أو ملف تشغيل`, exe.slice(0, 5).map((e) => e.name).join(', '));
  const setups = exe.filter((e) => SETUP_NAME.test(e.name) && ext(e.name) !== '.url');
  if (setups.length) add('SETUP_INSIDE', 1, 'جواه ملف تسطيب أو تشغيل (Setup)', setups.slice(0, 3).map((e) => e.name).join(', '));
  if (lnks.length) add('LNK_INSIDE', 3, 'جواه اختصار (.lnk)، والاختصارات جوه الملفات المضغوطة طريقة شائعة لتشغيل أوامر مخفية', lnks.slice(0, 3).map((e) => e.name).join(', '));
  if (scripts.length) add('SCRIPT_INSIDE', 2, 'جواه سكربت (bat أو vbs أو js أو ps1) ممكن يشغّل أوامر على الجهاز', scripts.slice(0, 3).map((e) => e.name).join(', '));
  if (encrypted.length && exe.some((e) => e.encrypted)) add('ENCRYPTED_EXEC', 4, 'البرامج اللي جواه مقفولة بباسورد، فبرنامج الحماية ما يقدرش يفحصها، ودي حيلة معروفة في البرامج المكركة الملغمة');
  else if (encrypted.length) add('ENCRYPTED', 1, 'فيه ملفات مقفولة بباسورد');
  const dbl = files.filter((e) => DOUBLE_EXT.test(e.name));
  if (dbl.length) add('DOUBLE_EXTENSION', 5, 'فيه ملف متنكر: شكله صورة أو مستند لكنه في الحقيقة برنامج', dbl.slice(0, 3).map((e) => e.name).join(', '));
  const padded = exe.filter((e) => e.size > 150 * MB && /\.(exe|dll|msi|scr)$/i.test(e.name) && (!e.packed || e.size / Math.max(1, e.packed) > 20));
  if (padded.length) add('PADDED_EXEC', 4, 'فيه برنامج حجمه منفوخ بحشو فاضي عشان يعدّي من فحص الحماية', padded.map((e) => `${e.name} (${Math.round(e.size / MB)} MB)`).join(', '));
  if (nested.length && exe.length === 0) add('NESTED_ARCHIVE', 1, 'جواه ملف مضغوط تاني', nested.slice(0, 3).map((e) => e.name).join(', '));
  if (nested.length && exe.length) add('NESTED_WITH_EXEC', 1, 'جواه ملفات مضغوطة تانية ومعاها برامج');
  if (files.some((e) => RENPY.test(e.name)) && setups.length) add('RENPY_SETUP', 2, 'جواه محرك Ren\'Py/Python مع ملف Setup، وده نفس شكل حملة RenEngine اللي سرقت باسوردات 400 ألف جهاز');
  const iocHits = files.filter((e) => IOC_FILES.has(lower(path.basename(e.name))));
  if (iocHits.length >= 2) add('INCIDENT_IOC', 5, 'جواه نفس ملفات الهجمة اللي اتعرض لها جهاز الشغل في أكتوبر', iocHits.map((e) => e.name).join(', '));
  if (exe.length && files.length <= 3 && exe.length === files.length && st.size < 15 * MB) add('LONE_EXEC', 1, 'الملف المضغوط فيه برنامج لوحده تقريبًا');

  // Programs inside: pull the first few out to a private folder, check their signature, delete them. Nothing runs.
  if (opts.checkSignatures && opts.worker && exe.length) {
    const dir = fs.mkdtempSync(path.join(DATA_DIR, 'inspect-'));
    try {
      const pick = exe.filter((e) => /\.(exe|msi|dll|scr)$/i.test(e.name) && !e.encrypted && e.size < 80 * MB).slice(0, 4);
      const sigs = [];
      for (const [i, e] of pick.entries()) {
        // Keep the real extension: Windows picks the signature format from it. The folder is private and
        // deleted right after; nothing in it is ever started.
        fs.mkdirSync(path.join(dir, String(i)));
        const dest = path.join(dir, String(i), path.basename(e.name).replace(/[<>:"|?*]/g, '_'));
        let out = null;
        try { out = listing.engine === 'zip' ? extractZipEntry(file, e, dest) : await extractWithTool(file, e, dest); } catch { out = null; }
        if (!out) continue;
        try { const s = await opts.worker.call('sig', { path: out }); sigs.push({ name: e.name, ...s }); } catch { /* ignore */ }
      }
      res.signatures = sigs;
      const bad = sigs.filter((s) => s.status === 'HashMismatch');
      const unsigned = sigs.filter((s) => s.status === 'NotSigned' || s.status === 'UnknownError');
      const good = sigs.filter((s) => s.status === 'Valid');
      if (bad.length) add('TAMPERED_SIGNATURE', 6, 'فيه برنامج توقيعه متلعب فيه: حد عدّل برنامج أصلي وحط فيه حاجة', bad.map((s) => s.name).join(', '));
      if (unsigned.length && setups.length) add('UNSIGNED_SETUP', 2, 'ملف التسطيب مش موقّع من أي شركة، يعني مفيش حد معروف مسؤول عنه', unsigned.map((s) => s.name).join(', '));
      if (good.length && !unsigned.length && !bad.length) add('SIGNED_OK', -2, 'البرامج اللي جواه موقّعة من: ' + [...new Set(good.map((s) => s.signer))].join('، '));
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
  return finish(res);
}

function finish(res) {
  res.score = Math.max(0, res.score);
  res.verdict = res.score >= 9 ? 'critical' : res.score >= 6 ? 'danger' : res.score >= 3 ? 'warn' : res.score > 0 ? 'info' : 'clean';
  return res;
}

module.exports = { analyzeArchive, readZipEntries, isArchive, listEntries, SEVENZIP };
