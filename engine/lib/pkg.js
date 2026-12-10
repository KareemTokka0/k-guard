'use strict';
// K Guard update package (.kgpkg): gzip of  "KGPKG1\n" + uint32 LE header length + header JSON + the files' bytes.
// Header: { files: [{ path, size, sha256 }] } in the order the bytes follow. Node's own zlib and crypto only (no npm,
// no zip tool), and every file is checked against the signed manifest before it is used.
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
const { pipeline } = require('stream/promises');

const MAGIC = Buffer.from('KGPKG1\n');
const MAX_HEADER = 4 * 1024 * 1024;
const MAX_TOTAL = 1024 * 1024 * 1024;
// What an install may contain: these folders, and these files at the top. Nothing else, nowhere else.
const TOP_DIRS = new Set(['bin', 'engine', 'ui', 'setup']);
const TOP_FILES = new Set(['install.ps1', 'uninstall.ps1', 'install k guard.cmd', 'uninstall k guard.cmd', 'license', 'readme.md', 'claude.md']);

// A relative path inside the install, with forward slashes: no "..", no drive, no backslash, no empty part.
function safeRel(p) {
  const s = String(p || '');
  if (!s || s.length > 260 || /[\\:\0*?"<>|]/.test(s) || /[\x00-\x1f]/.test(s) || s.startsWith('/')) return false;
  const parts = s.split('/');
  if (parts.some((x) => !x || x === '.' || x === '..' || /[ .]$/.test(x))) return false;
  return parts.length === 1 ? TOP_FILES.has(s.toLowerCase()) : TOP_DIRS.has(parts[0].toLowerCase());
}

function sha256File(file) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    fs.createReadStream(file).on('error', reject).on('data', (d) => h.update(d)).on('end', () => resolve(h.digest('hex')));
  });
}

// rootDir + relative paths -> outFile. Returns { sha256, size, files }.
async function pack(rootDir, rels, outFile) {
  const files = [];
  for (const rel of rels) {
    if (!safeRel(rel)) throw new Error('unsafe path in package: ' + rel);
    const full = path.join(rootDir, ...rel.split('/'));
    const st = fs.statSync(full);
    files.push({ path: rel, size: st.size, sha256: await sha256File(full) });
  }
  const header = Buffer.from(JSON.stringify({ files }));
  const len = Buffer.alloc(4); len.writeUInt32LE(header.length);
  async function* body() {
    yield MAGIC; yield len; yield header;
    for (const f of files) for await (const chunk of fs.createReadStream(path.join(rootDir, ...f.path.split('/')))) yield chunk;
  }
  fs.mkdirSync(path.dirname(outFile), { recursive: true });
  await pipeline(body, zlib.createGzip({ level: 9 }), fs.createWriteStream(outFile));
  return { sha256: await sha256File(outFile), size: fs.statSync(outFile).size, files };
}

// pkgFile -> files under destDir. expect(rel) returns the manifest's { sha256, size } for that path (or nothing:
// refused). Throws on anything unexpected; destDir is then left half-written and the caller deletes it.
async function unpack(pkgFile, destDir, expect) {
  const raw = destDir.replace(/[\\/]+$/, '') + '.raw';
  fs.mkdirSync(path.dirname(raw), { recursive: true });
  fs.rmSync(raw, { force: true });
  let total = 0;
  const limit = new (require('stream').Transform)({ transform(c, e, cb) { total += c.length; cb(total > MAX_TOTAL ? new Error('package too large') : null, c); } });
  await pipeline(fs.createReadStream(pkgFile), zlib.createGunzip(), limit, fs.createWriteStream(raw));
  const fd = fs.openSync(raw, 'r');
  const out = [];
  try {
    let pos = 0;
    const read = (n) => { const b = Buffer.alloc(n); const got = fs.readSync(fd, b, 0, n, pos); if (got !== n) throw new Error('package truncated'); pos += n; return b; };
    if (!read(MAGIC.length).equals(MAGIC)) throw new Error('not a K Guard package');
    const hl = read(4).readUInt32LE(0);
    if (hl > MAX_HEADER) throw new Error('bad package header');
    const header = JSON.parse(read(hl).toString('utf8'));
    if (!header || !Array.isArray(header.files) || header.files.length > 5000) throw new Error('bad package header');
    const seen = new Set();
    for (const f of header.files) {
      const want = safeRel(f.path) && !seen.has(f.path.toLowerCase()) ? expect(f.path) : null;
      if (!want || want.size !== f.size || want.sha256 !== f.sha256) throw new Error('package file not in the signed manifest: ' + String(f.path).slice(0, 120));
      seen.add(f.path.toLowerCase());
      const dest = path.join(destDir, ...f.path.split('/'));
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      const wfd = fs.openSync(dest, 'w');
      const h = crypto.createHash('sha256');
      try {
        const buf = Buffer.alloc(1024 * 1024);
        for (let left = f.size; left > 0;) {
          const n = fs.readSync(fd, buf, 0, Math.min(buf.length, left), pos);
          if (n <= 0) throw new Error('package truncated');
          pos += n; left -= n; h.update(buf.subarray(0, n)); fs.writeSync(wfd, buf, 0, n);
        }
      } finally { fs.closeSync(wfd); }
      if (h.digest('hex') !== f.sha256) throw new Error('checksum differs: ' + f.path);
      out.push(f.path);
    }
    if (pos !== fs.fstatSync(fd).size) throw new Error('extra bytes after the last file');
  } finally { fs.closeSync(fd); fs.rmSync(raw, { force: true }); }
  return out;
}

module.exports = { pack, unpack, safeRel, sha256File, TOP_DIRS, TOP_FILES };
