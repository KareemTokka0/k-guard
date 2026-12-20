'use strict';
// Quarantine: moves a dangerous file into K Guard's quarantine folder under a harmless name, with a record of
// where it came from, so it can never run by accident and can be put back only with administrator approval.
// Contract. Requires: a normal file the caller may read and delete.
//   put: ensures the file is gone from its place and kept whole in quarantine, or is still whole in its place.
//   restore: ensures the original place holds the same bytes that were quarantined, or throws and moves nothing.
//   restore, remove: ensure only the item with that id is touched, whatever the id is.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { QUARANTINE, record, sha256File, writeJson, readJson, hasReparse } = require('./core');

// The folder of one item. Ids are made in put(); anything else ("", "..") would point at the whole quarantine or at
// K Guard's own data folder.
function itemDir(id) {
  if (!/^[a-z0-9]{6,24}$/i.test(String(id))) throw new Error('not found');
  return path.join(QUARANTINE, String(id));
}
// Windows cannot rename a file onto another drive: copy it, then delete the first one. If that fails, the copy goes.
function move(from, to) {
  try { fs.renameSync(from, to); return; } catch { }
  fs.copyFileSync(from, to, fs.constants.COPYFILE_EXCL);
  try { fs.rmSync(from, { force: true }); } catch (e) { fs.rmSync(to, { force: true }); throw e; }
}
function sameContents(file, meta) {
  if (fs.statSync(file).size !== meta.size) return false;
  if (!meta.sha256) return true; // the hash could not be read at quarantine time
  const h = crypto.createHash('sha256'); const buf = Buffer.alloc(1 << 20); const fd = fs.openSync(file, 'r');
  try { for (let n; (n = fs.readSync(fd, buf, 0, buf.length, null)) > 0;) h.update(buf.subarray(0, n)); } finally { fs.closeSync(fd); }
  return h.digest('hex') === String(meta.sha256).toLowerCase();
}

async function put(file, reason) {
  try {
    if (!file || !fs.existsSync(file)) return null;
    if (hasReparse(file)) { record('quarantine', 'warn', { action: 'refused-link', file }); return null; } // junction-swap guard (runs as SYSTEM too)
    const st = fs.statSync(file);
    if (!st.isFile()) return null;
    let sha = null; try { sha = await sha256File(file); } catch { }
    const id = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    const dir = path.join(QUARANTINE, id);
    fs.mkdirSync(dir, { recursive: true });
    const target = path.join(dir, 'file.kgq');
    try { move(file, target); } catch (e) { fs.rmSync(dir, { recursive: true, force: true }); throw e; }
    const meta = { id, original: file, name: path.basename(file), size: st.size, sha256: sha, reason, time: new Date().toISOString() };
    writeJson(path.join(dir, 'meta.json'), meta);
    record('quarantine', 'danger', { action: 'quarantined', ...meta });
    return meta;
  } catch (e) {
    record('quarantine', 'error', { action: 'failed', file, message: e.message });
    return null;
  }
}

function list() {
  try {
    return fs.readdirSync(QUARANTINE).map((id) => readJson(path.join(QUARANTINE, id, 'meta.json'), null)).filter(Boolean).sort((a, b) => b.time.localeCompare(a.time));
  } catch { return []; }
}

// Called only after the user confirmed through the Windows administrator prompt (see decide.confirmElevated).
function restore(id) {
  const dir = itemDir(id);
  const meta = readJson(path.join(dir, 'meta.json'), null);
  if (!meta) throw new Error('not found');
  if (fs.existsSync(meta.original)) throw new Error('a file already exists at the original place');
  if (!sameContents(path.join(dir, 'file.kgq'), meta)) throw new Error('the file changed while in quarantine');
  fs.mkdirSync(path.dirname(meta.original), { recursive: true });
  move(path.join(dir, 'file.kgq'), meta.original);
  fs.rmSync(dir, { recursive: true, force: true });
  record('quarantine', 'warn', { action: 'restored', ...meta });
  return meta;
}

function remove(id) {
  const dir = itemDir(id);
  const meta = readJson(path.join(dir, 'meta.json'), null);
  fs.rmSync(dir, { recursive: true, force: true });
  record('quarantine', 'info', { action: 'deleted', ...(meta || { id }) });
}

module.exports = { put, list, restore, remove };
