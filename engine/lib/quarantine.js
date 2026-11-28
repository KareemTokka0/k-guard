'use strict';
// Quarantine: moves a dangerous file into K Guard's quarantine folder under a harmless name, with a record of
// where it came from, so it can never run by accident and can be put back only with administrator approval.
const fs = require('fs');
const path = require('path');
const { QUARANTINE, record, sha256File, writeJson, readJson, hasReparse } = require('./core');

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
    try { fs.renameSync(file, target); } catch { fs.copyFileSync(file, target); fs.rmSync(file, { force: true }); }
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
  const dir = path.join(QUARANTINE, path.basename(id));
  const meta = readJson(path.join(dir, 'meta.json'), null);
  if (!meta) throw new Error('not found');
  if (fs.existsSync(meta.original)) throw new Error('a file already exists at the original place');
  fs.mkdirSync(path.dirname(meta.original), { recursive: true });
  fs.renameSync(path.join(dir, 'file.kgq'), meta.original);
  fs.rmSync(dir, { recursive: true, force: true });
  record('quarantine', 'warn', { action: 'restored', ...meta });
  return meta;
}

function remove(id) {
  const dir = path.join(QUARANTINE, path.basename(id));
  const meta = readJson(path.join(dir, 'meta.json'), null);
  fs.rmSync(dir, { recursive: true, force: true });
  record('quarantine', 'info', { action: 'deleted', ...(meta || { id }) });
}

module.exports = { put, list, restore, remove };
