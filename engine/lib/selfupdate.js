'use strict';
// K Guard updates itself, like Chrome or Defender: no window, no UAC. The SYSTEM service
//   1. reads the newest release's kguard-update.json and its Ed25519 signature (.sig) from GitHub,
//   2. checks the signature with the public key pinned in the install (engine\data\update-key.pub, Program Files,
//      admin-only); the private key never leaves Karim's PC, so a changed file or a fake release is refused,
//   3. accepts only a version newer than the running one (no downgrade to an old, signed but weaker version),
//   4. downloads the package, checks its SHA-256 and the SHA-256 of every file against the signed list,
//   5. stages it in Program Files\K Guard\versions\<version> and hands over to engine\update-apply.js (run from the
//      staged copy, in its own scheduled task), which swaps the files, restarts K Guard, checks that it came up, and
//      puts the old version back if it did not.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');
const pkg = require('./pkg');

const SOURCE = 'https://github.com/KareemTokka0/k-guard/releases/latest/download/';
const MANIFEST = 'kguard-update.json';
const STATE_NAME = 'update-state.json';
const VERSION_RE = /^\d{1,4}\.\d{1,4}\.\d{1,4}$/;

const readJson = (f, fb) => { try { return JSON.parse(fs.readFileSync(f, 'utf8').replace(/^﻿/, '')); } catch { return fb; } };
const writeJson = (f, v) => { const t = f + '.tmp'; fs.writeFileSync(t, JSON.stringify(v, null, 2)); fs.renameSync(t, f); };
const lower = (s) => String(s || '').toLowerCase();

function newer(a, b) { // a > b
  const x = String(a).split('.').map(Number); const y = String(b).split('.').map(Number);
  for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); }
  return false;
}

function verifySignature(bytes, sigText, publicKeyPem) {
  try {
    const sig = Buffer.from(String(sigText || '').trim(), 'base64');
    if (sig.length !== 64) return false;
    return crypto.verify(null, bytes, crypto.createPublicKey(publicKeyPem), sig);
  } catch { return false; }
}

// The signed manifest, or a reason. Checks everything that does not need the package itself.
function parseManifest(bytes, sigText, publicKeyPem, current) {
  if (!verifySignature(bytes, sigText, publicKeyPem)) return { ok: false, reason: 'bad-signature' };
  let m; try { m = JSON.parse(bytes.toString('utf8')); } catch { return { ok: false, reason: 'bad-manifest' }; }
  if (!m || m.product !== 'K Guard' || !VERSION_RE.test(String(m.version)) || !m.files || typeof m.files !== 'object' || !m.packages) return { ok: false, reason: 'bad-manifest' };
  for (const [rel, f] of Object.entries(m.files)) if (!pkg.safeRel(rel) || !f || !/^[a-f0-9]{64}$/.test(f.sha256) || !Number.isInteger(f.size) || f.size < 0) return { ok: false, reason: 'bad-manifest', file: rel };
  for (const need of ['bin/node.exe', 'engine/system.js', 'engine/agent.js', 'engine/update-apply.js', 'engine/data/update-key.pub']) if (!m.files[need]) return { ok: false, reason: 'incomplete', file: need };
  if (!newer(m.version, current)) return { ok: true, manifest: m, newer: false };
  return { ok: true, manifest: m, newer: true };
}

// ---------- fetching (GitHub, or a local folder named in the admin-only update-config.json) ----------
async function getBytes(source, name, max = 4 * 1024 * 1024) {
  if (/^https:\/\//i.test(source)) {
    const r = await fetch(source + encodeURIComponent(name), { redirect: 'follow', signal: AbortSignal.timeout(30000), headers: { 'User-Agent': 'K-Guard-Updater' } });
    if (!r.ok) throw new Error('http ' + r.status);
    const b = Buffer.from(await r.arrayBuffer());
    if (b.length > max) throw new Error('too large');
    return b;
  }
  const b = fs.readFileSync(path.join(source, name));
  if (b.length > max) throw new Error('too large');
  return b;
}
async function download(source, name, dest, size) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  if (!/^https:\/\//i.test(source)) { fs.copyFileSync(path.join(source, name), dest); return; }
  const r = await fetch(source + encodeURIComponent(name), { redirect: 'follow', signal: AbortSignal.timeout(15 * 60000), headers: { 'User-Agent': 'K-Guard-Updater' } });
  if (!r.ok) throw new Error('http ' + r.status);
  const out = fs.createWriteStream(dest);
  let got = 0;
  try {
    for await (const chunk of r.body) {
      got += chunk.length;
      if (got > size) throw new Error('package larger than the manifest says');
      if (!out.write(chunk)) await new Promise((res) => out.once('drain', res));
    }
  } finally { await new Promise((res) => out.end(res)); }
}

// ---------- staging ----------
// Which installed files can be reused as they are (same SHA-256): the big runtime rarely changes, so most updates
// only download the small "app" package. Hashes are cached by size and time in update-state.json.
async function reusable(root, manifest, cache) {
  const ok = new Set();
  for (const [rel, f] of Object.entries(manifest.files)) {
    const full = path.join(root, ...rel.split('/'));
    let st; try { st = fs.statSync(full); } catch { continue; }
    if (st.size !== f.size) continue;
    const key = `${rel}|${st.size}|${st.mtimeMs}`;
    let sha = cache[key]; if (!sha) { try { sha = await pkg.sha256File(full); cache[key] = sha; } catch { continue; } }
    if (sha === f.sha256) ok.add(rel);
  }
  return ok;
}

// Download, check and unpack one version into <root>\versions\<version>. Returns { dir, package }.
async function stage({ root, manifest, source, cache = {}, log = () => {} }) {
  const versions = path.join(root, 'versions');
  const dir = path.join(versions, manifest.version);
  const have = await reusable(root, manifest, cache);
  const pick = ['app', 'full'].map((k) => ({ k, p: manifest.packages[k] })).find(({ p }) => p && Array.isArray(p.files) && Object.keys(manifest.files).every((rel) => p.files.includes(rel) || have.has(rel)));
  if (!pick) throw new Error('no usable package');
  const { k, p } = pick;
  if (!/^[\w.+-]+\.kgpkg$/.test(String(p.name)) || !/^[a-f0-9]{64}$/.test(p.sha256) || !Number.isInteger(p.size)) throw new Error('bad package entry');
  const file = path.join(versions, '.download', p.name);
  let sha = null; try { if (fs.statSync(file).size === p.size) sha = await pkg.sha256File(file); } catch { }
  if (sha !== p.sha256) {
    log('download', { package: k, size: p.size });
    await download(source, p.name, file, p.size);
    sha = await pkg.sha256File(file);
    if (sha !== p.sha256) { fs.rmSync(file, { force: true }); throw new Error('package checksum differs'); }
  }
  fs.rmSync(dir, { recursive: true, force: true });
  await pkg.unpack(file, dir, (rel) => manifest.files[rel]);
  // Files not in the package come from the running install, checked again by SHA-256.
  for (const [rel, f] of Object.entries(manifest.files)) {
    const dest = path.join(dir, ...rel.split('/'));
    if (fs.existsSync(dest)) continue;
    const src = path.join(root, ...rel.split('/'));
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(src, dest);
    if ((await pkg.sha256File(dest)) !== f.sha256) throw new Error('reused file changed: ' + rel);
  }
  fs.writeFileSync(path.join(dir, 'kguard-update.json'), JSON.stringify(manifest));
  fs.rmSync(file, { force: true });
  return { dir, package: k };
}

// ---------- hand-over: engine\update-apply.js from the staged copy, in its own SYSTEM task ----------
// Its own task, because ending the "K Guard\System" task ends every process in it, and the update has to stop and
// restart that task.
function taskXml({ node, script, args, workDir }) {
  const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const argLine = [script, ...args].map((a) => `"${a}"`).join(' ');
  return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>K Guard update: installs a verified new version and checks it.</Description><Author>K Guard</Author></RegistrationInfo>
  <Triggers />
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <AllowHardTerminate>true</AllowHardTerminate>
    <Hidden>true</Hidden>
  </Settings>
  <Actions Context="Author"><Exec><Command>${esc(node)}</Command><Arguments>${esc(argLine)}</Arguments><WorkingDirectory>${esc(workDir)}</WorkingDirectory></Exec></Actions>
</Task>`;
}
const run = (cmd, args) => new Promise((resolve) => execFile(cmd, args, { windowsHide: true, timeout: 60000 }, (err, so, se) => resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, out: String(so || '') + String(se || '') })));
async function launch({ root, dataDir, dir, from, to }) {
  const xml = path.join(dataDir, 'kguard-update-task.xml');
  fs.writeFileSync(xml, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(taskXml({ node: path.join(dir, 'bin', 'node.exe'), script: path.join(dir, 'engine', 'update-apply.js'), args: ['--root', root, '--data', dataDir, '--staged', dir, '--from', from, '--to', to], workDir: dir }), 'utf16le')]));
  const c = await run('schtasks.exe', ['/Create', '/TN', 'K Guard\\Update', '/XML', xml, '/F']);
  fs.rmSync(xml, { force: true });
  if (c.code !== 0) throw new Error('task create: ' + c.out.trim().slice(0, 200));
  const r = await run('schtasks.exe', ['/Run', '/TN', 'K Guard\\Update']);
  if (r.code !== 0) throw new Error('task run: ' + r.out.trim().slice(0, 200));
}

// Old staged copies and old rollback copies: keep only the newest rollback.
function cleanup(root) {
  const v = path.join(root, 'versions');
  let names = []; try { names = fs.readdirSync(v); } catch { return; }
  const rollbacks = names.filter((n) => /^rollback-/.test(n)).sort((a, b) => (newer(a.slice(9), b.slice(9)) ? -1 : 1));
  for (const n of names) {
    if (n === rollbacks[0]) continue;
    const full = path.join(v, n);
    try { if (Date.now() - fs.statSync(full).mtimeMs > 3600000) fs.rmSync(full, { recursive: true, force: true }); } catch { }
  }
}

// One check: returns what happened. Never throws.
async function checkAndApply({ root, dataDir, current, log = () => {}, launcher = launch }) {
  const statePath = path.join(dataDir, STATE_NAME);
  const state = readJson(statePath, {}) || {};
  let launched = false; // after launch the applier owns update-state.json: never write a stale copy over it
  const save = () => { if (launched) return; try { writeJson(statePath, state); } catch { } };
  state.lastCheck = new Date().toISOString();
  try {
    const cfg = readJson(path.join(dataDir, 'update-config.json'), {}) || {};
    if (cfg.enabled === false) { state.last = 'disabled'; return { status: 'disabled' }; }
    const keyFile = path.join(root, 'engine', 'data', 'update-key.pub');
    if (!fs.existsSync(keyFile)) { state.last = 'no-key'; return { status: 'no-key' }; }
    const source = typeof cfg.source === 'string' && cfg.source ? (/^https:\/\//i.test(cfg.source) ? cfg.source.replace(/\/?$/, '/') : cfg.source) : SOURCE;
    const bytes = await getBytes(source, MANIFEST);
    const sig = (await getBytes(source, MANIFEST + '.sig', 4096)).toString('utf8');
    const p = parseManifest(bytes, sig, fs.readFileSync(keyFile, 'utf8'), current);
    if (!p.ok) {
      state.last = p.reason;
      if (state.refused !== p.reason) log('refused', 'warn', { reason: p.reason, file: p.file });
      state.refused = p.reason;
      return { status: 'refused', reason: p.reason };
    }
    state.refused = null;
    const m = p.manifest;
    state.latest = m.version;
    if (!p.newer) { state.last = 'up-to-date'; return { status: 'up-to-date', version: m.version }; }
    if ((state.bad || []).includes(m.version)) { state.last = 'skipped-bad'; return { status: 'skipped-bad', version: m.version }; }
    if (state.applying && state.applying.to === m.version && Date.now() - Date.parse(state.applying.time) < 45 * 60000) return { status: 'applying', version: m.version };
    state.hashCache = state.hashCache || {};
    const st = await stage({ root, manifest: m, source, cache: state.hashCache, log: (what, d) => log(what, 'info', { version: m.version, ...d }) });
    if (Object.keys(state.hashCache).length > 3000) state.hashCache = {};
    state.applying = { from: current, to: m.version, time: new Date().toISOString(), package: st.package };
    state.last = 'applying';
    save();
    launched = true;
    await launcher({ root, dataDir, dir: st.dir, from: current, to: m.version });
    log('applying', 'info', { from: current, to: m.version, package: st.package });
    return { status: 'applying', version: m.version, package: st.package };
  } catch (e) {
    state.last = 'error'; state.error = String(e && e.message || e).slice(0, 300);
    return { status: 'error', error: state.error };
  } finally { save(); }
}

module.exports = { checkAndApply, stage, parseManifest, verifySignature, newer, cleanup, taskXml, SOURCE, MANIFEST };
