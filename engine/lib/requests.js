'use strict';
// Request channel from the user's agent to the SYSTEM service, for actions that only STRENGTHEN protection
// (re-apply the Defender profile, protect one more folder, take back an exception, lock the browsers down...).
// Those need administrator rights but must not cost the user a UAC prompt. Anything that weakens protection is not
// on the list and still goes through Windows' administrator prompt (design rule: "weakening needs UAC").
//
// %ProgramData%\K Guard\requests   users may create a file (they cannot list or read anyone else's)
// %ProgramData%\K Guard\responses  written by the service, readable by users
// The agent writes <id>.tmp, renames it to <id>.json; the service answers <id>.ack at once and <id>.json when done.
// Any program running as the user can drop a request, so the service checks every one again and refuses anything
// that is not on the strengthening list with plain, valid arguments.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const BASE = () => process.env.KG_REQUESTS_BASE || path.join(process.env.ProgramData || 'C:\\ProgramData', 'K Guard');
const dirs = (base) => ({ req: path.join(base || BASE(), 'requests'), res: path.join(base || BASE(), 'responses') });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const readJson = (f) => { try { return JSON.parse(fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; } };

// Actions the service may run for any local user, with the checks each argument must pass.
const PLAIN_PATH = /^[a-z]:\\[^\r\n\0"<>|*?]+$/i;
// True for a path written the one plain way: no ".", "..", "/", doubled "\", short name (PROGRA~1), stream, or name
// ending in a dot or space. Windows turns all of those into another path, so a check on the text would miss it.
const onlySpelling = (p) => p.slice(3).split('\\').every((s) => s && !/[/:]|[. ]$|~\d/.test(s));
const STRENGTHEN = {
  harden: () => ({}),
  'exception-remove': (a) => (/^[0-9a-f]{6,40}$/i.test(String(a.id || '')) ? { id: String(a.id) } : null),
  'defender-allow-remove': (a) => ((a.kind === 'asr' || a.kind === 'cfa') && PLAIN_PATH.test(String(a.file || '')) ? { kind: a.kind, file: String(a.file) } : null),
  'protect-folder-add': (a) => {
    const f = String(a.folder || '').replace(/\\+$/, '');
    // Never a whole drive, Windows, Program Files, ProgramData, an AppData folder, or C:\Users and a whole user
    // folder (AppData is inside them): protecting those would break every program that writes there (a request any
    // user-level program could make).
    if (!PLAIN_PATH.test(f) || !onlySpelling(f) || /^[a-z]:\\users(\\[^\\]+)?$/i.test(f) || /^[a-z]:$/i.test(f) || /^[a-z]:\\(windows|program files|program files \(x86\)|programdata)(\\|$)/i.test(f) || /\\appdata(\\|$)/i.test(f)) return null;
    return { folder: f };
  },
  'browser-lockdown': () => ({}),
  'browser-shield': (a) => (a.on === false ? null : {}), // removing it weakens: UAC
  'set-mode': (a) => (a.mode === 'strict' ? { mode: 'strict' } : null) // "audit" weakens: UAC
};
// Requires: nothing; action and args are whatever any program dropped in the folder.
// Ensures: null, or clean arguments for an action on the list above that only strengthens protection: never mode
// "audit", never the browser shield off, never a folder whose real place would break other programs.
const validate = (action, args) => (Object.prototype.hasOwnProperty.call(STRENGTHEN, action) ? STRENGTHEN[action](args || {}) : null);

// ---------- agent side ----------
// Resolves to { code, report, viaService: true }, or null when no service answered (not installed, an older
// version, or stopped): the caller then falls back to the UAC prompt.
async function send(action, args = {}, { base, ackMs = 8000, doneMs = 6 * 60000 } = {}) {
  if (!validate(action, args)) return null;
  const d = dirs(base);
  if (!fs.existsSync(d.req)) return null;
  const id = crypto.randomBytes(12).toString('hex');
  const tmp = path.join(d.req, id + '.tmp'); const file = path.join(d.req, id + '.json');
  try {
    fs.writeFileSync(tmp, JSON.stringify({ id, action, args, time: new Date().toISOString() }));
    fs.renameSync(tmp, file);
  } catch { try { fs.rmSync(tmp, { force: true }); } catch { } return null; }
  const ack = path.join(d.res, id + '.ack'); const done = path.join(d.res, id + '.json');
  for (let t = 0; !fs.existsSync(ack) && !fs.existsSync(done); t += 250) {
    if (t >= ackMs) { try { fs.rmSync(file, { force: true }); } catch { } return null; }
    await sleep(250);
  }
  for (let t = 0; t < doneMs; t += 500) {
    const r = readJson(done);
    if (r) return { code: r.code, report: r.report || null, error: r.error || null, viaService: true };
    await sleep(500);
  }
  return { code: 98, report: null, error: 'timeout', viaService: true };
}

// ---------- service side ----------
// handle(action, cleanArgs, id) -> Promise<{ code, report?, error? }>. One request at a time.
function serve(handle, { base, log = () => {} } = {}) {
  const d = dirs(base);
  for (const x of [d.req, d.res]) fs.mkdirSync(x, { recursive: true });
  const seen = new Set(); const queue = []; let busy = false; let recent = [];
  const answer = (id, body) => { try { fs.writeFileSync(path.join(d.res, id + '.json'), JSON.stringify(body)); } catch { } };
  async function pump() {
    if (busy || !queue.length) return;
    busy = true;
    const q = queue.shift();
    try { answer(q.id, await handle(q.action, q.args, q.id)); } catch (e) { answer(q.id, { code: 1, error: String(e && e.message || e).slice(0, 300) }); }
    busy = false; pump();
  }
  function scan() {
    let names = []; try { names = fs.readdirSync(d.req); } catch { return; }
    for (const n of names) {
      const f = path.join(d.req, n);
      // Leftover .tmp files of a request that never finished: gone after a minute.
      if (!n.endsWith('.json')) { try { if (Date.now() - fs.statSync(f).mtimeMs > 60000) fs.rmSync(f, { force: true }); } catch { } continue; }
      if (seen.has(n)) continue;
      seen.add(n); if (seen.size > 500) seen.clear();
      let body = null;
      try {
        const st = fs.lstatSync(f);
        if (st.isFile() && !st.isSymbolicLink() && st.size < 16384) body = JSON.parse(fs.readFileSync(f, 'utf8'));
      } catch { }
      try { fs.rmSync(f, { force: true }); } catch { }
      const id = body && /^[0-9a-f]{24}$/.test(String(body.id || '')) && n === body.id + '.json' ? body.id : null;
      if (!id) { log('refused', { reason: 'malformed', name: n.slice(0, 60) }); continue; }
      const clean = validate(body.action, body.args);
      try { fs.writeFileSync(path.join(d.res, id + '.ack'), ''); } catch { }
      if (!clean) { log('refused', { reason: 'not-allowed', action: String(body.action).slice(0, 40) }); answer(id, { code: 2, error: 'not-allowed' }); continue; }
      // At most 30 requests a minute: a flood from a user-level program cannot keep the service busy.
      recent = recent.filter((t) => Date.now() - t < 60000);
      if (recent.length >= 30) { answer(id, { code: 3, error: 'busy' }); continue; }
      recent.push(Date.now());
      queue.push({ id, action: body.action, args: clean });
    }
    pump();
  }
  function cleanup() {
    let names = []; try { names = fs.readdirSync(d.res); } catch { return; }
    for (const n of names) { const f = path.join(d.res, n); try { if (Date.now() - fs.statSync(f).mtimeMs > 15 * 60000) fs.rmSync(f, { force: true }); } catch { } }
  }
  let watcher = null; try { watcher = fs.watch(d.req, () => setTimeout(scan, 50)); } catch { }
  const t1 = setInterval(scan, 3000); const t2 = setInterval(cleanup, 5 * 60000);
  scan();
  return { scan, stop() { clearInterval(t1); clearInterval(t2); if (watcher) watcher.close(); } };
}

module.exports = { send, serve, validate, STRENGTHEN: Object.keys(STRENGTHEN) };
