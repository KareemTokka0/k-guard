'use strict';
// Defender scans run from K Guard: quick, full, or one file / folder / drive. One at a time, on their own
// PowerShell worker (a full scan blocks for an hour or more), with what Defender found since the scan began.
const fs = require('fs');

function createScanner({ worker, log, now } = {}) {
  const clock = now || Date.now;
  let cur = null; // { id, type, path, started, ended, status, threats, error, source }
  let last = null;
  const queue = [];
  let seq = 0;

  function view(s) { return s && { id: s.id, type: s.type, path: s.path, source: s.source, started: new Date(s.started).toISOString(), ended: s.ended ? new Date(s.ended).toISOString() : null, seconds: Math.round(((s.ended || clock()) - s.started) / 1000), status: s.status, threats: s.threats || [], error: s.error || null }; }
  function status() { return { running: cur ? view(cur) : null, queued: queue.map((q) => ({ type: q.type, path: q.path })), last: view(last) }; }

  async function run(job) {
    cur = { ...job, id: ++seq, started: clock(), status: 'running' };
    const since = new Date(cur.started - 2000).toISOString();
    if (log) log('scan', 'info', { action: 'defender-start', scan: cur.type, path: cur.path, source: cur.source });
    try {
      const timeout = cur.type === 'full' ? 8 * 3600000 : cur.type === 'quick' ? 3600000 : 4 * 3600000;
      await worker.call('mpscan', { type: cur.type, path: cur.path }, timeout);
      cur.status = 'done';
    } catch (e) { cur.status = 'failed'; cur.error = e.message; }
    // An empty PowerShell array arrives as {}.
    try { const t = await worker.call('mpthreats', { since }, 60000); cur.threats = (Array.isArray(t) ? t : t ? [t] : []).filter((x) => x && x.time); } catch { cur.threats = []; }
    cur.ended = clock();
    const sev = cur.threats.length ? 'critical' : cur.status === 'failed' ? 'warn' : 'info';
    if (log) log('scan', sev, { action: 'defender-done', scan: cur.type, path: cur.path, source: cur.source, status: cur.status, threats: cur.threats.length, minutes: Math.round((cur.ended - cur.started) / 60000), reasons: cur.threats.slice(0, 3).map((t) => ({ code: 'DEFENDER_DETECTION', ar: `Defender لقى ${t.threat || 'برنامج خبيث'}${t.done ? ' واتعامل معاه' : ''}` })) });
    last = cur; cur = null;
    const r = view(last);
    job.resolve(r);
    if (queue.length) run(queue.shift()).catch(() => {});
    return r;
  }

  // Returns at once with the scan's place; the promise in .done resolves when Defender finishes.
  function start(type, p, source = 'user') {
    if (!['quick', 'full', 'custom'].includes(type)) throw new Error('scan-type');
    if (type === 'custom') {
      p = String(p || '').trim().replace(/^"(.*)"$/, '$1');
      if (!/^[a-z]:\\/i.test(p) || /[\r\n\0]/.test(p)) throw new Error('scan-path');
      if (!fs.existsSync(p)) throw new Error('scan-missing');
    } else p = null;
    if (cur && cur.type === type && cur.path === p) return { already: true, ...status() };
    let resolve; const done = new Promise((r) => { resolve = r; });
    const job = { type, path: p, source, resolve };
    if (cur) { if (queue.length > 10) throw new Error('scan-busy'); queue.push(job); } else run(job).catch(() => {});
    return { started: true, done, ...status() };
  }

  return { start, status };
}

module.exports = { createScanner };
