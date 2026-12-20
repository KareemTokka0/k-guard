'use strict';
// Talks to engine/ps/worker.ps1 over stdin/stdout, one JSON line each way. Restarts the worker if it dies.
const { spawn } = require('child_process');
const path = require('path');
const { ENGINE, record } = require('./core');

const PS = process.env.SystemRoot ? path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe') : 'powershell.exe';
const psArgs = (script) => ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(ENGINE, 'ps', script)];

class Worker {
  constructor() { this.next = 1; this.pending = new Map(); this.buf = ''; this.child = null; this.stopped = false; }
  start() {
    if (this.child || this.stopped) return;
    const child = spawn(PS, psArgs('worker.ps1'), { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    this.child = child;
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (d) => {
      this.buf += d;
      let i;
      while ((i = this.buf.indexOf('\n')) >= 0) {
        const line = this.buf.slice(0, i).trim(); this.buf = this.buf.slice(i + 1);
        if (!line) continue;
        let msg; try { msg = JSON.parse(line); } catch { continue; }
        const p = this.pending.get(msg.id);
        if (!p) continue;
        this.pending.delete(msg.id); clearTimeout(p.timer);
        if (msg.ok) p.resolve(msg.result); else p.reject(new Error(msg.error));
      }
    });
    child.stderr.on('data', () => {});
    child.on('exit', (code) => {
      this.child = null; this.buf = '';
      for (const [, p] of this.pending) { clearTimeout(p.timer); p.reject(new Error('worker exited')); }
      this.pending.clear();
      if (!this.stopped) { record('engine', 'info', { message: 'PowerShell worker restarted', code }); setTimeout(() => this.start(), 1000); }
    });
  }
  call(cmd, args = {}, timeoutMs = 30000) {
    this.start();
    const id = this.next++;
    return new Promise((resolve, reject) => {
      // A call that never answers would block every later one (one PowerShell does one thing at a time), including
      // the urgent suspend/kill: restart the worker instead of waiting behind it.
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`worker timeout: ${cmd}`)); if (this.child) { try { this.child.kill(); } catch { } } }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.child.stdin.write(JSON.stringify({ id, cmd, args }) + '\n');
    });
  }
  stop() { this.stopped = true; if (this.child) this.child.kill(); }
}

// Several workers so a slow inventory call (tasks, services) never delays an urgent suspend.
const urgent = new Worker();
const slow = new Worker();
const arr = (x) => (x == null ? [] : Array.isArray(x) ? x : [x]);

// One argument as Windows programs read their command line (CommandLineToArgvW): in quotes when it is empty or holds
// a space or a quote, with a backslash before each inner quote and the backslashes before a quote doubled.
const winArg = (s) => (s !== '' && !/[\s"]/.test(s) ? s : '"' + s.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1') + '"');
// The command that starts one of K Guard's scripts as administrator.
// Requires: file and args are texts without NUL. Ensures: it is one Start-Process call, and the elevated script
// receives exactly these arguments: none added, lost, joined or split. (Start-Process itself only joins the list
// with spaces, and refuses an empty item.)
function elevatedCommand(file, args) {
  const q = (s) => "'" + s.replace(/['‘-‛]/g, (c) => c + c) + "'";
  const argList = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', file, ...args].map((a) => q(winArg(String(a)))).join(',');
  return `try { $p = Start-Process -FilePath powershell.exe -ArgumentList ${argList} -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ErrorAction Stop; exit $p.ExitCode } catch { exit 99 }`;
}

module.exports = { elevatedCommand, urgent, slow, arr, PS, psArgs, Worker };
