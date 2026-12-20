'use strict';
// Windows Firewall outbound blocks for programs the net guard caught. Every rule K Guard adds is in the group
// "K Guard" with the display name "K Guard block: <file name>", so the dashboard can list and remove exactly them.
// Must run elevated (the SYSTEM service). Unblocking lowers protection: the dashboard asks UAC before calling it.
const path = require('path');
const { execFile } = require('child_process');
const { ROOT, lower } = require('./core');

const GROUP = 'K Guard';
const PS = process.env.SystemRoot ? path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe') : 'powershell.exe';
const BROWSERS = new Set(require('./core').threats.browsers.map(lower));
const TRUSTED_LOCATION = /^c:\\(windows|program files|program files \(x86\))\\|^c:\\users\\[^\\]+\\appdata\\local\\(google\\chrome|microsoft\\edge|bravesoftware\\brave-browser|vivaldi|programs\\opera)[^\\]*\\application\\/i;

// PowerShell single-quoted literal: the only special character is ' itself, written twice.
// PowerShell also ends a single-quoted string at the curly quotes U+2018..U+201B, and Windows file names may hold
// them: a file named a’;payload;’.exe would otherwise run code here, in the SYSTEM service. Double every one.
// Requires: any text without NUL. Ensures: PowerShell reads the result as one plain string with exactly that value;
// nothing in it can end the string or start another command.
const psQuote = (s) => "'" + String(s).replace(/['‘-‛]/g, (c) => c + c) + "'";

// Paths that must never get a block rule: Windows itself, K Guard itself, real browsers.
// Requires: nothing. Ensures: a reason (so: no rule) for every path inside those places, however it is spelled
// ("..", ".", doubled "\", a name ending in a dot or space).
function isProtectedPath(p) {
  const raw = lower(p);
  if (!raw) return 'empty';
  if (!/^[a-z]:\\/.test(raw) || /[\0-\x1f"<>|*?‘-‛`$]/.test(raw)) return 'not-a-plain-path';
  const l = path.win32.normalize(raw).split('\\').map((s) => s.replace(/[. ]+$/, '')).join('\\');
  if (/^[a-z]:\\windows\\/.test(l)) return 'windows';
  if (/^[a-z]:\\program files( \(x86\))?\\k guard\\/.test(l)) return 'k-guard';
  const root = lower(ROOT).replace(/\\?$/, '\\');
  if (l.startsWith(root)) return 'k-guard';
  if (BROWSERS.has(path.win32.basename(l)) && TRUSTED_LOCATION.test(l)) return 'browser';
  return null;
}

// Runs engine\ps\firewall.ps1 with -File and plain arguments (execFile passes each one as it is), so a quote or
// Arabic in a file name is data, never code. No -EncodedCommand: that is what malware uses to hide what it runs.
function defaultRun(action, params = {}, timeout = 60000) {
  const args = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(__dirname, '..', 'ps', 'firewall.ps1'), '-Action', action];
  for (const [k, v] of Object.entries(params)) if (v != null && v !== '') args.push('-' + k, String(v));
  return new Promise((resolve) => execFile(PS, args, { windowsHide: true, timeout, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => resolve({ err, stdout: String(stdout || ''), stderr: String(stderr || '') })));
}

function createFirewall(opts = {}) {
  const run = opts.run || defaultRun;

  async function blockProgram(p, reason) {
    const why = isProtectedPath(p);
    if (why) return { ok: false, refused: why };
    const name = path.win32.basename(p);
    const desc = String(reason || 'K Guard net guard').replace(/[\r\n]+/g, ' ').slice(0, 900);
    const r = await run('Block', { Program: p, Name: 'K Guard block: ' + name, Description: desc, Group: GROUP });
    const out = r.stdout.trim();
    return { ok: !r.err && /added|exists/.test(out), existed: out === 'exists', error: r.err ? (r.stderr || r.err.message).slice(0, 300) : undefined };
  }

  async function unblockProgram(p) {
    if (!p) return { ok: false, refused: 'empty' };
    const r = await run('Unblock', { Program: p, Group: GROUP });
    return { ok: !r.err, removed: parseInt(r.stdout, 10) || 0, error: r.err ? (r.stderr || r.err.message).slice(0, 300) : undefined };
  }

  async function listBlocked() {
    const r = await run('List', { Group: GROUP });
    if (r.err) return [];
    try { const v = JSON.parse(r.stdout.trim() || '[]'); return Array.isArray(v) ? v : [v]; } catch { return []; }
  }

  return { blockProgram, unblockProgram, listBlocked };
}

module.exports = { createFirewall, isProtectedPath, psQuote, GROUP };
