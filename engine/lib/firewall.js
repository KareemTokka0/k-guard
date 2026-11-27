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
const psQuote = (s) => "'" + String(s).replace(/['‘-‛]/g, (c) => c + c) + "'";

// Paths that must never get a block rule: Windows itself, K Guard itself, real browsers.
function isProtectedPath(p) {
  const l = lower(p);
  if (!l) return 'empty';
  if (!/^[a-z]:\\/.test(l) || /[\0-\x1f"<>|*?‘-‛`$]/.test(l)) return 'not-a-plain-path';
  if (/^[a-z]:\\windows\\/.test(l)) return 'windows';
  if (/^[a-z]:\\program files( \(x86\))?\\k guard\\/.test(l)) return 'k-guard';
  const root = lower(ROOT).replace(/\\?$/, '\\');
  if (l.startsWith(root)) return 'k-guard';
  if (BROWSERS.has(path.win32.basename(l)) && TRUSTED_LOCATION.test(l)) return 'browser';
  return null;
}

// Runs one PowerShell command, passed as -EncodedCommand (UTF-16LE base64), so quotes and Arabic survive.
function defaultRun(script, timeout = 60000) {
  return new Promise((resolve) => execFile(PS, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')],
    { windowsHide: true, timeout, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => resolve({ err, stdout: String(stdout || ''), stderr: String(stderr || '') })));
}

function createFirewall(opts = {}) {
  const run = opts.run || defaultRun;
  const findRules = (p) => `@(Get-NetFirewallRule -Group ${psQuote(GROUP)} -Direction Outbound -ErrorAction SilentlyContinue | Where-Object { ($_ | Get-NetFirewallApplicationFilter).Program -eq ${psQuote(p)} })`;

  async function blockProgram(p, reason) {
    const why = isProtectedPath(p);
    if (why) return { ok: false, refused: why };
    const name = path.win32.basename(p);
    const desc = String(reason || 'K Guard net guard').replace(/[\r\n]+/g, ' ').slice(0, 900);
    const script = [
      "$ErrorActionPreference = 'Stop'",
      `if (${findRules(p)}.Count) { 'exists'; exit 0 }`,
      `New-NetFirewallRule -Direction Outbound -Action Block -Program ${psQuote(p)} -DisplayName ${psQuote('K Guard block: ' + name)} -Group ${psQuote(GROUP)} -Description ${psQuote(desc)} -Profile Any -Enabled True | Out-Null`,
      "'added'"
    ].join('\n');
    const r = await run(script);
    const out = r.stdout.trim();
    return { ok: !r.err && /added|exists/.test(out), existed: out === 'exists', error: r.err ? (r.stderr || r.err.message).slice(0, 300) : undefined };
  }

  async function unblockProgram(p) {
    if (!p) return { ok: false, refused: 'empty' };
    const r = await run(`$r = ${findRules(p)}; $r | Remove-NetFirewallRule; $r.Count`);
    return { ok: !r.err, removed: parseInt(r.stdout, 10) || 0, error: r.err ? (r.stderr || r.err.message).slice(0, 300) : undefined };
  }

  async function listBlocked() {
    const r = await run(`@(Get-NetFirewallRule -Group ${psQuote(GROUP)} -Direction Outbound -ErrorAction SilentlyContinue | ForEach-Object { $f = $_ | Get-NetFirewallApplicationFilter; @{ name = $_.DisplayName; program = $f.Program; description = $_.Description; enabled = [string]$_.Enabled } }) | ConvertTo-Json -Compress -Depth 3`);
    if (r.err) return [];
    try { const v = JSON.parse(r.stdout.trim() || '[]'); return Array.isArray(v) ? v : [v]; } catch { return []; }
  }

  return { blockProgram, unblockProgram, listBlocked };
}

module.exports = { createFirewall, isProtectedPath, psQuote, GROUP };
