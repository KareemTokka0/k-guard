'use strict';
// Asks the user. The alert window runs as its own process; "allow" then needs a Windows administrator prompt,
// which malware running as the user cannot click (it appears on the secure desktop).
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const { settings, DATA_DIR, record } = require('./core');
const { PS, psArgs } = require('./ps');

let onSpawn = () => {};
const queue = [];
let busy = false;

function ask(alert) {
  return new Promise((resolve) => { queue.push({ alert, resolve }); pump(); });
}
async function pump() {
  if (busy || !queue.length) return;
  busy = true;
  const { alert, resolve } = queue.shift();
  try { resolve(await askNow(alert)); } catch (e) { record('engine', 'error', { message: 'dialog: ' + e.message }); resolve('block'); }
  busy = false; pump();
}

async function askNow(alert) {
  const auto = require('./core').INSTALLED ? '' : (settings.testAutoAnswer || process.env.KG_TEST_ANSWER);
  if (auto) { record('decision', 'info', { auto, title: alert.title, file: alert.file }); return auto; }
  // Game mode: no window over the game. The safe answer is taken and the user hears about it when the game ends.
  if (holdHook && holdHook(alert)) {
    record('decision', 'warn', { action: 'held-game-mode', title: alert.title, file: alert.file, name: alert.name, reasons: [{ code: 'GAME_MODE', ar: `وانت بتلعب، K Guard منع ${alert.name || 'برنامج'} من غير ما يقاطعك. لو إنت اللي شغّلته شغّله تاني بعد اللعب` }] });
    return 'block';
  }
  const file = path.join(DATA_DIR, `alert-${Date.now()}.json`);
  fs.writeFileSync(file, JSON.stringify({
    title: alert.title, subtitle: alert.subtitle, name: alert.name, file: alert.file, severity: alert.severity,
    reasons: (alert.reasons || []).map((r) => r.ar || r), advice: alert.advice, sandbox: !!alert.sandbox,
    noAllow: !!alert.noAllow, blockLabel: alert.blockLabel, allowLabel: alert.allowLabel,
    allowDelay: settings.allowDelay, timeout: settings.decisionTimeout
  }), 'utf8');
  try {
    let answer = await runDialog(file);
    if (answer === 'allow' && settings.allowNeedsAdmin !== false) {
      // The same administrator prompt writes the exception into the admin-only list (malware cannot fake it).
      const x = alert.exception;
      const ok = x && elevator
        ? (await elevator('elevate', ['-Action', 'AddException', '-Kind', x.kind, '-File', x.file].concat(x.sha256 ? ['-Hash', x.sha256] : []))).code === 0
        : await confirmElevated();
      record('decision', ok ? 'warn' : 'info', { message: ok ? 'admin confirmed allow' : 'admin prompt declined', file: alert.file });
      if (!ok) answer = 'block';
    }
    return answer;
  } finally { fs.rmSync(file, { force: true }); }
}

function runDialog(alertFile) {
  return new Promise((resolve) => {
    const child = spawn(PS, [...psArgs('dialog.ps1'), '-AlertFile', alertFile], { windowsHide: false, stdio: ['ignore', 'pipe', 'pipe'] });
    onSpawn(child.pid);
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.on('exit', () => { const a = out.trim().split(/\s+/).pop(); resolve(['block', 'allow', 'sandbox', 'timeout'].includes(a) ? a : 'block'); });
    child.on('error', () => resolve('block'));
  });
}

// true only when the user approved the Windows administrator prompt.
function confirmElevated() {
  return new Promise((resolve) => {
    const cmd = "try { $p = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile','-WindowStyle','Hidden','-Command','exit 7' -Verb RunAs -Wait -PassThru -ErrorAction Stop; exit $p.ExitCode } catch { exit 1 }";
    const child = spawn(PS, ['-NoProfile', '-NonInteractive', '-Command', cmd], { windowsHide: true });
    onSpawn(child.pid);
    child.on('exit', (code) => resolve(code === 7));
    child.on('error', () => resolve(false));
  });
}

let holdHook = null; let elevator = null;
module.exports = { ask, confirmElevated, setSpawnHook: (fn) => { onSpawn = fn; }, setHoldHook: (fn) => { holdHook = fn; }, setElevator: (fn) => { elevator = fn; } };
