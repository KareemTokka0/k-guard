'use strict';
// Incident simulator: replays the October 2026 infection chain with harmless stand-ins against a private K Guard
// agent, and checks that every stage is caught — and that clean files and signed programs are left alone.
// Nothing here is malware: the "Setup.exe" and the "MSBuild.exe" are tiny programs that only wait.
//   bin\node.exe tests\sim\incident.js            all stages
//   bin\node.exe tests\sim\incident.js --keep     leave the test data folder for inspection
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawn, execFileSync } = require('child_process');
const fx = require('../fixtures');

const ROOT = path.resolve(__dirname, '..', '..');
const NODE = path.join(ROOT, 'bin', 'node.exe');
const RUN = path.join(os.tmpdir(), 'kguard-sim-' + process.pid);
const DATA = path.join(RUN, 'data');
const DL = path.join(RUN, 'Downloads');
const LOCAL = process.env.LOCALAPPDATA, ROAM = process.env.APPDATA, TEMP = process.env.TEMP;
const results = [];
const cleanup = [];

// The installed K Guard watches the whole PC: it would catch these stand-ins itself, show the user real alerts and
// quarantine them. Refuse to run next to it unless asked (--live), e.g. on a test PC.
try {
  const ns = execFileSync('netstat.exe', ['-ano', '-p', 'TCP'], { encoding: 'utf8', windowsHide: true });
  if (/127\.0\.0\.1:17660\s+\S+\s+LISTENING/.test(ns) && !process.argv.includes('--live')) {
    console.log('The installed K Guard is running on this PC. It would catch the simulator itself and alert the user.');
    console.log('Run this on a PC without K Guard, or add --live to run anyway.');
    process.exit(2);
  }
} catch { }
const children = [];

function pass(name, ok, detail) { results.push({ name, ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  — ' + detail : ''}`); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function events() { try { return fs.readFileSync(path.join(DATA, 'events.jsonl'), 'utf8').trim().split('\n').map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean); } catch { return []; } }
async function waitFor(pred, ms = 20000) { const end = Date.now() + ms; while (Date.now() < end) { const e = events().find(pred); if (e) return e; await sleep(300); } return null; }
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
function setRunValue(name, value) {
  const q = (s) => "'" + s.replace(/'/g, "''") + "'";
  execFileSync('powershell.exe', ['-NoProfile', '-Command', `Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name ${q(name)} -Value ${q(value)}`], { stdio: 'ignore' });
}
function startHidden(exe, args) {
  // Start-Process gives the program a real (hidden) console, as Explorer or a loader would.
  const q = (s) => "'" + s.replace(/'/g, "''") + "'";
  const out = execFileSync('powershell.exe', ['-NoProfile', '-Command', `(Start-Process -FilePath ${q(exe)} -ArgumentList ${args.map(q).join(',')} -WindowStyle Hidden -PassThru).Id`], { encoding: 'utf8' });
  return Number(out.trim());
}
function reg(args) { try { execFileSync('reg.exe', args, { stdio: 'ignore' }); return true; } catch { return false; } }

function startAgent(answer) {
  fs.mkdirSync(DATA, { recursive: true });
  fs.writeFileSync(path.join(DATA, 'settings.json'), JSON.stringify({ watchDownloads: [DL], mode: 'strict', decisionTimeout: 20, allowDelay: 0, quarantineCritical: true, removeMaliciousPersistence: true, protectFolders: [] }));
  const env = { ...process.env, KG_DATA: DATA, KG_PORT: '17669', KG_NO_TRAY: '1', KG_TEST_ANSWER: answer };
  const child = spawn(NODE, [path.join(ROOT, 'engine', 'agent.js'), '--force'], { env, stdio: 'ignore', windowsHide: true });
  children.push(child);
  return child;
}
async function stopAgent(child) { child.kill(); await sleep(800); }

async function main() {
  fs.mkdirSync(DL, { recursive: true });
  console.log('building harmless fixtures...');
  const f = fx.build();

  // ---------- part 1: user answers "block" ----------
  let agent = startAgent('block');
  const ready = await waitFor((e) => e.message === 'persistence baseline taken', 60000);
  const pw = await waitFor((e) => e.message === 'process watcher ready', 5000);
  pass('agent starts (process watcher, persistence baseline)', !!(ready && pw), pw && pw.mode);

  // A. The lure lands in Downloads -> quarantined before it can be opened.
  fs.copyFileSync(f.lureZip, path.join(DL, path.basename(f.lureZip)));
  let e = await waitFor((x) => x.type === 'download' && x.name === path.basename(f.lureZip) && x.action === 'quarantined', 25000);
  pass('A. cracked-game zip from wifi4games is quarantined on download', !!e && !fs.existsSync(path.join(DL, path.basename(f.lureZip))), e && `score ${e.score}`);

  // A2. Clean archives are only checked.
  fs.copyFileSync(f.cleanZip, path.join(DL, 'tools-clean.zip'));
  fs.copyFileSync(f.photoZip, path.join(DL, 'photos.zip'));
  e = await waitFor((x) => x.type === 'download' && x.name === 'tools-clean.zip', 25000);
  const e2 = await waitFor((x) => x.type === 'download' && x.name === 'photos.zip', 10000);
  pass('A2. clean archives are checked and left alone', !!(e && e.action === 'checked' && e2 && e2.action === 'checked' && fs.existsSync(path.join(DL, 'tools-clean.zip'))), e && `${e.verdict}/${e2 && e2.verdict}`);

  // A3. A disguised "invoice.pdf.exe" in a zip -> warned.
  fs.copyFileSync(f.dblZip, path.join(DL, 'invoice.zip'));
  e = await waitFor((x) => x.type === 'download' && x.name === 'invoice.zip', 25000);
  pass('A3. zip with invoice.pdf.exe is flagged', !!e && e.verdict !== 'clean' && e.verdict !== 'info', e && e.verdict);

  // B. Setup.exe run straight from inside the zip (Windows' Temp1_... folder) -> frozen, asked, blocked.
  const ztemp = path.join(TEMP, 'Temp1_Batman.Sim.Edition[wifi_Archive_full_3355].zip');
  fs.mkdirSync(ztemp, { recursive: true }); cleanup.push(() => fs.rmSync(ztemp, { recursive: true, force: true }));
  const setup = path.join(ztemp, 'Setup.exe');
  fx.unsignedExe(setup);
  const p1 = spawn(setup, ['40000'], { stdio: 'ignore' });
  children.push(p1);
  e = await waitFor((x) => x.type === 'process' && x.pid === p1.pid && (x.action === 'blocked' || x.action === 'killed'), 20000);
  await sleep(500);
  pass('B. Setup.exe from inside a zip is stopped', !!e && !alive(p1.pid), e && `${e.action}, ${(e.reasons || []).map((r) => r.code).join('+')}`);

  // B2. A signed program run from an archive folder is allowed to continue.
  const ztemp2 = path.join(TEMP, 'Temp1_tools-clean.zip');
  fs.mkdirSync(ztemp2, { recursive: true }); cleanup.push(() => fs.rmSync(ztemp2, { recursive: true, force: true }));
  const signed = path.join(ztemp2, 'node.exe');
  fs.copyFileSync(NODE, signed);
  const p2 = spawn(signed, ['-e', 'setTimeout(()=>{},15000)'], { stdio: 'ignore' });
  children.push(p2);
  e = await waitFor((x) => x.type === 'process' && x.pid === p2.pid, 20000);
  await sleep(500);
  pass('B2. a signed program from an archive folder keeps running', !!e && e.action === 'allowed-signed' && alive(p2.pid), e && `${e.action} (${e.signer})`);
  try { p2.kill(); } catch { }

  // C. Loader kit dropped in LocalAppData (tampered MSBuild + build.cmd + big encrypted .resx + project).
  const kit = path.join(LOCAL, 'KGSim Wacom Digital Ink Runtime');
  fs.mkdirSync(kit, { recursive: true }); cleanup.push(() => fs.rmSync(kit, { recursive: true, force: true }));
  fs.writeFileSync(path.join(kit, 'WellnessTracker.csproj'), '<Project/>');
  await sleep(1500);
  fx.tamperedCopy(path.join(kit, 'MSBuild.exe'));
  fs.writeFileSync(path.join(kit, 'build.cmd'), '@echo off\r\nrem harmless\r\n');
  fs.writeFileSync(path.join(kit, 'Resources.resx'), require('crypto').randomBytes(20 * 1024 * 1024));
  const kitEvents = async (file) => waitFor((x) => x.type === 'file' && x.file === path.join(kit, file), 25000);
  const [km, kb, kr] = [await kitEvents('MSBuild.exe'), await kitEvents('build.cmd'), await kitEvents('Resources.resx')];
  pass('C1. tampered MSBuild.exe in AppData is quarantined', !!km && km.action === 'quarantined', km && km.reasons.map((r) => r.code).join('+'));
  pass('C2. build.cmd next to it is quarantined', !!kb && kb.action === 'quarantined', kb && kb.reasons.map((r) => r.code).join('+'));
  pass('C3. 20 MB encrypted Resources.resx is quarantined', !!kr && kr.action === 'quarantined', kr && kr.reasons.map((r) => r.code).join('+'));

  // D. Persistence: HKCU Run "Windows Updates Service" -> .vbe in Roaming. Removed within seconds.
  const RUNKEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';
  cleanup.push(() => reg(['delete', RUNKEY, '/v', 'Windows Updates Service', '/f']));
  cleanup.push(() => reg(['delete', RUNKEY, '/v', 'KGSim Signed Helper', '/f']));
  // Written through the registry API (as malware does); Defender's command-line ML flags "reg.exe add ... Run".
  setRunValue('Windows Updates Service', `wscript.exe "${path.join(ROAM, 'kgsim', 'svc.vbe')}"`);
  setRunValue('KGSim Signed Helper', `"${NODE}" --version`);
  e = await waitFor((x) => x.type === 'persistence' && x.name === 'Windows Updates Service', 20000);
  const still = reg(['query', RUNKEY, '/v', 'Windows Updates Service']);
  pass('D1. malicious Run key is removed', !!e && e.action === 'removed' && !still, e && `${e.severity}: ${e.action}`);
  e = await waitFor((x) => x.type === 'persistence' && x.name === 'KGSim Signed Helper', 15000);
  const kept = reg(['query', RUNKEY, '/v', 'KGSim Signed Helper']);
  pass('D2. a signed program\'s Run key is only noted, not removed', !!e && e.action === 'new' && kept, e && e.severity);

  // E. Fake vendor product registered as installed (as the fake MSI did).
  const UNI = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\KGSimRealtek';
  cleanup.push(() => reg(['delete', UNI, '/f']));
  reg(['add', UNI, '/v', 'DisplayName', '/t', 'REG_SZ', '/d', 'Realtek Network Configuration Utility', '/f']);
  reg(['add', UNI, '/v', 'InstallLocation', '/t', 'REG_SZ', '/d', path.join(LOCAL, 'Realtek Network Configuration Utility'), '/f']);
  e = await waitFor((x) => x.type === 'persistence' && x.kind === 'app' && x.name === 'Realtek Network Configuration Utility', 45000);
  pass('E. fake "Realtek Network Configuration Utility" install is flagged', !!e && e.severity === 'critical', e && e.reasons[0]);
  await stopAgent(agent);

  // ---------- part 2: user answers "allow" (curiosity wins) -> the chain must still die ----------
  agent = startAgent('allow');
  await waitFor((x) => x.message === 'persistence baseline taken' && Date.parse(x.time) > Date.now() - 60000, 60000);
  await sleep(1000);
  const stage = path.join(LOCAL, 'KGSim Realtek Network Configuration Utility');
  fs.mkdirSync(stage, { recursive: true }); cleanup.push(() => fs.rmSync(stage, { recursive: true, force: true }));
  const fakeMsb = path.join(stage, 'msbuild.exe');
  fx.unsignedExe(fakeMsb);
  const setup2 = path.join(ztemp, 'Setup2.exe');
  fx.unsignedExe(setup2);
  const p3 = spawn(setup2, ['run', fakeMsb, '40000', '40000'], { stdio: 'ignore' });
  children.push(p3);
  e = await waitFor((x) => x.type === 'process' && x.pid === p3.pid && x.action === 'user-allowed', 20000);
  pass('F1. user allows Setup.exe from the zip (answer: allow)', !!e);
  e = await waitFor((x) => x.type === 'process' && x.action === 'killed' && /msbuild\.exe$/i.test(x.path || ''), 20000);
  await sleep(600);
  pass('F2. its relocated MSBuild child is killed with the whole chain', !!e && !alive(p3.pid), e && `${(e.reasons || []).map((r) => r.code).join('+')}, killed ${(e.killed || []).length}`);

  // G. Headless console trick.
  const conPid = startHidden(path.join(process.env.SystemRoot, 'System32', 'conhost.exe'), ['--headless', 'cmd.exe', '/c', 'ping -n 40 127.0.0.1 >nul']);
  cleanup.push(() => { try { process.kill(conPid); } catch { } });
  e = await waitFor((x) => x.type === 'process' && x.action === 'killed' && (x.reasons || []).some((r) => r.code === 'HEADLESS_CONSOLE'), 15000);
  await sleep(400);
  pass('G. conhost --headless is killed', !!e && !alive(conPid), e ? `killed ${(e.killed || []).length}` : '');

  // H. A script started from AppData (the .vbe persistence trick), with a harmless .vbs.
  const vbsDir = path.join(ROAM, 'kgsim'); fs.mkdirSync(vbsDir, { recursive: true }); cleanup.push(() => fs.rmSync(vbsDir, { recursive: true, force: true }));
  const vbs = path.join(vbsDir, 'svc.vbs'); fs.writeFileSync(vbs, 'WScript.Sleep 30000\r\n');
  const ws = spawn(path.join(process.env.SystemRoot, 'System32', 'wscript.exe'), [vbs], { stdio: 'ignore' });
  children.push(ws);
  e = await waitFor((x) => x.type === 'process' && x.action === 'killed' && (x.reasons || []).some((r) => r.code === 'SCRIPT_FROM_APPDATA'), 15000);
  pass('H. a script started from AppData is killed', !!e || /disabled|access/i.test(String(ws.exitCode)), e ? 'killed' : 'not seen (Windows Script Host may be off)');
  await stopAgent(agent);

  // I. No false alarms on ordinary activity during the run.
  const noise = events().filter((x) => (x.severity === 'critical' || x.severity === 'danger') && !String(JSON.stringify(x)).match(/KGSim|kgsim|Temp1_|Batman|Setup2?\.exe|msbuild|Windows Updates Service|Realtek|Wacom|invoice|headless|svc\.vb/i));
  pass('I. no other critical or danger alerts during the run', noise.length === 0, noise.map((x) => `${x.type}:${x.action}:${x.name || x.path || x.file}`).join(' | '));
}

main().catch((e) => { console.error(e); pass('simulator crashed', false, e.message); }).finally(async () => {
  for (const c of children) { try { c.kill(); } catch { } }
  for (const fn of cleanup.reverse()) { try { fn(); } catch { } }
  await sleep(500);
  if (!process.argv.includes('--keep')) fs.rmSync(RUN, { recursive: true, force: true });
  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n${results.length - failed}/${results.length} passed`);
  process.exit(failed ? 1 : 0);
});
