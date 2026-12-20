'use strict';
// A folder the user took out of ransomware protection stays out, and one they added stays in, whatever runs next.
// bin\node.exe tests\folders-test.js
// The real elevate.ps1 runs, and the real folder lines of install.ps1 and harden.ps1, against a temp data folder and
// a pretend Defender (functions with the cmdlets' names that keep their list in a text file). Nothing is elevated and
// the PC's Defender settings are never read or changed.
const path = require('path');
const os = require('os');
const fs = require('fs');
const { spawnSync } = require('child_process');
const ROOT = path.resolve(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'kguard-folders-'));
const DATA = path.join(TMP, 'ProgramData', 'K Guard'); fs.mkdirSync(DATA, { recursive: true });
const DEFENDER = path.join(TMP, 'defender.txt'); const INST = path.join(DATA, 'install.json');
// Outside AppData, which K Guard refuses to protect (and %TEMP% is inside it).
const WORK = fs.mkdtempSync(path.join(process.env.PUBLIC || 'C:\\Users\\Public', 'kguard-folders-'));
const OUT = path.join(WORK, 'شغل قديم'); const KEEP = path.join(WORK, 'my work'); const AWAY = 'Q:\\not connected\\work';
for (const d of [OUT, KEEP]) fs.mkdirSync(d);

const results = [];
const t = (name, fn) => { try { fn(); results.push(true); console.log('PASS ', name); } catch (e) { results.push(false); console.log('FAIL ', name, '-', e.message); } };
const same = (got, want, what) => { const a = JSON.stringify([...got].sort()); const b = JSON.stringify([...want].sort()); if (a !== b) throw new Error(`${what}: ${a}, expected ${b}`); };

const PRETEND = String.raw`
$ErrorActionPreference = 'Stop'
$store = '${DEFENDER}'
function Read-Fake { if (Test-Path -LiteralPath $store) { @(Get-Content -LiteralPath $store -Encoding UTF8 | Where-Object { $_ }) } else { @() } }
function Write-Fake($l) { Set-Content -LiteralPath $store -Value (@($l) -join [Environment]::NewLine) -Encoding UTF8 }
function Get-MpPreference { [pscustomobject]@{ ControlledFolderAccessProtectedFolders = [string[]]@(Read-Fake) } }
function Add-MpPreference { param([string[]]$ControlledFolderAccessProtectedFolders, $ErrorAction) $l = @(Read-Fake); foreach ($f in $ControlledFolderAccessProtectedFolders) { if ($l -notcontains $f) { $l += $f } }; Write-Fake $l }
function Remove-MpPreference { param([string[]]$ControlledFolderAccessProtectedFolders, $ErrorAction) Write-Fake @(Read-Fake | Where-Object { $ControlledFolderAccessProtectedFolders -notcontains $_ }) }
function Step { }
# The lines of a script from one text up to another (they must exist, or the test is out of date).
function Part($file, $from, $to) { $s = Get-Content -LiteralPath $file -Raw -Encoding UTF8; $a = $s.IndexOf($from); $b = $s.IndexOf($to, [Math]::Max($a, 0)); if ($a -lt 0 -or $b -lt 0) { throw "not found in $file : $from" }; $s.Substring($a, $b - $a) }
`;
let n = 0;
function ps(body, args = []) {
  const f = path.join(TMP, `step${++n}.ps1`); fs.writeFileSync(f, '\ufeff' + PRETEND + body);
  const r = spawnSync(path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', f, ...args], { encoding: 'utf8', windowsHide: true });
  if (r.status !== 0) throw new Error((r.stderr || r.stdout).slice(0, 400));
  return r.stdout.trim();
}
const q = (s) => "'" + s.replace(/['\u2018-\u201b]/g, (c) => c + c) + "'";
const elevate = (action, dir) => ps(`& ${q(path.join(ROOT, 'engine', 'ps', 'elevate.ps1'))} -Action ${action} -File ${q(dir)} -DataDir ${q(DATA)} -Report ${q(path.join(TMP, 'report.json'))}; if ($LASTEXITCODE) { Get-Content -LiteralPath ${q(path.join(TMP, 'report.json'))} -Raw; exit $LASTEXITCODE }`);
const harden = (folders) => ps(`$ProtectFolders = @(${folders.map(q).join(',')})
Invoke-Expression (Part ${q(path.join(ROOT, 'engine', 'ps', 'harden.ps1'))} '$protect = @(' '$prefs = [ordered]')
Invoke-Expression (Part ${q(path.join(ROOT, 'engine', 'ps', 'harden.ps1'))} 'foreach ($f in $protect) { try { Add-Mp' 'foreach ($a in $cfaApps)')`);
// The installer's choice of folders, saved to install.json as it does, then hardening with exactly that choice.
const install = () => {
  const out = ps(`$data = ${q(DATA)}; $ProtectFolders = ''
Invoke-Expression (Part ${q(path.join(ROOT, 'install.ps1'))} '  if (-not $ProtectFolders) {' '  $inst = [ordered]@{ version')
$inst = [ordered]@{ version = 'test'; userHome = ${q(TMP)}; protectFolders = @($ProtectFolders -split '\\|' | Where-Object { $_ }) }
$inst | ConvertTo-Json | Set-Content (Join-Path $data 'install.json') -Encoding UTF8
[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($ProtectFolders))`);
  const list = Buffer.from(out, 'base64').toString('utf8'); if (list) harden([list]);
};
const saved = () => { try { return [].concat(JSON.parse(fs.readFileSync(INST, 'utf8').replace(/^\uFEFF/, '')).protectFolders || []); } catch { return []; } };
const defender = () => { try { return fs.readFileSync(DEFENDER, 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/).filter(Boolean); } catch { return []; } };
// What the service's keeper and the dashboard would hand to harden.ps1, from the real code with this data folder.
function asked() {
  const run = (file, expr, data) => {
    const r = spawnSync(process.execPath, ['-e', `const m=require(${JSON.stringify(path.join(ROOT, 'engine', file))});console.log('@@'+JSON.stringify(${expr}));process.exit(0)`], { encoding: 'utf8', windowsHide: true, env: { ...process.env, ProgramData: path.join(TMP, 'ProgramData'), KG_DATA: data, KG_PORT: '17669' } });
    const line = r.stdout.split('\n').find((l) => l.startsWith('@@')); if (!line) throw new Error(r.stderr.slice(0, 400));
    return JSON.parse(line.slice(2));
  };
  const s = run('system.js', 'm.profileArgs()', DATA); const i = s.indexOf('-ProtectFolders');
  return { keeper: i < 0 ? [] : s[i + 1].split('|'), dashboard: run('agent.js', 'm.protectedFolders()', path.join(TMP, 'user')) };
}
const check = (want, when) => { same(saved(), want, 'install.json ' + when); same(defender(), want.filter((d) => d !== AWAY), 'Defender ' + when); };

t('a first install protects no extra folder', () => { install(); check([], 'after a first install'); });
t('a folder the user adds is protected and saved', () => { elevate('AddProtectedFolder', OUT); elevate('AddProtectedFolder', KEEP); check([OUT, KEEP], 'after adding'); });
t('an install keeps the folders the user added', () => { install(); check([OUT, KEEP], 'after an install'); });
t('removing a folder takes it out of Defender and of install.json', () => { elevate('RemoveProtectedFolder', OUT); check([KEEP], 'after removing'); });
// An old copy in the user's own settings.json (versions before 0.7.2 wrote one) must not count any more.
fs.mkdirSync(path.join(TMP, 'user')); fs.writeFileSync(path.join(TMP, 'user', 'settings.json'), JSON.stringify({ protectFolders: [OUT] }));
t('an update or reinstall over it: the removed folder stays out, the other stays in', () => { install(); check([KEEP], 'after an update'); });
t('the service putting protection back, and "repair" in the dashboard: the same', () => {
  const a = asked(); same(a.keeper, [KEEP], 'the keeper asks for'); same(a.dashboard, [KEEP], 'the dashboard asks for');
  harden([a.keeper.join('|')]); harden([a.dashboard.join('|')]); check([KEEP], 'after both');
});
t('a self-update changes the version in install.json and nothing about folders', () => {
  const src = fs.readFileSync(path.join(ROOT, 'engine', 'update-apply.js'), 'utf8') + fs.readFileSync(path.join(ROOT, 'engine', 'lib', 'selfupdate.js'), 'utf8');
  if (/protectFolders|harden\.ps1|install\.ps1|MpPreference/.test(src)) throw new Error('the updater now touches protection: add it to this test');
});
t('uninstall keeping the data, then install again: the same', () => { fs.writeFileSync(DEFENDER, ''); install(); check([KEEP], 'after a reinstall'); });
t('a folder on a drive that is not connected is kept for later', () => {
  const j = JSON.parse(fs.readFileSync(INST, 'utf8').replace(/^\uFEFF/, '')); j.protectFolders = [KEEP, AWAY]; fs.writeFileSync(INST, JSON.stringify(j)); install(); check([KEEP, AWAY], 'after an install');
  elevate('RemoveProtectedFolder', AWAY); check([KEEP], 'after removing it');
});
t('removing works however the folder was written', () => {
  const j = JSON.parse(fs.readFileSync(INST, 'utf8').replace(/^\uFEFF/, '')); j.protectFolders = [KEEP, OUT + '\\']; fs.writeFileSync(INST, JSON.stringify(j)); fs.writeFileSync(DEFENDER, [KEEP, OUT + '\\'].join('\r\n'));
  elevate('RemoveProtectedFolder', OUT); check([KEEP], 'after removing'); elevate('RemoveProtectedFolder', KEEP); check([], 'after removing the last one'); install(); check([], 'after an install');
});
t('no other code protects a folder, and none is built in', () => {
  const files = ['install.ps1', 'uninstall.ps1']; const walk = (d) => { for (const e of fs.readdirSync(path.join(ROOT, d), { withFileTypes: true })) if (e.isDirectory()) walk(d + '/' + e.name); else if (/\.(js|ps1)$/.test(e.name)) files.push(d + '/' + e.name); }; walk('engine'); walk('setup');
  const adds = files.flatMap((f) => fs.readFileSync(path.join(ROOT, f), 'utf8').split('\n').filter((l) => /(Add|Set)-MpPreference[^;]*ControlledFolderAccessProtectedFolders/.test(l)).map((l) => f + ' ' + /ProtectedFolders (\S+)/.exec(l)[1].replace(/;$/, '')));
  same(adds, ['engine/ps/elevate.ps1 $dir', 'engine/ps/harden.ps1 $f'], 'places that add a folder');
  const built = files.filter((f) => fs.readFileSync(path.join(ROOT, f), 'utf8').split('\n').some((l) => /protectFolders/i.test(l) && /['"][a-z]:\\/i.test(l)));
  same(built, [], 'a folder written into');
});

for (const d of [TMP, WORK]) fs.rmSync(d, { recursive: true, force: true });
const failed = results.filter((x) => !x).length;
console.log(`\n${results.length - failed}/${results.length} passed`);
process.exit(failed ? 1 : 0);
