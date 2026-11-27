'use strict';
// Builds harmless test files: zips that look like the Oct 2026 lure, a "tampered" copy of a Windows program
// (one byte changed, so its signature breaks), and clean archives for comparison. Nothing here is malware.
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const OUT = path.join(os.tmpdir(), 'kguard-fixtures');
const PS = 'powershell.exe';

function zipDir(srcDir, zipPath) {
  if (fs.existsSync(zipPath)) fs.rmSync(zipPath);
  execFileSync(PS, ['-NoProfile', '-Command', `Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::CreateFromDirectory('${srcDir.replace(/'/g, "''")}', '${zipPath.replace(/'/g, "''")}')`]);
  return zipPath;
}
function setZone(file, host, referrer) {
  fs.writeFileSync(file + ':Zone.Identifier', `[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=${referrer || ''}\r\nHostUrl=${host}\r\n`);
}
// A copy of a signed Windows program with one byte flipped inside the signed area: Authenticode says HashMismatch.
function tamperedCopy(dest) {
  // The real .NET MSBuild.exe, as in the incident; it carries an embedded Microsoft signature.
  const src = path.join(process.env.SystemRoot, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'MSBuild.exe');
  const buf = fs.readFileSync(src);
  buf[0x400] ^= 0xff;
  fs.writeFileSync(dest, buf);
  return dest;
}
function unsignedExe(dest) {
  // A tiny program built from source with the .NET compiler that ships with Windows. It waits and exits; given
  // "run <exe> <args>" it first starts that program (to play a loader that launches the next stage).
  const cs = dest.replace(/\.exe$/i, '.cs');
  fs.writeFileSync(cs, [
    'using System; using System.Diagnostics; using System.Threading;',
    'class P { static void Main(string[] a) {',
    '  if (a.Length >= 2 && a[0] == "run") { var si = new ProcessStartInfo(a[1], a.Length > 2 ? a[2] : ""); si.UseShellExecute = false; si.CreateNoWindow = true; Process.Start(si); }',
    '  int ms = 30000; if (a.Length == 1) int.TryParse(a[0], out ms); if (a.Length > 3) int.TryParse(a[3], out ms);',
    '  Thread.Sleep(ms);',
    '} }'
  ].join('\n'));
  const csc = path.join(process.env.SystemRoot, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
  execFileSync(csc, ['/nologo', '/target:winexe', `/out:${dest}`, cs]);
  fs.rmSync(cs);
  return dest;
}

function build() {
  fs.rmSync(OUT, { recursive: true, force: true });
  fs.mkdirSync(OUT, { recursive: true });
  const stage = (name) => { const d = path.join(OUT, 'stage-' + name); fs.mkdirSync(d, { recursive: true }); return d; };

  // 1. The lure: same shape as Batman.Arkham.City.Complete.Edition[wifi_Archive_full_3355.zip
  const lure = stage('lure');
  unsignedExe(path.join(lure, 'Setup.exe'));
  fs.mkdirSync(path.join(lure, 'renpy', 'common'), { recursive: true });
  fs.writeFileSync(path.join(lure, 'renpy', 'common', 'core.rpyc'), 'not really ren\'py');
  fs.mkdirSync(path.join(lure, 'data'), { recursive: true });
  fs.writeFileSync(path.join(lure, 'data', 'libwin32.rpa'), Buffer.alloc(4096, 7));
  const lureZip = zipDir(lure, path.join(OUT, 'Batman.Sim.Edition[wifi_Archive_full_3355.zip'));
  setZone(lureZip, 'https://new-file-4471.website/Archive.zip', 'https://wifi4games.com/batman-arkham-city/');

  // 2. A tampered system program inside a zip from an ordinary site.
  const tam = stage('tampered');
  tamperedCopy(path.join(tam, 'MSBuild.exe'));
  fs.writeFileSync(path.join(tam, 'build.cmd'), '@echo off\r\nrem harmless test file\r\n');
  fs.writeFileSync(path.join(tam, 'Resources.resx'), '<root/>');
  const tamZip = zipDir(tam, path.join(OUT, 'driver-tools.zip'));
  setZone(tamZip, 'https://example.org/driver-tools.zip');

  // 3. A disguised file: invoice.pdf.exe
  const dbl = stage('double');
  unsignedExe(path.join(dbl, 'invoice.pdf.exe'));
  const dblZip = zipDir(dbl, path.join(OUT, 'invoice.zip'));
  setZone(dblZip, 'https://mail.example.com/attach');

  // 4. Clean: a signed Microsoft program and a readme, from a normal site.
  const clean = stage('clean');
  fs.copyFileSync(path.join(process.env.SystemRoot, 'System32', 'whoami.exe'), path.join(clean, 'whoami.exe'));
  fs.writeFileSync(path.join(clean, 'README.txt'), 'hello');
  const cleanZip = zipDir(clean, path.join(OUT, 'tools-clean.zip'));
  setZone(cleanZip, 'https://learn.microsoft.com/tools.zip');

  // 5. Clean: photos only.
  const photos = stage('photos');
  for (let i = 0; i < 3; i++) fs.writeFileSync(path.join(photos, `img${i}.jpg`), Buffer.alloc(2048, i));
  const photoZip = zipDir(photos, path.join(OUT, 'photos.zip'));

  return { OUT, lureZip, tamZip, dblZip, cleanZip, photoZip, unsignedExe, tamperedCopy, setZone, zipDir };
}

module.exports = { build, OUT, unsignedExe, tamperedCopy, setZone, zipDir };
