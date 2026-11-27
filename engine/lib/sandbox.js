'use strict';
// "Try it in Sandbox": runs a suspicious program inside Windows Sandbox (Windows 11 Pro), a throw-away Windows
// with no network and the program's folder mapped read-only. Whatever it does disappears when the window closes.
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const { DATA_DIR, record } = require('./core');

const EXE = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsSandbox.exe');
const available = () => fs.existsSync(EXE);
const xml = (s) => String(s).replace(/[<>&'"]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&apos;', '"': '&quot;' }[c]));

function configFor(file) {
  const dir = path.dirname(file);
  const name = path.basename(file);
  const inside = 'C:\\Users\\WDAGUtilityAccount\\Desktop\\Suspect';
  return `<Configuration>
  <Networking>Disable</Networking>
  <vGPU>Disable</vGPU>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <MappedFolders>
    <MappedFolder><HostFolder>${xml(dir)}</HostFolder><SandboxFolder>${xml(inside)}</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
  </MappedFolders>
  <LogonCommand><Command>explorer.exe "${xml(inside + '\\' + name)}"</Command></LogonCommand>
</Configuration>
`;
}

function open(file) {
  if (!available()) return { ok: false, reason: 'not-installed' };
  const wsb = path.join(DATA_DIR, `sandbox-${Date.now()}.wsb`);
  fs.writeFileSync(wsb, configFor(file), 'utf8');
  const child = spawn(EXE, [wsb], { detached: true, stdio: 'ignore' });
  child.unref();
  setTimeout(() => { try { fs.rmSync(wsb, { force: true }); } catch { } }, 60000).unref();
  record('sandbox', 'info', { action: 'opened', file });
  return { ok: true };
}

module.exports = { available, open, configFor };
