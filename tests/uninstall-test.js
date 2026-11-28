'use strict';
// Complete-uninstaller unit tests: pure judging logic and FAKE runners only. Nothing is uninstalled or deleted.
// bin\node.exe tests\uninstall-test.js
const path = require('path');
const os = require('os');
const fs = require('fs');
process.env.KG_DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'kguard-uninstall-'));

const un = require('../engine/lib/uninstall');
const { isSafeLeftover, nameTokens, parseUninstallString, uninstallCommand, classifyProgram, deriveInstallDir, judgeLeftovers, psQuote } = un;

const results = [];
const t = async (name, fn) => {
  try { const r = await fn(); results.push(true); console.log('PASS ', name, r ? '- ' + r : ''); }
  catch (e) { results.push(false); console.log('FAIL ', name, '-', e && e.message); }
};
const assert = (c, m) => { if (!c) throw new Error(m || 'assertion failed'); };

const U = 'C:\\Users\\kareem';
const ctx = { userHome: U, installDir: 'C:\\Program Files\\Foo Studio', keyPath: 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Foo Studio_is1',
  otherInstallDirs: ['C:\\Program Files\\Acme\\Other App', 'D:\\Games\\Bar'], windir: 'C:\\Windows', kguardRoot: 'C:\\Program Files\\K Guard' };
const F = (p, extra) => Object.assign({ kind: 'folder', path: p, confidence: 'high' }, extra);

(async () => {
  await t('parseUninstallString: quoted, unquoted with spaces, MSI', () => {
    let r = parseUninstallString('"C:\\Program Files\\Foo\\unins000.exe" /SILENT');
    assert(r.exe === 'C:\\Program Files\\Foo\\unins000.exe' && r.args === '/SILENT' && !r.msiGuid, JSON.stringify(r));
    r = parseUninstallString('C:\\Program Files (x86)\\Bar App\\uninst.exe -x --all');
    assert(r.exe === 'C:\\Program Files (x86)\\Bar App\\uninst.exe' && r.args === '-x --all', JSON.stringify(r));
    r = parseUninstallString('MsiExec.exe /I{00e7fe65-2a5b-42f9-844f-e6cf421a59ba}');
    assert(r.exe === 'msiexec.exe' && r.msiGuid === '{00E7FE65-2A5B-42F9-844F-E6CF421A59BA}', JSON.stringify(r));
    r = parseUninstallString('"C:\\Windows\\System32\\MsiExec.exe" /X{1D8E6291-B0D5-35EC-8441-6616F567A0F7} /qn');
    assert(r.msiGuid === '{1D8E6291-B0D5-35EC-8441-6616F567A0F7}', 'quoted msiexec');
    assert(parseUninstallString('').exe === '', 'empty');
  });

  await t('uninstallCommand: MSI /I becomes /x, bad characters refused', () => {
    let c = uninstallCommand({ uninstallString: 'MsiExec.exe /I{00E7FE65-2A5B-42F9-844F-E6CF421A59BA}' });
    assert(c.file === 'msiexec.exe' && c.args === '/x {00E7FE65-2A5B-42F9-844F-E6CF421A59BA}', JSON.stringify(c));
    c = uninstallCommand({ windowsInstaller: 1, keyName: '{AA3B9CB8-EB3C-4843-A921-9E8F91D6B658}', uninstallString: '' });
    assert(c.msiGuid === '{AA3B9CB8-EB3C-4843-A921-9E8F91D6B658}', 'guid from key name');
    assert(uninstallCommand({ uninstallString: '"C:\\x\\$(evil).exe"' }).error === 'bad-path', 'dollar in path');
    assert(uninstallCommand({ uninstallString: '"C:\\x\\u.exe" `whoami`' }).error === 'bad-args', 'backtick in args');
    assert(uninstallCommand({}).error === 'no-uninstaller', 'none');
    c = uninstallCommand({ uninstallString: '"C:\\A\\u.exe"', quietUninstallString: '"C:\\A\\u.exe" /S' }, { quiet: true });
    assert(c.args === '/S', 'quiet');
  });

  await t('psQuote doubles straight and curly single quotes', () => {
    assert(psQuote("it's") === "'it''s'", psQuote("it's"));
    assert(psQuote('a\u2019b') === "'a\u2019\u2019b'", 'curly');
    assert(psQuote('$x `y') === "'$x `y'", 'literal inside single quotes');
  });

  await t('nameTokens: versions, bitness, corp suffixes, generic names dropped', () => {
    let n = nameTokens('7-Zip 25.01 (x64)', 'Igor Pavlov');
    assert(n.strong.includes('7-Zip') && n.publisher === 'Igor Pavlov', JSON.stringify(n));
    n = nameTokens('WinRAR 7.23 (64-bit)', 'win.rar GmbH');
    assert(n.strong[0] === 'WinRAR' && n.publisher === '', 'publisher equal to product is not a second name: ' + JSON.stringify(n));
    n = nameTokens('Blender 4.2', 'Blender Foundation');
    assert(n.strong[0] === 'Blender' && n.publisher === '', JSON.stringify(n));
    n = nameTokens('Foo Studio 2.1', 'Acme Software, Inc.');
    assert(n.strong[0] === 'Foo Studio' && n.publisher === 'Acme', JSON.stringify(n));
    n = nameTokens('Mozilla Firefox (x64 en-US)', 'Mozilla');
    assert(n.strong.includes('Mozilla Firefox') && n.weak.includes('Firefox') && n.publisher === '', 'mozilla is generic: ' + JSON.stringify(n));
    n = nameTokens('Tools', 'Microsoft Corporation');
    assert(!n.strong.length && !n.publisher, 'generic product and publisher: ' + JSON.stringify(n));
    n = nameTokens('Go', 'Go Team');
    assert(!n.strong.length, 'two-letter name never matched by name');
    n = nameTokens('VLC media player', 'VideoLAN', { installLocation: 'C:\\Program Files\\VideoLAN\\VLC\\' });
    assert(n.strong.includes('VLC') && n.publisher === 'VideoLAN', JSON.stringify(n));
  });

  await t('classifyProgram: hidden and protected', () => {
    assert(classifyProgram({ name: 'X', systemComponent: 1, uninstallString: 'a' }).hidden, 'system component');
    assert(classifyProgram({ name: 'Update for X', parentKeyName: 'X', uninstallString: 'a' }).hidden, 'update parent');
    assert(classifyProgram({ name: 'Security Update for Office (KB4011234)', uninstallString: 'a' }).hidden, 'KB');
    for (const n of ['Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40.33810', 'Microsoft .NET Runtime - 8.0.5 (x64)',
      'Microsoft Windows Desktop Runtime - 3.1.23 (x64)', 'Windows Software Development Kit - Windows 10.0.22621', 'Microsoft Edge',
      'Microsoft Edge WebView2 Runtime', 'K Guard', 'NVIDIA Graphics Driver 621.14', 'Windows Driver Package - Godox (libusb0)']) {
      const c = classifyProgram({ name: n, uninstallString: 'x' });
      assert(c.protected && !c.hidden, 'should be protected: ' + n);
    }
    for (const n of ['7-Zip 25.01 (x64)', 'VLC media player', 'Display Driver Uninstaller', 'Google Chrome', 'Adobe Photoshop 2026']) {
      assert(!classifyProgram({ name: n, uninstallString: 'x' }).protected, 'should not be protected: ' + n);
    }
  });

  await t('deriveInstallDir: from uninstaller folder only when named after the program', () => {
    assert(deriveInstallDir({ name: 'Upscayl 2.15.0', uninstallString: '"C:\\Program Files\\Upscayl\\Uninstall Upscayl.exe" /allusers' }) === 'C:\\Program Files\\Upscayl', 'upscayl');
    assert(deriveInstallDir({ name: 'TimeWorks Reverb', uninstallString: 'C:\\Windows\\UNWISE.EXE C:\\audio\\x.log' }) === '', 'never C:\\Windows');
    assert(deriveInstallDir({ name: 'Adobe Photoshop 2026', uninstallString: '"C:\\Program Files (x86)\\Common Files\\Adobe\\HDBox\\Setup.exe"' }) === '', 'shared setup folder');
    assert(deriveInstallDir({ name: 'Foo', installLocation: 'C:\\Foo Dir\\' }) === 'C:\\Foo Dir', 'InstallLocation wins');
  });

  await t('isSafeLeftover: Windows, roots, user folders, generic names refused', () => {
    const bad = ['C:\\', 'C:\\Windows\\System32\\foo', 'C:\\WINDOWS', 'C:\\Program Files', 'C:\\Program Files (x86)', 'C:\\ProgramData',
      U, U + '\\Documents', U + '\\Desktop', U + '\\Downloads', U + '\\Pictures', U + '\\AppData', U + '\\AppData\\Roaming', U + '\\AppData\\Local\\Programs',
      'C:\\Program Files\\Common Files', 'C:\\Program Files\\Microsoft', U + '\\AppData\\Local\\Google', U + '\\AppData\\Local\\Temp',
      'C:\\Users', 'C:\\Program Files\\K Guard', 'C:\\ProgramData\\K Guard\\uninstall-backup', 'C:\\Foo', 'C:\\Program Files\\Foo\\..\\..\\Windows',
      'C:\\Program Files\\$evil', 'C:\\Program Files\\a`b', 'relative\\path', '\\\\server\\share\\x', 'C:\\Program Files\\Acme',
      'C:\\Program Files\\Acme\\Other App', 'D:\\Games'];
    for (const p of bad) assert(!isSafeLeftover(F(p), ctx).ok, 'should refuse ' + p + ' got ' + JSON.stringify(isSafeLeftover(F(p), ctx)));
    return bad.length + ' refused';
  });

  await t('isSafeLeftover: real leftovers accepted, low not ticked', () => {
    let j = isSafeLeftover(F('C:\\Program Files\\Foo Studio'), ctx); assert(j.ok && j.checked, 'install dir ' + JSON.stringify(j));
    j = isSafeLeftover(F(U + '\\AppData\\Roaming\\Foo Studio'), ctx); assert(j.ok && j.checked, 'appdata');
    j = isSafeLeftover(F(U + '\\AppData\\Local\\Foo Studio', { confidence: 'low' }), ctx); assert(j.ok && !j.checked, 'low is listed unticked');
    j = isSafeLeftover(F('C:\\Program Files\\Foo Studio', { foreignExes: 2 }), ctx); assert(j.ok && !j.checked, 'foreign exes unticked');
    j = isSafeLeftover(F('C:\\Program Files\\Foo Studio', { otherProgram: true }), ctx); assert(!j.ok, 'shared folder refused');
    j = isSafeLeftover(F('C:\\Foo Studio'), Object.assign({}, ctx, { installDir: 'C:\\Foo Studio' })); assert(j.ok && !j.checked, 'drive+1 install dir listed unticked ' + JSON.stringify(j));
    j = isSafeLeftover({ kind: 'shortcut', path: U + '\\Desktop\\Foo Studio.lnk', confidence: 'high' }, ctx); assert(j.ok && j.checked, 'desktop lnk');
    j = isSafeLeftover({ kind: 'shortcut', path: U + '\\Desktop\\notes.txt', confidence: 'high' }, ctx); assert(!j.ok, 'non-lnk on desktop');
  });

  await t('isSafeLeftover: registry rules', () => {
    const R = (p, extra) => Object.assign({ kind: 'regkey', path: p, confidence: 'high' }, extra);
    for (const p of ['HKCU\\Software\\Foo Studio', 'HKLM\\SOFTWARE\\Acme\\Foo Studio', 'HKLM\\SOFTWARE\\WOW6432Node\\Foo Studio', ctx.keyPath]) assert(isSafeLeftover(R(p), ctx).ok, 'accept ' + p);
    for (const p of ['HKCU\\Software', 'HKLM\\SOFTWARE\\Microsoft\\Foo', 'HKLM\\SOFTWARE\\Classes\\foo', 'HKLM\\SOFTWARE\\Policies\\Foo', 'HKCU\\Software\\Google',
      'HKLM\\SYSTEM\\CurrentControlSet\\Services\\Foo', 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Other', 'HKCU\\Software\\Foo\\Common', 'HKCU\\Software\\$x', 'HKCR\\foo'])
      assert(!isSafeLeftover(R(p), ctx).ok, 'refuse ' + p);
    assert(isSafeLeftover(R('HKCU\\Software\\Google\\Chrome'), Object.assign({}, ctx, { publisherIsGoogle: true })).ok, 'google key ok for a Google program');
  });

  await t('isSafeLeftover: Run values, tasks, services, firewall', () => {
    const run = { kind: 'regvalue', path: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', name: 'FooTray', target: 'C:\\Program Files\\Foo Studio\\tray.exe', confidence: 'high' };
    assert(isSafeLeftover(run, ctx).checked, 'run value');
    assert(!isSafeLeftover(Object.assign({}, run, { path: 'HKCU\\Software\\Foo' }), ctx).ok, 'not a run key');
    assert(!isSafeLeftover(Object.assign({}, run, { target: 'C:\\Other\\x.exe' }), ctx).checked, 'outside target unticked');
    assert(isSafeLeftover({ kind: 'task', path: '\\FooUpdate', target: 'C:\\Program Files\\Foo Studio\\upd.exe', confidence: 'high' }, ctx).ok, 'task');
    assert(!isSafeLeftover({ kind: 'task', path: '\\Microsoft\\Windows\\Defrag\\ScheduledDefrag', confidence: 'high' }, ctx).ok, 'microsoft task');
    assert(isSafeLeftover({ kind: 'service', path: 'FooSvc', target: 'C:\\Program Files\\Foo Studio\\svc.exe', confidence: 'high' }, ctx).ok, 'service');
    assert(!isSafeLeftover({ kind: 'service', path: 'WinDefend', target: 'C:\\Windows\\System32\\svchost.exe', confidence: 'high' }, ctx).ok, 'windows service');
    assert(!isSafeLeftover({ kind: 'service', path: 'Other', target: 'C:\\Program Files\\Acme\\Other App\\s.exe', confidence: 'high' }, ctx).ok, 'other program service');
    assert(isSafeLeftover({ kind: 'firewall', path: '{1234}', target: 'C:\\Program Files\\Foo Studio\\foo.exe', confidence: 'high' }, ctx).ok, 'fw');
    assert(!isSafeLeftover({ kind: 'firewall', path: 'CoreNet-x', target: 'System', confidence: 'high' }, ctx).ok, 'system fw');
    assert(!isSafeLeftover({ kind: 'weird', path: 'x' }, ctx).ok, 'unknown kind');
  });

  await t('judgeLeftovers: dedupe, refuse, parents cover children, groups in Arabic', () => {
    const items = [
      F('C:\\Program Files\\Foo Studio'), F('C:\\Program Files\\Foo Studio\\skins'), F('C:\\Program Files\\Foo Studio'),
      F('C:\\Windows\\Foo'), F(U + '\\Documents'),
      { kind: 'shortcut', path: 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Foo Studio', isFolder: true, confidence: 'high' },
      { kind: 'shortcut', path: 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Foo Studio\\Foo.lnk', confidence: 'high' },
      { kind: 'regkey', path: 'HKLM\\SOFTWARE\\Acme', confidence: 'medium' }, { kind: 'regkey', path: 'HKLM\\SOFTWARE\\Acme\\Foo Studio', confidence: 'high' }];
    const j = judgeLeftovers(items, ctx);
    const paths = j.items.map((x) => x.path);
    assert(paths.filter((p) => p === 'C:\\Program Files\\Foo Studio').length === 1, 'dedupe');
    assert(!paths.includes('C:\\Program Files\\Foo Studio\\skins'), 'child folder covered');
    assert(!paths.some((p) => /Foo\.lnk$/.test(p)), 'child lnk covered');
    assert(!paths.includes('HKLM\\SOFTWARE\\Acme\\Foo Studio'), 'subkey covered');
    assert(j.refused.length === 2, 'refused ' + j.refused.length);
    assert(j.groups.every((g) => g.ar && g.items.length) && j.items.every((x) => /^[0-9a-f]{12}$/.test(x.id)), 'groups/ids');
    return j.items.length + ' kept';
  });

  await t('list/scan with a fake PowerShell runner', async () => {
    const programs = [
      { name: 'Foo Studio 2.1', publisher: 'Acme Inc.', installLocation: 'C:\\Program Files\\Foo Studio\\', uninstallString: '"C:\\Program Files\\Foo Studio\\unins000.exe"', keyName: 'Foo Studio_is1', keyPath: ctx.keyPath },
      { name: 'Foo Studio 2.1', publisher: 'Acme Inc.', installLocation: '', uninstallString: 'x', keyPath: 'dup' },
      { name: 'KB5034441', systemComponent: 1, uninstallString: 'x', keyPath: 'k' },
      { name: 'Microsoft Visual C++ 2015-2022 Redistributable (x64)', uninstallString: 'x', keyPath: 'v' },
      { name: 'Other App', installLocation: 'C:\\Program Files\\Acme\\Other App', uninstallString: 'x', keyPath: 'o' }];
    const calls = [];
    const runPs = async (script, params) => {
      calls.push(params);
      if (params.List) return { stdout: JSON.stringify({ programs }) };
      return { stdout: JSON.stringify({ installDir: params.InstallLocation, userSid: 'S-1-5-21-1-2-3-1001', userHome: U, errors: [], items: [
        F('C:\\Program Files\\Foo Studio'), F('C:\\Program Files\\Acme'), F('C:\\Windows\\Temp'),
        { kind: 'service', path: 'FooSvc', target: 'C:\\Program Files\\Foo Studio\\svc.exe', confidence: 'high' }] }) };
    };
    const list = await un.list({ runPs });
    assert(list.length === 3 && list.find((p) => p.protected) && !list.find((p) => p.name === 'KB5034441'), 'list ' + list.map((p) => p.name));
    const s = await un.scan(list[0], { runPs, programs });
    assert(s.ok && s.items.length === 2, 'items ' + JSON.stringify(s.items.map((x) => x.path)));
    assert(s.refused.some((x) => x.path === 'C:\\Program Files\\Acme'), 'publisher folder holding Other App refused');
    const p = calls[1];
    assert(p.InstallLocation === 'C:\\Program Files\\Foo Studio' && p.Names.split('|').includes('Foo Studio') && p.PublisherName === 'Acme' && p.OtherDirs.includes('Other App'), JSON.stringify(p));
    const vc = list.find((x) => x.protected);
    assert((await un.scan(vc, { runPs, programs })).refused === 'protected:vcredist', 'protected scan refused');
    assert((await un.uninstall({ name: 'K Guard', uninstallString: 'x' }, { runPs, programs, allowProtected: true })).refused === 'k-guard', 'K Guard never');
  });

  await t('uninstall flow: vendor first, force skips it, cancel stops', async () => {
    const app = { name: 'Foo Studio', publisher: 'Acme', uninstallString: 'MsiExec.exe /I{00E7FE65-2A5B-42F9-844F-E6CF421A59BA}', keyPath: ctx.keyPath, installLocation: 'C:\\Program Files\\Foo Studio' };
    const ran = [];
    const runPs = async () => ({ stdout: JSON.stringify({ items: [], userSid: 'S-1-5-21-1', userHome: U }) });
    let r = await un.uninstall(app, { runPs, programs: [], runProcess: async (f, a) => { ran.push(f + ' ' + a); return { code: 3010 }; } });
    assert(r.ok && r.vendor.ok && r.vendor.rebootNeeded && ran[0] === 'msiexec.exe /x {00E7FE65-2A5B-42F9-844F-E6CF421A59BA}', JSON.stringify(r.vendor));
    r = await un.uninstall(app, { force: true, runPs, programs: [], runProcess: async () => { throw new Error('must not run'); } });
    assert(r.ok && r.vendor.skipped, 'force');
    r = await un.uninstall(app, { runPs, programs: [], runProcess: async () => ({ code: 1602 }) });
    assert(!r.ok && r.cancelled, 'cancel');
  });

  await t('clean: plan written with hash, unsafe items dropped, fake runElevated', async () => {
    const app = { name: 'Foo Studio', publisher: 'Acme', keyPath: ctx.keyPath, installLocation: 'C:\\Program Files\\Foo Studio' };
    let seen = null;
    const runElevated = async (script, args) => {
      const plan = args[args.indexOf('-Plan') + 1]; const hash = args[args.indexOf('-PlanHash') + 1];
      const buf = fs.readFileSync(plan);
      seen = { script, args, plan: JSON.parse(buf), hashOk: require('crypto').createHash('sha256').update(buf).digest('hex').toUpperCase() === hash };
      return { code: 0, declined: false, report: { steps: [] } };
    };
    const r = await un.clean(app, [F('C:\\Program Files\\Foo Studio'), F('C:\\Windows\\System32'), F(U)], { runElevated, scanResult: { userSid: 'S-1-5-21-9', userHome: U } });
    assert(r.ok && seen.script === 'uninstall-clean' && seen.hashOk, JSON.stringify(r));
    assert(seen.plan.items.length === 1 && seen.plan.userSid === 'S-1-5-21-9' && seen.plan.installDir === 'C:\\Program Files\\Foo Studio', JSON.stringify(seen.plan));
    assert(/uninstall-backup\\[\w-]+$/.test(seen.args[seen.args.indexOf('-Backup') + 1]), 'backup path');
    assert(!fs.existsSync(seen.args[1]), 'plan removed afterwards');
    const d = await un.clean(app, [F('C:\\Program Files\\Foo Studio')], { runElevated: async () => ({ code: 99, declined: true }), scanResult: {} });
    assert(!d.ok && d.declined, 'declined UAC');
    assert((await un.clean(app, [F('C:\\Windows')], { runElevated, scanResult: {} })).error === 'nothing-selected', 'nothing safe');
  });

  await t('restore: only inside the backup root', async () => {
    let called = 0; const runElevated = async () => { called++; return { code: 0 }; };
    assert((await un.restore('C:\\Windows', { runElevated })).refused === 'not-a-backup', 'outside');
    assert((await un.restore(un.backupRoot(), { runElevated })).refused === 'not-a-backup', 'root itself');
    const r = await un.restore(path.join(un.backupRoot(), '2026-11-28T10-00-00-000Z'), { runElevated });
    assert(r.ok && called === 1, 'restore ok');
  });

  await t('PowerShell scripts are UTF-8 with BOM', () => {
    for (const f of ['uninstall-scan.ps1', 'uninstall-clean.ps1']) {
      const b = fs.readFileSync(path.join(__dirname, '..', 'engine', 'ps', f));
      assert(b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf, f + ' has no BOM');
    }
  });

  const failed = results.filter((x) => !x).length;
  console.log(`\n${results.length - failed} passed, ${failed} failed`);
  try { fs.rmSync(process.env.KG_DATA, { recursive: true, force: true }); } catch { }
  process.exit(failed ? 1 : 0);
})();
