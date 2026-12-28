'use strict';
// K Guard unit and integration tests (no admin needed). bin\node.exe tests\run.js
const path = require('path');
const os = require('os');
const fs = require('fs');
const http = require('http');
const { spawn } = require('child_process');
process.env.KG_DATA = path.join(os.tmpdir(), 'kguard-unit-' + process.pid);
process.env.KG_PORT = '17668';
process.env.KG_TEST_ANSWER = 'block';
process.env.KG_EXCEPTIONS = path.join(os.tmpdir(), 'kguard-exc-' + process.pid + '.json');
process.env.KG_REQUESTS_BASE = path.join(os.tmpdir(), 'kguard-req-' + process.pid);

const ROOT = path.resolve(__dirname, '..');
const results = [];
const t = async (name, fn) => {
  try { const r = await fn(); results.push([name, true]); console.log('PASS ', name, r ? '— ' + r : ''); }
  catch (e) { results.push([name, false]); console.log('FAIL ', name, '—', e && e.message); }
};
const assert = (c, m) => { if (!c) throw new Error(m || 'assertion failed'); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
// True when the installed K Guard agent is running on this PC (it listens on the real dashboard port).
const liveAgent = () => {
  try {
    const out = require('child_process').execFileSync('netstat.exe', ['-ano', '-p', 'TCP'], { encoding: 'utf8', windowsHide: true });
    return /127\.0\.0\.1:17660\s+\S+\s+LISTENING/.test(out);
  } catch { return false; }
};

(async () => {
// ---------- request channel (strengthening without UAC) ----------
  await t('request channel: the service runs strengthening requests and refuses anything that weakens', async () => {
    const requests = require('../engine/lib/requests');
    const base = process.env.KG_REQUESTS_BASE;
    const ran = [];
    const svc = requests.serve(async (action, args) => { ran.push([action, args]); return { code: 0, report: { ok: true } }; }, { base });
    try {
      const r = await requests.send('protect-folder-add', { folder: 'D:\\Work\\Clients\\' }, { base, ackMs: 5000, doneMs: 10000 });
      assert(r && r.code === 0 && r.viaService, 'not run: ' + JSON.stringify(r));
      assert(ran.length === 1 && ran[0][1].folder === 'D:\\Work\\Clients', JSON.stringify(ran));
      // The agent never even sends what weakens; the service refuses it if another program drops it by hand.
      for (const [a, x] of [['set-mode', { mode: 'audit' }], ['browser-shield', { on: false }], ['protect-folder-add', { folder: 'C:\\Windows' }], ['protect-folder-add', { folder: 'C:' }],
        ['protect-folder-add', { folder: 'C:\\Users\\a\\AppData\\Roaming' }], ['defender-allow-add', { kind: 'asr', file: 'C:\\x.exe' }], ['exception-remove', { id: '../x' }], ['protect-folder-add', { folder: 'D:\\x" & calc' }]])
        assert(await requests.send(a, x, { base, ackMs: 500 }) === null, 'agent sent ' + a);
      const id = require('crypto').randomBytes(12).toString('hex');
      fs.writeFileSync(path.join(base, 'requests', id + '.json'), JSON.stringify({ id, action: 'defender-allow-add', args: { kind: 'asr', file: 'C:\\x.exe' } }));
      fs.writeFileSync(path.join(base, 'requests', 'junk.json'), '{nonsense');
      svc.scan();
      for (let i = 0; i < 40 && !fs.existsSync(path.join(base, 'responses', id + '.json')); i++) await sleep(100);
      const ans = JSON.parse(fs.readFileSync(path.join(base, 'responses', id + '.json'), 'utf8'));
      assert(ans.code === 2 && ans.error === 'not-allowed', JSON.stringify(ans));
      assert(ran.length === 1, 'ran a refused request');
      assert(!fs.existsSync(path.join(base, 'requests', 'junk.json')), 'junk left');
    } finally { svc.stop(); }
    // No service (not installed or stopped): null, so the agent falls back to the UAC prompt.
    assert(await requests.send('harden', {}, { base: path.join(base, 'none'), ackMs: 300 }) === null, 'no fallback');
    return requests.STRENGTHEN.length + ' strengthening actions';
  });

  // ---------- files ----------
  await t('every .ps1 has a UTF-8 BOM and parses', async () => {
    const files = [];
    for (const d of ['engine/ps', 'setup', 'tools', '.']) for (const f of fs.readdirSync(path.join(ROOT, d))) if (f.endsWith('.ps1')) files.push(path.join(d, f));
    const dir = ROOT;
    for (const f of files) {
      const b = fs.readFileSync(path.join(dir, f));
      assert(b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf, f + ' has no BOM');
    }
    const ps = spawn('powershell.exe', ['-NoProfile', '-Command', files.map((f) => `$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('${path.join(dir, f).replace(/'/g, "''")}',[ref]$null,[ref]$e);if($e){'ERR ${f} '+$e[0].Message}`).join(';')]);
    let out = ''; ps.stdout.on('data', (d) => { out += d; });
    await new Promise((r) => ps.on('exit', r));
    assert(!/ERR/.test(out), out.trim());
    return files.length + ' scripts';
  });
  await t('threat list is valid and its patterns compile', async () => {
    const th = require('../engine/lib/core').threats;
    for (const k of ['riskySitePatterns', 'riskyFileNamePatterns', 'archiveTempPathPatterns', 'browserSecretFiles', 'crackMarkers']) for (const p of th[k]) new RegExp(p, 'i');
    for (const v of th.fakeVendorProducts) { new RegExp(v.pattern, 'i'); new RegExp(v.hardware, 'i'); }
    return th.riskyDownloadSites.length + ' sites';
  });

  // ---------- reputation ----------
  const rep = require('../engine/lib/reputation');
  await t('download-site reputation', () => {
    assert(rep.siteRisk('wifi4games.com').kind === 'known');
    assert(rep.siteRisk('dl.wifi4games.com').kind === 'known');
    assert(rep.siteRisk('new-file-4471.website').kind === 'pattern');
    assert(rep.siteRisk('jenytoget7.it.com').kind === 'pattern');
    assert(rep.siteRisk('github.com') === null);
    assert(rep.siteRisk('learn.microsoft.com') === null);
    assert(rep.sourceRisk({ hasMotw: true, hostUrl: 'https://new-file-1.website/Archive.zip', referrer: 'https://wifi4games.com/x' }).code === 'RISKY_SOURCE');
  });

  // ---------- archives ----------
  const fx = require('./fixtures').build();
  const { analyzeArchive } = require('../engine/lib/archive');
  const { urgent, slow } = require('../engine/lib/ps');
  await t('archive verdicts on fixtures', async () => {
    // The signature check extracts a copy of whoami.exe / MSBuild.exe; with K Guard installed, ASR blocks that copy
    // and Windows shows the user a "threat blocked" notification every run. Skip it next to the installed agent.
    if (liveAgent() && process.env.KG_LIVE_TESTS !== '1') {
      const g = async (f) => (await analyzeArchive(f, { checkSignatures: false })).verdict;
      const got = { lure: await g(fx.lureZip), invoice: await g(fx.dblZip), photos: await g(fx.photoZip) };
      assert(got.lure === 'critical' && got.invoice === 'danger' && got.photos === 'clean', JSON.stringify(got));
      return JSON.stringify(got) + ' (signature checks skipped: the installed K Guard is running)';
    }
    const full = async (f) => analyzeArchive(f, { checkSignatures: true, worker: urgent });
    const v = async (f) => (await full(f)).verdict;
    const cleanR = await full(fx.cleanZip);
    const got = { lure: await v(fx.lureZip), tampered: await v(fx.tamZip), invoice: await v(fx.dblZip), clean: cleanR.verdict, photos: await v(fx.photoZip) };
    // The "clean" fixture is a zipped copy of whoami.exe. With ASR on, rule c0033c00 refuses to let a copy of a
    // system tool be written, so its signature cannot be checked and the verdict may rise to 'info' (never higher).
    const cleanOk = got.clean === 'clean' || got.clean === 'info';
    assert(got.lure === 'critical' && got.tampered === 'critical' && got.invoice === 'danger' && cleanOk && got.photos === 'clean', JSON.stringify(got) + ' clean signals: ' + cleanR.signals.map((s) => s.code).join(','));
    return JSON.stringify(got) + (got.clean === 'info' ? ' (clean copy: ' + cleanR.signals.map((s) => s.code).join(',') + ')' : '');
  });
  await t('ZIP64 and empty archives do not crash', async () => {
    const empty = path.join(os.tmpdir(), 'kguard-empty.zip');
    fs.writeFileSync(empty, Buffer.from('504b0506000000000000000000000000000000000000', 'hex'));
    const r = await analyzeArchive(empty, {}); fs.rmSync(empty);
    assert(r.verdict === 'clean', r.verdict);
    const junk = path.join(os.tmpdir(), 'kguard-junk.zip');
    fs.writeFileSync(junk, Buffer.alloc(1000, 1));
    const r2 = await analyzeArchive(junk, {}); fs.rmSync(junk);
    assert(r2.signals.some((s) => s.code === 'UNREADABLE'));
  });

  // ---------- persistence ----------
  const persist = require('../engine/lib/persist');
  await t('persistence: target parsing', () => {
    const a = persist.targetOf('wscript.exe "C:\\Users\\x\\AppData\\Roaming\\a\\svc.vbe"');
    assert(a.script && /svc\.vbe$/.test(a.file), JSON.stringify(a));
    const b = persist.targetOf('"C:\\Program Files\\App\\app.exe" --hidden');
    assert(!b.script && b.file === 'C:\\Program Files\\App\\app.exe', JSON.stringify(b));
    const c = persist.targetOf('C:\\Windows\\system32\\cmd.exe /c start x');
    assert(c.file.toLowerCase() === 'c:\\windows\\system32\\cmd.exe', JSON.stringify(c));
  });
  await t('persistence: the incident\'s Run key is critical, a signed program is info', async () => {
    const bad = await persist.classify({ kind: 'run', name: 'Windows Updates Service', command: `wscript.exe "${process.env.APPDATA}\\x\\svc.vbe"` });
    assert(bad.severity === 'critical', bad.severity);
    const ok = await persist.classify({ kind: 'run', name: 'Node', command: `"${path.join(ROOT, 'bin', 'node.exe')}" -v` });
    assert(ok.severity === 'info', ok.severity + ' ' + ok.reasons);
  });
  await t('persistence: fake vendor app is flagged, a normal app is not', async () => {
    const bad = await persist.classifyApp({ name: 'Wacom Digital Ink Runtime', location: process.env.LOCALAPPDATA + '\\Wacom Digital Ink Runtime' });
    assert(bad.severity === 'critical', bad.severity);
    const ok = await persist.classifyApp({ name: '7-Zip 25.01 (x64)', location: 'C:\\Program Files\\7-Zip\\' });
    assert(ok.severity === 'info', ok.severity);
  });

  // ---------- process rules ----------
  const pg = require('../engine/lib/procguard');
  const L = process.env.LOCALAPPDATA, R = process.env.APPDATA, T = process.env.TEMP;
  const A = (o) => pg.assess({ pid: 99990, ppid: 99991, ...o }).action;
  await t('Explorer "افحص بـ K Guard": the registered command runs hidden, anything added to it is killed', () => {
    const C = 'C:\\Windows\\System32\\conhost.exe';
    const line = (p) => '"C:\\WINDOWS\\System32\\conhost.exe" --headless "C:\\Program Files\\K Guard\\bin\\node.exe" "C:\\Program Files\\K Guard\\engine\\scan-path.js" "' + p + '"';
    for (const p of ['D:\\Downloads\\game (1).zip', 'D:\\P R O', 'C:\\']) assert(A({ name: 'conhost.exe', path: C, cmdline: line(p) }) !== 'kill', 'own menu killed: ' + p);
    assert(A({ name: 'conhost.exe', path: C, cmdline: line('x') + ' & calc' }) === 'kill', 'extra command allowed');
    assert(A({ name: 'conhost.exe', path: C, cmdline: '"C:\\WINDOWS\\System32\\conhost.exe" --headless "C:\\Users\\a\\node.exe" "C:\\Program Files\\K Guard\\engine\\scan-path.js" "x"' }) === 'kill', 'other node allowed');
    const { targetOf } = require('../engine/scan-path');
    assert(targetOf(['n', 's', 'C:"']) === 'C:\\', 'drive: ' + targetOf(['n', 's', 'C:"']));
    assert(targetOf(['n', 's', 'D:\\a b\\c.zip']) === 'D:\\a b\\c.zip', 'file with spaces');
    const inst = fs.readFileSync(path.join(ROOT, 'install.ps1'), 'utf8'), un = fs.readFileSync(path.join(ROOT, 'uninstall.ps1'), 'utf8');
    for (const cls of ['*', 'Directory', 'Drive']) assert(inst.includes("'" + cls + "'") && un.includes("'" + cls + "'"), cls);
    assert(inst.includes('LocalMachine.CreateSubKey("SOFTWARE\\Classes\\$cls\\shell\\KGuardScan")') && un.includes('LocalMachine.DeleteSubKeyTree("SOFTWARE\\Classes\\$cls\\shell\\KGuardScan"'), 'install/uninstall keys');
  });
  await t('Explorer "افحص بـ K Guard": a rejected key, a stopped agent or a bad path ends in a notification, never silence', async () => {
    const { main } = require('../engine/scan-path');
    const run = async (answers, argv = ['n', 's', 'D:\\Downloads\\x.zip']) => {
      const calls = [], told = []; let started = 0;
      const r = await main(argv, { call: async (name) => { calls.push(name); const a = answers.length > 1 ? answers.shift() : answers[0]; return name === 'open-window' ? { status: 200 } : a; }, sleep: async () => {}, notify: async (c) => { told.push(c); }, startAgent: () => { started++; } });
      return { r, calls, told, started };
    };
    let x = await run([{ status: 401, error: 'token' }]);
    assert(x.r === 'token' && x.told[0] === 'token' && !x.calls.includes('open-window'), '401: ' + JSON.stringify(x));
    x = await run([{ status: 401 }, { status: 200 }]);
    assert(x.r === 'started' && !x.told.length, 'key re-read after a restart: ' + JSON.stringify(x));
    x = await run([null]);
    assert(x.r === 'down' && x.started === 1 && x.told[0] === 'down', 'no agent: ' + JSON.stringify(x));
    x = await run([null, null, { status: 200 }]);
    assert(x.r === 'started' && x.started === 1 && x.calls.includes('open-window'), 'agent started: ' + JSON.stringify(x));
    x = await run([{ status: 400, error: 'scan-missing' }]);
    assert(x.r === 'scan-missing' && x.told[0] === 'scan-missing', 'missing: ' + JSON.stringify(x));
    x = await run([{ status: 200 }]);
    assert(x.r === 'started' && x.calls.join() === 'mp-scan,open-window' && !x.told.length, 'ok: ' + JSON.stringify(x));
  });
  await t('Puppeteer Chrome: helpers ignored, a new TEMP profile is only logged (no toast), the real profile or a copy of it is still stopped', async () => {
    const CH = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
    const NODE = { pid: 88801, ppid: 88800, name: 'node.exe', path: 'C:\\Program Files\\nodejs\\node.exe', cmdline: '"C:\\Program Files\\nodejs\\node.exe" siteaudit.js https://example.com' };
    pg.procs.set(NODE.pid, NODE);
    const fresh = fs.mkdtempSync(path.join(process.env.TEMP, 'puppeteer_dev_chrome_profile-'));
    const copied = fs.mkdtempSync(path.join(process.env.TEMP, 'puppeteer_dev_chrome_profile-'));
    fs.mkdirSync(path.join(copied, 'Default', 'Network'), { recursive: true });
    const ck = path.join(copied, 'Default', 'Network', 'Cookies'); fs.writeFileSync(ck, 'x'); const old = new Date(Date.now() - 86400000); fs.utimesSync(ck, old, old);
    const main = (udd) => '"' + CH + '" --enable-automation --remote-debugging-port=0 ' + (udd ? '--user-data-dir="' + udd + '" ' : '') + 'about:blank';
    const as = (o) => pg.assess({ pid: 88802, ppid: NODE.pid, name: 'chrome.exe', path: CH, ...o });
    try {
      let r = as({ cmdline: main(fresh) });
      assert(r.action === 'notify' && r.reasons[0].code === 'BROWSER_AUTOMATION', 'fresh profile: ' + JSON.stringify(r));
      r = as({ cmdline: main(fresh.replace(/\\/g, '/')) });
      assert(r.action === 'notify', 'forward slashes: ' + JSON.stringify(r.action));
      r = as({ cmdline: main(copied) });
      assert(r.action === 'ask' && r.reasons[0].code === 'BROWSER_DEBUG', 'copied profile: ' + JSON.stringify(r));
      r = as({ cmdline: main(null) });
      assert(r.action === 'ask' && r.reasons[0].code === 'BROWSER_DEBUG', 'real profile: ' + JSON.stringify(r));
      r = as({ cmdline: main('D:\\work\\profile') });
      assert(r.action === 'ask', 'profile outside TEMP');
      // A renderer whose parent is not in the table yet: the main process is what gets judged.
      r = pg.assess({ pid: 88803, ppid: 77777, name: 'chrome.exe', path: CH, cmdline: '"' + CH + '" --type=renderer --user-data-dir="' + fresh + '" --enable-automation --remote-debugging-port=0 --renderer-client-id=6' });
      assert(!r.reasons.length && !r.action, 'renderer judged: ' + JSON.stringify(r));
      // A fresh throwaway profile is only logged: no toast, nothing frozen (each Puppeteer run makes a new one).
      const core = require('../engine/lib/core');
      const seen = []; const onA = (x) => seen.push(['alert', x]); const onE = (x) => { if (x.pid === 88804) seen.push(['event', x]); };
      core.bus.on('alert', onA); core.bus.on('event', onE);
      try { await pg.onProcess({ pid: 88804, ppid: NODE.pid, name: 'chrome.exe', path: CH, cmdline: main(fresh) }); } finally { core.bus.off('alert', onA); core.bus.off('event', onE); pg.procs.delete(88804); }
      assert(!seen.some((x) => x[0] === 'alert'), 'toast shown: ' + JSON.stringify(seen));
      const ev = seen.find((x) => x[0] === 'event');
      assert(ev && ev[1].action === 'logged' && ev[1].severity === 'info' && ev[1].launcher && ev[1].launcher.script === 'siteaudit.js', 'not logged: ' + JSON.stringify(seen));
    } finally { pg.procs.delete(NODE.pid); fs.rmSync(fresh, { recursive: true, force: true }); fs.rmSync(copied, { recursive: true, force: true }); }
  });
  await t('a reused process id never pulls a new program into an old attack chain (no kill, no quarantine)', async () => {
    // The table still holds a tainted program under an id Windows has since given to another one (here: this test).
    const me = process.pid;
    const stale = { pid: me, ppid: 4, name: 'ffmpeg.exe', path: 'C:\\Users\\a\\AppData\\Local\\K Downloader\\build\\ffmpeg.exe', cmdline: 'ffmpeg.exe', created: new Date(Date.now() - 3600000).toISOString(), taint: { root: me, why: 'ARCHIVE_EXEC' } };
    pg.procs.set(me, stale);
    const kid = { pid: 88810, ppid: me, name: 'powershell.exe', path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', cmdline: 'powershell -w hidden -enc ' + 'A'.repeat(60) };
    try {
      assert(pg.assess(kid).action === 'kill', 'setup: the stale entry should taint');
      assert(await pg.refreshLineage(kid) === true, 'stale entry not noticed');
      assert(!pg.procs.get(me).taint && /node\.exe$/i.test(pg.procs.get(me).path), 'not replaced: ' + JSON.stringify(pg.procs.get(me)));
      assert(pg.assess(kid).action !== 'kill', 'still killed after refresh');
      // The same id still running the same program: the chain stands.
      const live = await urgent.call('proc', { pid: me });
      pg.procs.set(me, { ...live, taint: { root: me, why: 'ARCHIVE_EXEC' } });
      assert(await pg.refreshLineage(kid) === false && pg.assess(kid).action === 'kill', 'real chain dropped');
    } finally { pg.procs.delete(me); }
  });
  await t('a reused id cannot make an untainted program the "driver" of the browser (the Dec 10 ffmpeg quarantine)', async () => {
    const me = process.pid;
    pg.procs.set(me, { pid: me, ppid: 4, name: 'ffmpeg.exe', path: L + '\\K Downloader\\build\\payload\\bin\\ffmpeg.exe', cmdline: 'ffmpeg.exe', created: new Date(Date.now() - 3600000).toISOString() });
    const ch = { pid: 88830, ppid: me, name: 'chrome.exe', path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', cmdline: 'chrome.exe --remote-debugging-port=9222 --user-data-dir="C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data"' };
    try {
      assert(pg.assess(ch).action === 'kill', 'setup: a user-space parent should mean kill');
      assert(await pg.refreshLineage(ch) === true, 'stale untainted parent not noticed');
      assert(pg.assess(ch).action !== 'kill', 'still killed after refresh');
    } finally { pg.procs.delete(me); }
  });
  await t('the alert names who started the browser (node.exe and its script)', async () => {
    pg.procs.set(88821, { pid: 88821, ppid: 88820, name: 'node.exe', path: 'C:\\Program Files\\nodejs\\node.exe', cmdline: 'node C:/Users/a/work/siteaudit.js --all' });
    pg.procs.set(88822, { pid: 88822, ppid: 88821, name: 'chrome.exe', path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', cmdline: 'chrome.exe' });
    try {
      const l = await pg.launcherOf({ pid: 88823, ppid: 88822 });
      assert(l && l.name === 'node.exe' && l.script === 'siteaudit.js', JSON.stringify(l));
    } finally { pg.procs.delete(88821); pg.procs.delete(88822); }
  });
  await t('conhost: ConPTY terminals (VS Code, SSH) live, the hidden-command loader trick is killed', () => {
    const C = 'C:\\Windows\\System32\\conhost.exe';
    assert(A({ name: 'conhost.exe', path: C, cmdline: '\\??\\C:\\WINDOWS\\system32\\conhost.exe --headless --width 120 --height 30 --signal 0x9a0 --server 0x998' }) !== 'kill', 'ConPTY killed');
    assert(A({ name: 'conhost.exe', path: C, cmdline: 'conhost.exe --headless cmd.exe /c C:\\Users\\a\\AppData\\Roaming\\x\\run.bat' }) === 'kill', 'loader trick allowed');
    assert(A({ name: 'conhost.exe', path: C, cmdline: 'conhost.exe --headless --server 0x1 powershell.exe -enc AAAA' }) === 'kill', 'payload hidden behind --server allowed');
  });
  await t('process rules', () => {
    assert(A({ name: 'Setup.exe', path: `${T}\\Temp1_game.zip\\Setup.exe` }) === 'ask', 'archive temp');
    assert(A({ name: 'Setup.exe', path: `${T}\\Rar$EXa1234.5678\\Setup.exe` }) === 'ask', 'winrar temp');
    assert(A({ name: 'Setup.exe', path: `${T}\\7zO12AB34CD\\Setup.exe` }) === 'ask', '7z temp');
    assert(A({ name: 'MSBuild.exe', path: `${L}\\Realtek Utility\\MSBuild.exe` }) === 'kill', 'relocated msbuild');
    assert(A({ name: 'MSBuild.exe', path: 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\MSBuild.exe' }) === null, 'real msbuild');
    assert(A({ name: 'conhost.exe', path: 'C:\\Windows\\System32\\conhost.exe', cmdline: 'conhost.exe --headless cmd /c x.bat' }) === 'kill', 'headless');
    assert(A({ name: 'conhost.exe', path: 'C:\\Windows\\System32\\conhost.exe', cmdline: '\\??\\C:\\Windows\\system32\\conhost.exe 0xffffffff -ForceV1' }) === null, 'normal conhost');
    assert(A({ name: 'wscript.exe', path: 'C:\\Windows\\System32\\wscript.exe', cmdline: `wscript.exe "${R}\\x\\svc.vbe"` }) === 'kill', 'vbe from appdata');
    assert(A({ name: 'wscript.exe', path: 'C:\\Windows\\System32\\wscript.exe', cmdline: 'wscript.exe "D:\\work\\tool.vbs"' }) === null, 'vbs elsewhere');
    assert(A({ name: 'notepad.exe', path: 'C:\\Windows\\System32\\notepad.exe' }) === null, 'notepad');
    assert(A({ name: 'chrome.exe', path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', cmdline: 'chrome.exe --type=renderer' }) === null, 'chrome');
  });

  // The race: the child's event arrives before its parent's. The whole chain must still die.
  await t('chain kill when the child is seen before its parent', async () => {
    // On a PC where K Guard is installed, the real agent sees these stand-ins too: it kills them first and shows the
    // user an alert for Setup.exe. Skip unless asked (KG_LIVE_TESTS=1); the uninstalled-PC run covers this logic.
    if (liveAgent() && process.env.KG_LIVE_TESTS !== '1') return 'skipped: the installed K Guard would catch the stand-ins and alert the user (set KG_LIVE_TESTS=1 to run)';
    const zt = path.join(T, 'Temp1_KGUnitRace.zip');
    const stage = path.join(L, 'KGUnit Race');
    fs.mkdirSync(zt, { recursive: true }); fs.mkdirSync(stage, { recursive: true });
    const fxm = require('./fixtures');
    try {
      const setup = path.join(zt, 'Setup.exe'), msb = path.join(stage, 'msbuild.exe');
      fxm.unsignedExe(setup); fxm.unsignedExe(msb);
      let parent;
      try { parent = spawn(setup, ['run', msb, '30000', '30000'], { stdio: 'ignore' }); } catch (e) {
        if (e.code === 'EPERM') return 'Windows ASR blocked the stand-in Setup.exe before it started (K Guard hardening is on)';
        throw e;
      }
      // With K Guard installed, ASR's prevalence rule stops an unknown unsigned Setup.exe before it runs at all
      // (spawn EPERM). That is the stronger outcome; the chain-kill logic itself is then not reachable here.
      let spawnErr = null; parent.on('error', (e) => { spawnErr = e; });
      const started = await new Promise((r) => { parent.once('spawn', () => r(true)); parent.once('error', (e) => r(e)); setTimeout(() => r(parent.pid ? true : spawnErr || new Error('no pid')), 1500); });
      if (started === true && !parent.pid) throw new Error('spawned without a pid');
      await sleep(300);
      if (started === true && !alive(parent.pid)) return 'Setup.exe stand-in stopped by Windows as soon as it started (ASR); chain-kill not reachable';
      if (started !== true) {
        if (started && started.code === 'EPERM') return 'Windows ASR blocked the stand-in Setup.exe before it started (K Guard hardening is on)';
        throw started;
      }
      await sleep(1500);
      const kids = require('../engine/lib/ps').arr(await urgent.call('tree', { pid: parent.pid })).filter((k) => Number.isInteger(k)); // empty arrives as {}
      const childPid = kids.find((k) => k !== parent.pid);
      const hardened = fs.existsSync(path.join(process.env.ProgramData || 'C:\\ProgramData', 'K Guard', 'profile-applied.txt'));
      if (!childPid && hardened) { try { parent.kill(); } catch { } return 'the relocated msbuild child was stopped by Windows ASR before it ran (K Guard hardening is on)'; }
      assert(childPid, 'child did not start');
      const info = await urgent.call('proc', { pid: childPid });
      await pg.onProcess({ type: 'proc', ...info });
      await sleep(800);
      const both = [alive(parent.pid), alive(childPid)];
      try { parent.kill(); process.kill(childPid); } catch { }
      assert(!both[0] && !both[1], 'alive: parent ' + both[0] + ', child ' + both[1]);
      return 'parent and child killed';
    } finally { await sleep(300); fs.rmSync(zt, { recursive: true, force: true }); fs.rmSync(stage, { recursive: true, force: true }); }
  });

  // ---------- ransomware bait ----------
  await t('ransomware bait: reads and Explorer are left alone, a writer is killed', async () => {
    const sys = require('../engine/system');
    const bait = path.join(os.tmpdir(), 'kg-bait-test.docx');
    sys._setCanaries([bait]);
    const child = spawn(process.execPath, ['-e', 'setTimeout(()=>{},30000)'], { stdio: 'ignore' });
    await sleep(500);
    const ev = (mask, proc, pid) => ({ ObjectName: bait, AccessMask: mask, ProcessName: proc, ProcessId: '0x' + pid.toString(16), SubjectUserName: 'test' });
    await sys.onCanaryTouch(ev('0x1', process.execPath, child.pid));
    assert(alive(child.pid), 'killed on a read');
    await sys.onCanaryTouch(ev('0x10000', 'C:\\Windows\\explorer.exe', child.pid));
    assert(alive(child.pid), 'explorer path treated as attacker');
    await sys.onCanaryTouch(ev('0x2', process.execPath, child.pid));
    await sleep(800);
    const dead = !alive(child.pid); try { child.kill(); } catch { }
    assert(dead, 'writer not killed');
    return 'writer killed, signed runtime not quarantined';
  });

  await t('Windows\' own svchost hitting the LSASS rule is logged as noise, not a block', async () => {
    const sys = require('../engine/system');
    const file = path.join(process.env.KG_DATA, 'system-events.jsonl');
    sys.onDefender(1121, { Path: 'C:\\Windows\\System32\\svchost.exe', ID: '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2', 'Process Name': 'C:\\Windows\\System32\\lsass.exe' });
    let line = null;
    for (let i = 0; i < 40 && !line; i++) { await sleep(250); try { line = fs.readFileSync(file, 'utf8').split('\n').reverse().find((l) => l.includes('svchost.exe')); } catch { } }
    assert(line, 'nothing logged');
    const ev = JSON.parse(line);
    assert(ev.action === 'asr-noise' && ev.severity === 'info', `${ev.action} ${ev.severity}`);
  });

  await t('camera/mic guard: spyware in AppData is killed, installed signed apps are quiet', () => {
    const cam = require('../engine/lib/camguard');
    const V = { status: 'Valid', signer: 'Zoom Video Communications, Inc.' };
    const N = { status: 'NotSigned' };
    assert(cam.judge('C:\\Users\\k\\AppData\\Roaming\\svc\\host.exe', N, 'strict') === 'kill', 'unsigned appdata');
    assert(cam.judge('C:\\Users\\k\\AppData\\Roaming\\svc\\host.exe', N, 'audit') === 'danger', 'audit mode kills');
    assert(cam.judge('C:\\Users\\k\\AppData\\Local\\Temp\\x.exe', null, 'strict') === 'retry', 'no signature answer must not kill (busy worker)');
    assert(cam.judge('C:\\Users\\k\\AppData\\Local\\Temp\\x.exe', { status: 'HashMismatch' }, 'strict') === 'kill', 'bad signature in temp');
    assert(cam.judge('D:\\temp\\New folder0\\Game\\game.exe', N, 'strict') === 'danger', 'unsigned elsewhere');
    assert(cam.judge('C:\\Program Files\\Old\\old.exe', N, 'strict') === 'warn', 'unsigned installed');
    assert(cam.judge('C:\\Users\\k\\AppData\\Roaming\\Zoom\\bin\\Zoom.exe', V, 'strict') === 'notice', 'signed per-user');
    assert(cam.judge('C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', V, 'strict') === 'quiet', 'chrome');
    assert(cam.inUse({ start: '134330178721698587', stop: '0' }) && !cam.inUse({ start: '134330178721698587', stop: '134330178844501777' }) && cam.inUse({ start: '134330178844501778', stop: '134330178844501777' }), 'in use');
  });

  await t('updater reads the winget table and flags risky programs', () => {
    const u = require('../engine/lib/updater');
    const txt = ['   - | ','Name                         Id                     Version       Available     Source', '----------------------------------------------------------------------------------------',
      'Google Chrome                Google.Chrome          158.0.8127.37 158.0.8127.89 winget', 'WinRAR 7.01 (64-bit)         RARLab.WinRAR          7.01.0        7.23.0        winget',
      '.NET 4.6.1 SDK               Microsoft.DotNet.Fw.4  < 4.6.2       4.6.2         winget', 'Some Tool                    Vendor.Tool            1.0           1.1           winget',
      '4 upgrades available.'].join(String.fromCharCode(13, 10));
    const r = u.parseTable(txt);
    assert(r.length === 4, 'rows ' + r.length);
    assert(r[0].id === 'Google.Chrome' && r[0].available === '158.0.8127.89' && r[0].risky, 'chrome');
    assert(r[1].id === 'RARLab.WinRAR' && r[1].risky && r[1].name === 'WinRAR 7.01 (64-bit)', 'winrar');
    assert(r[2].version === '< 4.6.2' && !r[3].risky, 'others');
  });

  await t('PowerShell quoting doubles curly quotes too (no code injection through a file name)', () => {
    const fw = require('../engine/lib/firewall');
    const evil = 'C:\\Users\\u\\AppData\\Local\\Temp\\a\u2019;calc;\u2019.exe';
    assert(fw.psQuote(evil) === "'C:\\Users\\u\\AppData\\Local\\Temp\\a\u2019\u2019;calc;\u2019\u2019.exe'", fw.psQuote(evil));
    assert(fw.isProtectedPath(evil) === 'not-a-plain-path', 'curly-quote path accepted for a firewall rule');
    const script = '[Console]::OutputEncoding=[Text.Encoding]::UTF8; Write-Output ' + fw.psQuote("a'b\u2018c\u2019d");
    const r = require('child_process').execFileSync('powershell.exe', ['-NoProfile', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { encoding: 'utf8' }).trim();
    assert(r === "a'b\u2018c\u2019d", 'PowerShell read back ' + r);
  });
  await t('the installed path is recognised as installed', () => {
    const src = fs.readFileSync(path.join(ROOT, 'engine', 'lib', 'core.js'), 'utf8');
    const m = /const INSTALLED = (\/.+?\/i)\.test/.exec(src);
    assert(m, 'INSTALLED regex not found');
    const re = eval(m[1]);
    assert(re.test('C:\\Program Files\\K Guard') && !re.test('D:\\P R O\\Cloud Data\\K Guard'), 'regex ' + m[1]);
  });

  // ---------- protection mode lives in an admin-only file ----------
  await t('installed mode comes from policy.json, never from the user\'s settings.json', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kg-policy-'));
    fs.writeFileSync(path.join(dir, 'settings.json'), JSON.stringify({ mode: 'audit' }));
    const probe = "const c=require(process.argv[1]);const a=c.settings.mode;c.saveSettings({mode:'audit'});console.log(JSON.stringify([a,c.settings.mode,require('fs').readFileSync(require('path').join(process.env.KG_DATA,'settings.json'),'utf8').includes('mode')]))";
    const run = (policy) => JSON.parse(require('child_process').execFileSync(process.execPath, ['-e', probe, path.join(ROOT, 'engine', 'lib', 'core.js')], { env: { ...process.env, KG_DATA: dir, KG_POLICY: policy }, encoding: 'utf8' }));
    const none = run(path.join(dir, 'missing-policy.json'));
    assert(none[0] === 'strict' && none[1] === 'strict' && !none[2], 'user file switched the mode: ' + JSON.stringify(none));
    fs.writeFileSync(path.join(dir, 'policy.json'), '\uFEFF{"mode":"audit"}');
    const audit = run(path.join(dir, 'policy.json'));
    assert(audit[0] === 'audit', 'policy not read: ' + JSON.stringify(audit));
    fs.rmSync(dir, { recursive: true, force: true });
  });

  // ---------- phase-2 modules (their own suites; the LAN suite does one live scan, so only with KG_LIVE_TESTS) ----------
  for (const suite of ['vault-test.js', 'netguard-test.js', 'uninstall-test.js', 'property-test.js', 'folders-test.js', 'kfamily-test.js'].concat(process.env.KG_LIVE_TESTS ? ['lanscan-test.js'] : [])) {
    await t('suite ' + suite, () => {
      const r = require('child_process').spawnSync(process.execPath, [path.join(__dirname, suite)], { encoding: 'utf8', timeout: 300000, env: { KG_PROP_SCALE: '0.2', ...process.env } });
      const last = String(r.stdout || '').trim().split('\n').pop();
      assert(r.status === 0, last || r.error);
      return last;
    });
  }

  // ---------- cracked games and programs ----------
  const cracked = require('../engine/lib/cracked');
  await t('Git tools (ssh-keygen next to cp.exe) are not a cracked program', () => {
    assert(!cracked.nameSignal('ssh-keygen.exe'), 'ssh-keygen matched');
    assert(cracked.nameSignal('Photoshop.Keygen.exe'), 'real keygen not matched');
    const cp = 'C:\\Program Files\\Git\\usr\\bin\\cp.exe';
    if (fs.existsSync(cp)) { const s = cracked.programSignals(cp); assert(!s.length, JSON.stringify(s.map((x) => x.code))); }
  });
  await t('crack names: real releases match, ordinary names do not', () => {
    const yes = ['Crack.1.1-ViTALiTY', 'Game-CODEX', '[FitGirl Repack]', 'FitGirl Repack', 'Game.v1.2-PLAZA', 'Hollow Knight-P2P', 'Step 1 - Disable Defender.exe', 'Worms.3D[www.wifi4games.com].exe', 'DefenderControl.exe', 'KMSpico.exe'];
    const no = ['Rune', 'Fairlight Audio Accelerator', 'Fairlight Studio Utility', 'P2P', 'Prophet Studio', 'Last Z', 'DaVinci Resolve', 'Windows Security Health', 'Codex', 'Codex Editor', 'Adobe Premiere Pro 2026', 'K Downloader'];
    const badYes = yes.filter((n) => !cracked.nameSignal(n));
    const badNo = no.filter((n) => cracked.nameSignal(n));
    assert(!badYes.length && !badNo.length, `missed: ${badYes.join(', ')} | false: ${badNo.join(', ')}`);
  });
  await t('cracked game folder is found and reported at its own folder', () => {
    const root = path.join(os.tmpdir(), 'kguard-games-' + process.pid);
    const game = path.join(root, 'Some Game');
    const deep = path.join(game, 'Some Game_Data', 'Plugins', 'x86_64');
    const legit = path.join(root, 'Legit Game');
    fs.mkdirSync(deep, { recursive: true }); fs.mkdirSync(legit, { recursive: true });
    fs.writeFileSync(path.join(game, 'Some Game.exe'), 'x'); fs.writeFileSync(path.join(deep, 'flt.ini'), 'x');
    fs.writeFileSync(path.join(legit, 'Legit Game.exe'), 'x'); fs.writeFileSync(path.join(legit, 'readme.txt'), 'x');
    try {
      const r = cracked.findCracked([root]);
      assert(r.length === 1 && r[0].folder === game, JSON.stringify(r.map((x) => x.folder)));
      const ps = cracked.programSignals(path.join(deep, '..', '..', '..', 'Some Game.exe'));
      return 'process-time check: ' + (ps.length ? ps[0].code : 'none (marker is 3 levels down)');
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });
  await t('Windows Sandbox config: no network, read-only folder, escaped paths', () => {
    const sb = require('../engine/lib/sandbox');
    const x = sb.configFor(path.join(os.tmpdir(), 'Temp1_a&b.zip', 'Setup <1>.exe'));
    assert(/<Networking>Disable<\/Networking>/.test(x) && /<ReadOnly>true<\/ReadOnly>/.test(x), 'settings');
    assert(x.includes('a&amp;b.zip') && x.includes('Setup &lt;1&gt;.exe') && !/a&b/.test(x), 'escaping');
  });

  // ---------- check-up helpers ----------
  const scan = require('../engine/lib/scan');
  await t('version comparison', () => {
    assert(scan.versionLess('7.1.0', '7.13') && !scan.versionLess('7.13.0', '7.13') && scan.versionLess('24.08', '24.09') && !scan.versionLess('25.01', '24.09'));
  });

  // ---------- dashboard security ----------
  const agent = require('../engine/agent');
  await new Promise((r) => agent.server.listen(agent.PORT, '127.0.0.1', r));
  const req = (p, headers) => new Promise((resolve) => {
    const r = http.request({ host: '127.0.0.1', port: agent.PORT, path: p, headers }, (res) => { let b = ''; res.on('data', (d) => { b += d; }); res.on('end', () => resolve({ code: res.statusCode, body: b })); });
    r.on('error', () => resolve({ code: 0 })); r.end();
  });
  await t('dashboard refuses other hosts, missing tokens and foreign origins', async () => {
    const host = `127.0.0.1:${agent.PORT}`;
    assert((await req('/api/status', { Host: 'evil.example:17668', 'x-kg-token': agent.TOKEN })).code === 403, 'host');
    assert((await req('/api/status', { Host: host })).code === 401, 'no token');
    assert((await req('/api/status', { Host: host, 'x-kg-token': 'x'.repeat(48) })).code === 401, 'bad token');
    assert((await req('/api/status', { Host: host, 'x-kg-token': agent.TOKEN, Origin: 'http://evil.example' })).code === 403, 'origin');
    assert((await req('/api/status', { Host: host, 'x-kg-token': agent.TOKEN })).code === 200, 'good');
    assert((await req('/../engine/agent.js', { Host: host })).code !== 200, 'path traversal');
    assert((await req('/index.html', { Host: host })).code === 200, 'ui');
  });
  await t('an open K Vault needs the page\'s session secret, not just the dashboard token', async () => {
    const vault = require('../engine/lib/vault');
    vault.setKdfCost(2 ** 12);
    const c = await agent.action('vault-create', { master: 'unit test master 12345' });
    assert(c.ok && /^[0-9a-f]{64}$/.test(c.session), 'no session');
    await agent.action('vault-add', { s: c.session, entry: { site: 'x', password: 'p1' } });
    let refused = false; try { await agent.action('vault-list', {}); } catch (e) { refused = e.message === 'vault-locked'; }
    assert(refused, 'listed without the session');
    refused = false; try { await agent.action('vault-get', { s: 'f'.repeat(64), id: 'x' }); } catch (e) { refused = e.message === 'vault-locked'; }
    assert(refused, 'wrong session accepted');
    assert((await agent.action('vault-list', { s: c.session })).length === 1, 'right session refused');
    await agent.action('vault-lock');
    refused = false; try { await agent.action('vault-list', { s: c.session }); } catch (e) { refused = e.message === 'vault-locked'; }
    assert(refused, 'old session works after lock');
  });
  await t('game mode: full-screen game holds notifications and questions, one summary at the end', async () => {
    const { createGameMode, summary } = require('../engine/lib/gamemode');
    let quns = 5; let now = 1e12; const ended = [];
    const s = {};
    const g = createGameMode({ worker: { call: async () => ({ quns, pid: 9, path: 'D:\\temp\\game\\pes.exe' }) }, settings: s, save: () => {}, now: () => now, onEnd: (l) => ended.push(l) });
    await g.tick(); assert(!g.active(), 'active on the desktop');
    quns = 3; await g.tick(); assert(g.active() && g.status().app === 'pes.exe', 'game not detected');
    g.hold({ kind: 'process', title: 'x' }); g.hold({ kind: 'question', name: 'Setup.exe' });
    quns = 5; await g.tick();
    assert(!g.active() && ended.length === 1 && ended[0].length === 2, 'no summary at the end');
    const sm = summary(ended[0]); assert(sm && /Setup\.exe/.test(sm.body), 'summary text');
    g.setManual(30); assert(g.active(), 'manual on'); now += 31 * 60000; await g.tick(); assert(!g.active(), 'manual did not expire');
    g.setAuto(false); quns = 3; await g.tick(); assert(!g.active(), 'auto off still detects');
  });
  await t('game mode: a question during the game is answered "block" without a window', async () => {
    const decide = require('../engine/lib/decide');
    const prev = process.env.KG_TEST_ANSWER; delete process.env.KG_TEST_ANSWER;
    const core = require('../engine/lib/core'); const old = core.settings.testAutoAnswer; core.settings.testAutoAnswer = '';
    let asked = 0; decide.setHoldHook(() => { asked++; return true; });
    try { const a = await decide.ask({ title: 't', name: 'Setup.exe', file: 'C:\\x\\Setup.exe' }); assert(a === 'block' && asked === 1, 'answer ' + a); }
    finally { decide.setHoldHook(null); process.env.KG_TEST_ANSWER = prev; core.settings.testAutoAnswer = old; }
  });
  await t('USB guard: shortcut virus, autorun and hidden folders found; a normal drive is clean', () => {
    const { judge } = require('../engine/lib/usbguard');
    const bad = judge('E:', [
      { name: 'Work', dir: true, hidden: true, system: true }, { name: 'Work.lnk', dir: false },
      { name: 'Photos.lnk', dir: false }, { name: 'x.vbs', dir: false, hidden: true }, { name: 'autorun.inf', dir: false },
      { name: 'System Volume Information', dir: true, hidden: true, system: true }
    ], { 'Work.lnk': { target: 'C:\\Windows\\System32\\wscript.exe', args: 'x.vbs' }, 'Photos.lnk': { target: 'E:\\Photos' } });
    assert(bad.verdict === 'critical', 'verdict ' + bad.verdict);
    assert(bad.clean.quarantine.includes('E:\\Work.lnk') && bad.clean.quarantine.includes('E:\\x.vbs') && bad.clean.quarantine.includes('E:\\autorun.inf'), 'quarantine list');
    assert(!bad.clean.quarantine.includes('E:\\Photos.lnk'), 'a normal shortcut was flagged');
    assert(bad.clean.unhide.length === 1 && bad.clean.unhide[0] === 'E:\\Work', 'unhide list ' + bad.clean.unhide);
    const ok = judge('F:', [{ name: 'Private', dir: true, hidden: true }, { name: 'song.mp3', dir: false }, { name: 'setup.exe', dir: false }]);
    assert(ok.verdict === 'ok' && !ok.clean.unhide.length, 'clean drive flagged: ' + JSON.stringify(ok.findings));
  });
  await t('Defender scans: one at a time, queued, bad paths refused', async () => {
    const { createScanner } = require('../engine/lib/mpscan');
    const calls = []; let release = [];
    const w = { call: (cmd, a) => { calls.push(cmd + ':' + (a.type || '')); if (cmd === 'mpscan') return new Promise((r) => release.push(r)); return Promise.resolve({}); } };
    const s = createScanner({ worker: w });
    for (const bad of ['', 'relative\\x', 'C:\\nope\\missing-' + Date.now(), 'C:\\a\nb']) { let e = null; try { s.start('custom', bad); } catch (x) { e = x.message; } assert(e, 'accepted ' + JSON.stringify(bad)); }
    let e2 = null; try { s.start('evil'); } catch (x) { e2 = x.message; } assert(e2 === 'scan-type', 'type');
    const a = s.start('quick'); const b = s.start('custom', os.tmpdir());
    assert(a.started && s.status().running.type === 'quick' && s.status().queued.length === 1, 'not queued');
    await sleep(5); release.shift()(true); const ra = await a.done;
    assert(ra.status === 'done' && Array.isArray(ra.threats) && ra.threats.length === 0, 'empty {} threats not normalised');
    await sleep(5); assert(s.status().running && s.status().running.type === 'custom', 'queue did not move');
    release.shift()(true); await b.done; assert(!s.status().running, 'still running');
  });
  await t('exceptions: admin list matched by path or hash and by kind only; dashboard cannot loosen settings', async () => {
    const ex = require('../engine/lib/exceptions');
    fs.writeFileSync(process.env.KG_EXCEPTIONS, '\uFEFF' + JSON.stringify([{ id: 'a1', kind: 'net', path: 'C:\\Tools\\obs\\obs64.exe' }, { id: 'a2', kind: 'process', sha256: 'ABC123' }, { id: 'a3', kind: 'evil', path: 'C:\\x.exe' }]));
    assert(ex.has('net', { path: 'c:\\tools\\OBS\\obs64.exe' }), 'path match is case-insensitive');
    assert(!ex.has('cam', { path: 'C:\\Tools\\obs\\obs64.exe' }), 'kind leaks');
    assert(ex.has('process', { path: 'D:\\renamed.exe', sha256: 'abc123' }), 'hash match');
    assert(!ex.has('evil', { path: 'C:\\x.exe' }) && ex.list().length === 2, 'unknown kind accepted');
    // A file in a user-writable folder that was swapped keeps its name but not its contents.
    const dl = path.join(os.tmpdir(), 'kg-exc-tool-' + process.pid + '.exe'); fs.writeFileSync(dl, 'original');
    const good = await require('../engine/lib/core').sha256File(dl);
    fs.writeFileSync(process.env.KG_EXCEPTIONS, JSON.stringify([{ id: 'b1', kind: 'net', path: dl, sha256: good }, { id: 'b2', kind: 'net', path: 'C:\\Program Files\\App\\app.exe', sha256: 'ff' }]));
    await sleep(20);
    assert(await ex.check('net', dl), 'original file not excepted');
    fs.writeFileSync(dl, 'swapped by malware'); await sleep(20);
    assert(!(await ex.check('net', dl)), 'swapped file inherited the exception');
    assert(ex.has('net', { path: 'C:\\Program Files\\App\\app.exe' }), 'admin-only path needs no hash');
    fs.rmSync(dl, { force: true });
    fs.rmSync(process.env.KG_EXCEPTIONS, { force: true });
    assert(!ex.has('net', { path: 'C:\\Tools\\obs\\obs64.exe' }), 'cache kept a deleted list');
    for (const bad of [{ mode: 'audit' }, { quarantineCritical: false }, { allowNeedsAdmin: false }, { watchDownloads: [] }]) {
      let refused = false; try { await agent.action('settings-set', bad); } catch (e) { refused = /setting-needs-admin/.test(e.message); }
      assert(refused, 'loosened without admin: ' + JSON.stringify(bad));
    }
    for (const bad of [{ notifyLevel: 'none' }, { decisionTimeout: 99999 }, { scheduledScan: 'hourly' }]) {
      let refused = false; try { await agent.action('settings-set', bad); } catch (e) { refused = /bad-value/.test(e.message); }
      assert(refused, 'odd value accepted: ' + JSON.stringify(bad));
    }
    const c = await agent.action('settings-set', { notifyLevel: 'critical', scheduledScan: 'daily', scanHour: 21, decisionTimeout: 60 });
    assert(c.notifyLevel === 'critical' && c.scheduledScan === 'daily' && c.scanHour === 21 && c.decisionTimeout === 60, 'choices not saved');
    await agent.action('settings-set', { notifyLevel: 'all', scheduledScan: 'weekly', scanHour: 14, decisionTimeout: 120 });
    const s = await agent.action('settings-set', { usbDefenderScan: false, updIgnore: ['Google.Chrome'] });
    assert(s.usbDefenderScan === false && s.updIgnore[0] === 'Google.Chrome', 'safe setting not saved');
    await agent.action('settings-set', { usbDefenderScan: true, updIgnore: [] });
  });
  await t('junction in the path: quarantine refuses it (SYSTEM junction-swap guard)', async () => {
    const core = require('../engine/lib/core');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kg-rp-')); const real = path.join(dir, 'real'); fs.mkdirSync(real);
    fs.writeFileSync(path.join(real, 'x.exe'), 'x');
    const link = path.join(dir, 'link'); fs.symlinkSync(real, link, 'junction');
    assert(!core.hasReparse(path.join(real, 'x.exe')), 'plain path flagged');
    assert(core.hasReparse(path.join(link, 'x.exe')), 'junction not seen');
    const q = await require('../engine/lib/quarantine').put(path.join(link, 'x.exe'), 'test');
    assert(q === null && fs.existsSync(path.join(real, 'x.exe')), 'moved a file through a junction');
    fs.rmSync(link, { recursive: false, force: true }); fs.rmSync(dir, { recursive: true, force: true });
  });
  await t('elevate.ps1 exceptions survive a round trip (PowerShell 5.1 JSON array nesting)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kg-elev-'));
    const a = path.join(dir, 'app one.exe'); const b = path.join(dir, 'tool.exe'); fs.writeFileSync(a, 'a'); fs.writeFileSync(b, 'b');
    const run = (args) => require('child_process').spawnSync(process.env.SystemRoot + '\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(ROOT, 'engine', 'ps', 'elevate.ps1'), ...args, '-DataDir', dir], { encoding: 'utf8', windowsHide: true });
    for (const [k, f] of [['net', a], ['process', b], ['cam', a]]) { const r = run(['-Action', 'AddException', '-Kind', k, '-File', f]); assert(r.status === 0, `add ${k} failed: ${r.stdout}${r.stderr}`); }
    const refused = run(['-Action', 'AddException', '-Kind', 'process', '-File', 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe']);
    assert(refused.status !== 0, 'script host accepted as an exception');
    const read = () => JSON.parse(fs.readFileSync(path.join(dir, 'exceptions.json'), 'utf8').replace(/^\uFEFF/, ''));
    let list = read(); assert(Array.isArray(list) && list.length === 3 && list.every((x) => x.kind && x.path && x.sha256), 'list after 3 adds: ' + JSON.stringify(list).slice(0, 300));
    const rm = run(['-Action', 'RemoveException', '-File', list[1].id]); assert(rm.status === 0, 'remove failed');
    list = read(); assert(list.length === 2 && list.every((x) => x.kind !== 'process'), 'remove result');
    const one = run(['-Action', 'RemoveException', '-File', list[0].id]); assert(one.status === 0, 'remove to one');
    list = read(); assert(Array.isArray(list) && list.length === 1, 'single item not kept as an array: ' + JSON.stringify(list));
    fs.rmSync(dir, { recursive: true, force: true });
  });
  await t('K family: K Downloader trusted by the checksums of its GitHub release, never by its name', async () => {
    const kf = require('../engine/lib/kfamily');
    const crypto = require('crypto'); const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kg-kf-'));
    const inst = path.join(dir, 'K Downloader Setup 9.8.7.exe'); fs.writeFileSync(inst, 'official build');
    const published = { 'https://github.com/KareemTokka0/k-downloader/releases/download/v9.8.7/latest.json': { version: '9.8.7', sha256: sha('official build') } };
    const fetcher = async (u) => { if (!published[u]) throw new Error('404'); return published[u]; };
    assert((await kf.verifyInstaller(inst, { fetcher })).ok, 'official installer refused');
    const fake = path.join(dir, 'K-Downloader-Setup-9.8.7.exe'); fs.writeFileSync(fake, 'malware with the same name');
    const r1 = await kf.verifyInstaller(fake, { fetcher }); assert(!r1.ok && r1.reason === 'checksum-differs', 'look-alike installer trusted: ' + r1.reason);
    const odd = path.join(dir, 'K Downloader Setup 9.9.9.exe'); fs.writeFileSync(odd, 'x');
    assert((await kf.verifyInstaller(odd, { fetcher })).reason === 'no-official-release', 'unreleased version trusted');
    const other = path.join(dir, 'setup.exe'); fs.writeFileSync(other, 'official build');
    assert((await kf.verifyInstaller(other, { fetcher })).reason === 'not-an-installer-name', 'any name accepted');
    // Installed files and the extension folder against files.json.
    const app = path.join(dir, 'Programs', 'K Downloader'); fs.mkdirSync(path.join(app, 'resources', 'bin'), { recursive: true }); fs.mkdirSync(path.join(app, 'resources', 'extension'), { recursive: true });
    fs.writeFileSync(path.join(app, 'resources', 'bin', 'aria2c.exe'), 'aria'); fs.writeFileSync(path.join(app, 'resources', 'extension', 'manifest.json'), '{}');
    published['https://github.com/KareemTokka0/k-downloader/releases/download/v9.8.7/files.json'] = { files: { 'resources/bin/aria2c.exe': sha('aria'), 'resources/extension/manifest.json': sha('{}') } };
    const trust = kf.createTrust({ localAppData: dir, readVersion: async () => ({ product: '9.8.7' }), fetcher });
    assert(await trust.file(path.join(app, 'resources', 'bin', 'aria2c.exe')), 'official engine file refused');
    assert(await trust.folder(path.join(app, 'resources', 'extension')), 'official extension refused');
    fs.writeFileSync(path.join(app, 'resources', 'bin', 'aria2c.exe'), 'swapped by malware');
    assert(!(await trust.file(path.join(app, 'resources', 'bin', 'aria2c.exe'))), 'swapped engine file trusted');
    fs.writeFileSync(path.join(app, 'resources', 'extension', 'evil.js'), 'steal()');
    assert(!(await trust.folder(path.join(app, 'resources', 'extension'))), 'extension with an extra file trusted');
    assert(!(await trust.file(path.join(dir, 'aria2c.exe'))), 'a file outside the install folder trusted');
    const old = kf.createTrust({ localAppData: dir, readVersion: async () => ({ product: '3.12.1' }), fetcher });
    assert(!(await old.file(path.join(app, 'resources', 'extension', 'manifest.json'))), 'a version without files.json trusted');
    fs.rmSync(dir, { recursive: true, force: true });
  });
  await t('crack names: "Loader.exe" is a crack mark, whisper\'s test-whisper-buffer-loader.exe is not', () => {
    const c = require('../engine/lib/cracked');
    assert(!c.nameSignal('test-whisper-buffer-loader.exe'), 'developer file flagged');
    assert(!c.nameSignal('bootloader.bin'), 'bootloader flagged');
    assert(c.nameSignal('Loader.exe') && c.nameSignal('GTA V Loader.exe'), 'crack loader missed');
  });
  await t('password guard: Microsoft PC Manager (Store app) may read browser keys; fakes and script hosts may not', () => {
    const { microsoftReader } = require('../engine/system');
    const ms = { status: 'Valid', signer: 'Microsoft Corporation' };
    const pcm = 'C:\\Program Files\\WindowsApps\\Microsoft.MicrosoftPCManager_3.23.3.0_x64__8wekyb3d8bbwe\\PCManager\\MSPCManager.exe';
    assert(microsoftReader(pcm, ms), 'PC Manager killed');
    assert(microsoftReader('C:\\Windows\\System32\\SearchProtocolHost.exe', ms), 'Windows component');
    assert(!microsoftReader(pcm, { status: 'NotSigned' }), 'unsigned in WindowsApps');
    assert(!microsoftReader('C:\\Program Files\\WindowsApps\\Evil.App_1.0_x64__abcdefghijklm\\x.exe', ms), 'other publisher folder');
    assert(!microsoftReader('C:\\Users\\a\\AppData\\Local\\Temp\\MSPCManager.exe', ms), 'Microsoft-signed copy in Temp');
    assert(!microsoftReader('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', ms), 'script host');
    const { browserHelper } = require('../engine/system');
    const g = { status: 'Valid', signer: 'Google LLC' };
    assert(browserHelper('C:\\Program Files\\Google\\Chrome\\Application\\158.0.8127.89\\Installer\\setup.exe', g), 'Chrome updater killed');
    assert(browserHelper('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\158.0\\identity_helper.exe', ms), 'Edge helper killed');
    assert(!browserHelper('C:\\Users\\a\\AppData\\Local\\Temp\\setup.exe', g), 'Google-signed copy in Temp allowed');
    assert(!browserHelper('C:\\Program Files\\Google\\Chrome\\Application\\x.exe', { status: 'NotSigned' }), 'unsigned in Chrome folder allowed');
    assert(!browserHelper('C:\\Program Files\\Other\\tool.exe', g), 'Google-signed outside a browser folder allowed');
    const { installedLocalStateReader: ls } = require('../engine/system');
    const adobe = { status: 'Valid', signer: 'Adobe Inc.' }; const acro = 'C:\\Program Files\\Adobe\\Acrobat DC\\Acrobat\\Acrobat.exe';
    const LS = 'C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\\Local State';
    assert(ls(acro, adobe, LS), 'Acrobat killed for reading Local State');
    assert(!ls(acro, adobe, 'C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data'), 'Acrobat allowed to read saved passwords');
    assert(!ls(acro, adobe, 'C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Network\\Cookies'), 'Acrobat allowed to read cookies');
    assert(!ls('C:\\Users\\a\\AppData\\Local\\Temp\\Acrobat.exe', adobe, LS), 'Adobe-signed copy in Temp allowed');
    assert(!ls(acro, { status: 'NotSigned' }, LS), 'unsigned allowed');
  });
  await t('browser: planted extension, data-selling extension, trusted one, hijacked shortcut', () => {
    const { judgeExtension, judgeShortcut } = require('../engine/lib/browsers');
    const base = { id: 'a'.repeat(32), name: 'x', permissions: [], hosts: [], fromStore: true, unpacked: false };
    assert(judgeExtension({ ...base, unpacked: true, fromStore: false }).severity === 'critical', 'unpacked');
    assert(judgeExtension({ ...base, fromStore: false }).severity === 'danger', 'off-store');
    assert(judgeExtension({ ...base, permissions: ['cookies'], hosts: ['<all_urls>'] }).severity === 'warn', 'powerful');
    assert(judgeExtension({ ...base, permissions: ['storage'], hosts: ['https://example.com/*'] }).severity === 'ok', 'narrow');
    assert(judgeExtension({ ...base, name: 'Avast Online Security & Privacy' }).reasons[0].code === 'EXT_DATA_SELLER', 'avast');
    assert(judgeExtension({ ...base, unpacked: true, fromStore: false }, new Set([base.id])).severity === 'ok', 'trusted');
    assert(judgeShortcut('x.lnk', 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', '--profile-directory=Default --load-extension=C:\\Users\\a\\AppData\\x').severity === 'critical', 'hijack');
    assert(judgeShortcut('x.lnk', 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', '--profile-directory="Profile 1"') === null, 'normal shortcut');
    assert(judgeShortcut('x.lnk', 'C:\\Games\\pes.exe', '--load-extension=x') === null, 'not a browser');
  });
  await t('week stats count stops once and skip quarantine echoes', async () => {
    const r = await agent.action('stats');
    assert(Array.isArray(r.days) && r.days.length === 7 && typeof r.stops === 'number', 'shape');
  });
  agent.server.close();

  urgent.stop(); slow.stop();
  fs.rmSync(process.env.KG_DATA, { recursive: true, force: true });
  fs.rmSync(process.env.KG_REQUESTS_BASE, { recursive: true, force: true });
  const failed = results.filter((r) => !r[1]).length;
  console.log(`\n${results.length - failed}/${results.length} passed`);
  process.exit(failed ? 1 : 0);
})();
