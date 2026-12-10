'use strict';
// Net guard unit test with a FAKE worker and a FAKE firewall: no real network, firewall rules or kills.
// bin\node.exe tests\netguard-test.js
const path = require('path');
const os = require('os');
const fs = require('fs');
process.env.KG_DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'kguard-netguard-'));

const { createNetGuard, normIp, isPublic, SEEN_FILE } = require('../engine/lib/netguard');
const { createFirewall, isProtectedPath, psQuote } = require('../engine/lib/firewall');

const results = [];
const t = async (name, fn) => {
  try { const r = await fn(); results.push(true); console.log('PASS ', name, r ? '- ' + r : ''); }
  catch (e) { results.push(false); console.log('FAIL ', name, '-', e && e.message); }
};
const assert = (c, m) => { if (!c) throw new Error(m || 'assertion failed'); };

const U = 'C:\\Users\\kareem';
const P = {
  stealer: U + '\\AppData\\Local\\Temp\\upd4471.exe',
  telegram: U + '\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe',
  chrome: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  rat: U + '\\AppData\\Roaming\\SysHelper\\svc.exe',
  signed: U + '\\AppData\\Roaming\\Zoom\\bin\\Zoom.exe',
  winps: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  wintemp: 'C:\\Windows\\Temp\\drop.exe',
  game: U + '\\Downloads\\Game\\game.exe'
};
const SIGS = {
  [P.stealer]: { status: 'NotSigned' },
  [P.telegram]: { status: 'Valid', signer: 'Telegram FZ-LLC' },
  [P.chrome]: { status: 'Valid', signer: 'Google LLC' },
  [P.rat]: { status: 'NotSigned' },
  [P.signed]: { status: 'Valid', signer: 'Zoom Video Communications, Inc.' },
  [P.winps]: { status: 'Valid', signer: 'Microsoft Windows' },
  [P.wintemp]: { status: 'NotSigned' },
  [P.game]: { status: 'NotSigned' }
};
// A normal-looking DNS cache: plenty of named addresses, so the raw-IP rule is healthy.
const BASE_DNS = [
  { name: 'api.telegram.org', data: '149.154.167.220' },
  { name: 'discord.com', data: '162.159.137.232' },
  { name: 'gateway.discord.gg', data: '162.159.135.233' },
  { name: 'www.google.com', data: '142.250.200.4' },
  { name: 'github.com', data: '140.82.121.4' },
  { name: 'zoom.us', data: '170.114.52.2' },
  { name: 'www.youtube.com', data: '2a00:1450:4006:80b::200e' },
  { name: 'cdn.example.net', data: 'cdn.example.akamai.net' } // CNAME row: ignored
];

function fakeWorker() {
  const w = { conns: [], dns: BASE_DNS.slice(), procs: {}, calls: [], killed: [] };
  w.call = async (cmd, args) => {
    w.calls.push(cmd);
    if (cmd === 'netconns') return w.conns.slice();
    if (cmd === 'dnscache') return w.dns.slice();
    if (cmd === 'proc') { const p = w.procs[args.pid]; return p ? { pid: args.pid, path: p, name: path.win32.basename(p) } : null; }
    if (cmd === 'sig') return SIGS[args.path] || { status: 'NotSigned' };
    if (cmd === 'kill') { w.killed.push(args.pid); return [args.pid]; }
    throw new Error('unexpected worker call ' + cmd);
  };
  w.count = (cmd) => w.calls.filter((c) => c === cmd).length;
  return w;
}
function fakeFirewall() {
  const fw = { blocked: [], refused: [] };
  fw.blockProgram = async (p, reason) => { const why = isProtectedPath(p); if (why) { fw.refused.push(p); return { ok: false, refused: why }; } fw.blocked.push(p); return { ok: true, reason }; };
  fw.unblockProgram = async (p) => { fw.blocked = fw.blocked.filter((x) => x !== p); return { ok: true }; };
  fw.listBlocked = async () => fw.blocked.map((program) => ({ program }));
  return fw;
}
function setup(opts = {}) {
  let now = 1e12;
  const w = fakeWorker(); const fw = fakeFirewall(); const logs = [];
  const g = createNetGuard({ worker: w, firewall: fw, log: (type, severity, data) => logs.push({ type, severity, ...data }), now: () => now, options: Object.assign({ warmupMs: 0, confirmMs: 5000 }, opts) });
  return { g, w, fw, logs, advance: (ms) => { now += ms; } };
}
const conn = (w, pid, p, remote, port = 443) => { w.procs[pid] = p; w.conns.push({ pid, remote, port }); };

(async () => {
  await t('addresses: private, LAN, loopback, link-local, multicast and IPv6 forms', () => {
    for (const ip of ['10.0.0.5', '192.168.1.10', '172.20.1.1', '127.0.0.1', '169.254.3.3', '224.0.0.251', '100.64.1.1', '::1', 'fe80::1', 'fd00::5', 'ff02::fb', '0.0.0.0']) assert(!isPublic(normIp(ip)), ip + ' should be private');
    for (const ip of ['8.8.8.8', '149.154.167.220', '2a00:1450:4006:80b::200e']) assert(isPublic(normIp(ip)), ip + ' should be public');
    assert(normIp('::ffff:192.168.1.1') === '192.168.1.1', 'mapped v4');
    assert(normIp('2A00:1450:4006:80B:0:0:0:200E') === normIp('2a00:1450:4006:80b::200e'), 'v6 canonical');
  });

  await t('telegram bot API from an unsigned Temp exe -> kill + block', async () => {
    const s = setup(); conn(s.w, 4471, P.stealer, '149.154.167.220');
    await s.g.tick();
    assert(s.w.killed.includes(4471), 'not killed');
    assert(s.fw.blocked.includes(P.stealer), 'not blocked');
    const ev = s.logs.find((l) => l.type === 'network');
    assert(ev && ev.severity === 'critical' && ev.reasons[0].code === 'EXFIL_DOMAIN' && /تليجرام/.test(ev.reasons[0].ar), 'bad event');
    return ev.host;
  });

  await t('telegram from the signed Telegram.exe -> allowed', async () => {
    const s = setup(); conn(s.w, 50, P.telegram, '149.154.167.220');
    await s.g.tick();
    assert(!s.w.killed.length && !s.fw.blocked.length && !s.logs.some((l) => l.type === 'network'), 'acted on Telegram');
  });

  await t('chrome to discord -> allowed', async () => {
    const s = setup(); conn(s.w, 60, P.chrome, '162.159.137.232');
    await s.g.tick();
    assert(!s.w.killed.length && !s.logs.some((l) => l.type === 'network'), 'acted on Chrome');
  });

  await t('discord from an unsigned AppData exe -> kill + block', async () => {
    const s = setup(); conn(s.w, 61, P.rat, '162.159.135.233');
    await s.g.tick();
    assert(s.w.killed.includes(61) && s.fw.blocked.includes(P.rat), 'not stopped');
  });

  await t('shared CDN address (discord.com + another site) -> not treated as Discord', async () => {
    const s = setup(); s.w.dns.push({ name: 'some-shop.com', data: '162.159.137.232' });
    conn(s.w, 62, P.stealer, '162.159.137.232');
    await s.g.tick();
    assert(!s.w.killed.length, 'killed on a shared address');
  });

  await t('unsigned AppData exe to a raw public IP -> block after confirmation', async () => {
    const s = setup(); conn(s.w, 70, P.rat, '45.137.21.9', 4449);
    await s.g.tick();
    assert(!s.fw.blocked.length, 'blocked on first sight (no confirmation)');
    s.advance(6000); await s.g.tick();
    assert(s.fw.blocked.includes(P.rat), 'not blocked');
    assert(!s.w.killed.length, 'raw-IP rule must not kill');
    const ev = s.logs.find((l) => l.type === 'network');
    assert(ev && ev.severity === 'danger' && ev.reasons[0].code === 'UNSIGNED_USERDIR_RAWIP', 'bad event');
  });

  await t('same program to a LAN IP -> ignored (no lookups at all)', async () => {
    const s = setup(); conn(s.w, 71, P.rat, '192.168.1.50', 4449); conn(s.w, 71, P.rat, 'fe80::1234', 4449);
    await s.g.tick(); s.advance(6000); await s.g.tick();
    assert(!s.fw.blocked.length && !s.logs.some((l) => l.type === 'network'), 'acted on LAN');
    assert(s.w.count('proc') === 0 && s.w.count('sig') === 0, 'looked up a LAN-only process');
  });

  await t('signed program to a raw IP -> allowed', async () => {
    const s = setup(); conn(s.w, 72, P.signed, '45.137.21.9', 8801);
    await s.g.tick(); s.advance(6000); await s.g.tick();
    assert(!s.fw.blocked.length && !s.logs.some((l) => l.type === 'network'), 'acted on a signed program');
  });

  await t('P2P-like program (many raw IPs) -> allowed', async () => {
    const s = setup();
    for (let i = 1; i <= 8; i++) conn(s.w, 73, P.game, '45.10.20.' + i, 27015);
    await s.g.tick(); s.advance(6000); await s.g.tick();
    assert(!s.fw.blocked.length, 'blocked a P2P program');
  });

  await t('raw-IP rule paused when the DNS cache is empty', async () => {
    const s = setup(); s.w.dns = [];
    conn(s.w, 74, P.rat, '45.137.21.9', 4449);
    await s.g.tick(); s.advance(6000); await s.g.tick(); s.advance(6000); await s.g.tick();
    assert(!s.fw.blocked.length, 'blocked without a usable DNS cache');
    assert(!s.g.stats().dnsHealthy, 'health flag');
  });

  await t('DNS health ignores connections that predate the guard and DoH servers', async () => {
    // Right after install the cache was cleared: a dozen long-lived connections have no name. That is not a broken cache.
    const s = setup();
    for (let i = 1; i <= 12; i++) conn(s.w, 300 + i, P.signed, '35.190.46.' + i);
    conn(s.w, 399, P.signed, '9.9.9.9');
    await s.g.tick(); s.advance(4000); await s.g.tick();
    assert(s.g.stats().dnsHealthy, 'old connections made the cache look broken');
    // New connections that also have no name do mean the cache is unusable.
    for (let i = 1; i <= 6; i++) conn(s.w, 400 + i, P.signed, '52.10.20.' + i);
    s.advance(4000); await s.g.tick();
    assert(!s.g.stats().dnsHealthy, 'new nameless traffic should pause the raw-IP rule');
  });

  await t('connections already open during warm-up are not judged as raw-IP C2', async () => {
    const s = setup({ warmupMs: 60000 }); conn(s.w, 75, P.rat, '45.137.21.9', 4449);
    await s.g.tick(); s.advance(6000); await s.g.tick(); s.advance(70000); await s.g.tick();
    assert(!s.fw.blocked.length, 'blocked a pre-existing connection');
  });

  await t('decisions are made once per pair; at most one proc/sig call per pid/path', async () => {
    const s = setup(); conn(s.w, 80, P.signed, '170.114.52.2'); conn(s.w, 80, P.signed, '140.82.121.4');
    for (let i = 0; i < 5; i++) { await s.g.tick(); s.advance(3000); }
    assert(s.w.count('proc') === 1, 'proc calls ' + s.w.count('proc'));
    assert(s.w.count('sig') === 1, 'sig calls ' + s.w.count('sig'));
    const s2 = setup(); conn(s2.w, 81, P.stealer, '149.154.167.220');
    await s2.g.tick(); s2.w.procs[82] = P.stealer; s2.w.conns = [{ pid: 82, remote: '149.154.167.220', port: 443 }];
    await s2.g.tick(); await s2.g.tick();
    assert(s2.logs.filter((l) => l.type === 'network').length === 1, 'alerted twice for the same pair');
    return 'stats ' + JSON.stringify({ decided: s.g.stats().decided, lastTickMs: s.g.stats().lastTickMs });
  });

  await t('work per tick is capped', async () => {
    const s = setup({ maxProcPerTick: 3 });
    for (let i = 0; i < 10; i++) conn(s.w, 100 + i, U + '\\AppData\\Roaming\\x' + i + '.exe', '170.114.52.' + (10 + i));
    await s.g.tick();
    assert(s.w.count('proc') === 3, 'proc calls ' + s.w.count('proc'));
  });

  await t('Windows paths: powershell exfil is killed but never firewalled; C:\\Windows\\Temp never blocked', async () => {
    const s = setup(); conn(s.w, 90, P.winps, '149.154.167.220'); conn(s.w, 91, P.wintemp, '45.137.21.9', 4449);
    await s.g.tick(); s.advance(6000); await s.g.tick();
    assert(s.w.killed.includes(90), 'powershell not killed');
    assert(!s.fw.blocked.some((p) => /^c:\\windows\\/i.test(p)), 'blocked a Windows path');
    assert(!s.fw.refused.length, 'netguard even asked to block a Windows path');
    for (const p of ['C:\\Windows\\System32\\svchost.exe', 'c:\\windows\\temp\\x.exe', 'C:\\Program Files\\K Guard\\bin\\node.exe', path.join(__dirname, '..', 'bin', 'node.exe'), P.chrome]) assert(isProtectedPath(p), 'not protected: ' + p);
    assert(!isProtectedPath(P.stealer), 'stealer path protected');
  });

  await t('real firewall module: refuses protected paths without running anything, quotes safely', async () => {
    const ran = [];
    const fw = createFirewall({ run: async (action, params) => { ran.push({ action, params }); return { err: null, stdout: 'added', stderr: '' }; } });
    const r = await fw.blockProgram('C:\\Windows\\System32\\rundll32.exe', 'x');
    assert(r.refused === 'windows' && ran.length === 0, 'ran for a Windows path');
    const evil = U + "\\AppData\\Roaming\\it's here\\a.exe";
    const r2 = await fw.blockProgram(evil, "reason with ' quote");
    assert(r2.ok && ran.length === 1, 'block not run');
    assert(ran[0].action === 'Block' && ran[0].params.Program === evil && ran[0].params.Group === 'K Guard' && ran[0].params.Description === "reason with ' quote", 'bad call');
    const src = fs.readFileSync(path.join(__dirname, '..', 'engine', 'lib', 'firewall.js'), 'utf8');
    assert(!/EncodedCommand',/.test(src), 'firewall.js still builds -EncodedCommand');
    assert(psQuote("a'b") === "'a''b'", 'psQuote');
  });

  await t('seen file written and bounded', async () => {
    const s = setup({ maxSeen: 5, maxProcPerTick: 50 });
    for (let i = 0; i < 12; i++) conn(s.w, 200 + i, U + '\\AppData\\Local\\Programs\\app' + i + '\\app.exe', '170.114.52.' + (30 + i));
    await s.g.tick(); s.g.flush();
    const data = JSON.parse(fs.readFileSync(SEEN_FILE, 'utf8'));
    const n = Object.keys(data.programs).length;
    assert(n === 5, 'programs ' + n);
    const one = Object.values(data.programs)[0];
    assert(one.first && one.names.length, 'entry shape');
    return n + ' programs kept';
  });

  const failed = results.filter((x) => !x).length;
  console.log(`\n${results.length - failed} passed, ${failed} failed`);
  try { fs.rmSync(process.env.KG_DATA, { recursive: true, force: true }); } catch { }
  process.exit(failed ? 1 : 0);
})();
