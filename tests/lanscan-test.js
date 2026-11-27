'use strict';
// Network check-up tests. bin\node.exe tests\lanscan-test.js
// Unit tests on fixtures, then ONE live read-only run (reads Windows network data, pings the local /24 once,
// one HEAD to the router on 80 and 443, one SSDP search). Writes only to %TEMP%.
const path = require('path');
const os = require('os');
const fs = require('fs');
process.env.KG_DATA = path.join(os.tmpdir(), 'kguard-lanscan-' + process.pid);

const L = require('../engine/lib/lanscan');
const results = [];
const t = async (name, fn) => {
  try { const r = await fn(); results.push(true); console.log('PASS ', name, r ? '— ' + r : ''); }
  catch (e) { results.push(false); console.log('FAIL ', name, '—', e && e.message); }
};
const assert = (c, m) => { if (!c) throw new Error(m || 'assertion failed'); };
const eq = (a, b, m) => assert(a === b, `${m || ''} expected ${JSON.stringify(b)} got ${JSON.stringify(a)}`);
const ids = (f) => f.map((x) => x.id);

const IFACE_WPA2 = `
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : TP-Link Wireless USB Adapter
    Physical address       : 5c:62:8b:9d:68:b5
    State                  : connected
    SSID                   : HomeNet
    AP BSSID               : c2:d7:14:63:bc:21
    Band                   : 2.4 GHz
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Profile                : HomeNet
`;
const iface = (auth, cipher) => IFACE_WPA2.replace('WPA2-Personal', auth).replace('CCMP', cipher);
const PROFILE_WPA2 = `
Profile HomeNet on interface Wi-Fi:
=======================================================================
Security settings
-----------------
    Authentication         : WPA2-Personal
    Cipher                 : GCMP
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Security key           : Present
`;

(async () => {
  await t('MAC normalising and OUI lookup', () => {
    eq(L.normMac('5C-62-8B-9D-68-B5'), '5C:62:8B:9D:68:B5');
    eq(L.normMac('garbage'), '');
    eq(L.vendorOf('5c:62:8b:9d:68:b5'), 'TP-Link');
    eq(L.vendorOf('B8-27-EB-01-02-03'), 'Raspberry Pi');
    eq(L.vendorOf('00-E0-FC-11-22-33'), 'Huawei');
    eq(L.vendorOf('24:0A:C4:00:00:01'), 'Espressif (جهاز ذكي IoT)');
    eq(L.vendorOf('00:26:73:F2:33:98'), null, 'unknown vendor');
  });

  await t('random (locally administered) MAC detection', () => {
    assert(L.isRandomMac('DA:A1:19:00:00:01'), 'DA is local');
    assert(L.isRandomMac('C2-D7-14-63-BC-1F'), 'C2 is local');
    assert(!L.isRandomMac('5C:62:8B:9D:68:B5'), '5C is global');
    eq(L.vendorOf('DA:A1:19:00:00:01'), L.RANDOM_LABEL);
  });

  await t('scan range never wider than /24', () => {
    const r = L.scanRange('10.0.5.20', 16);
    eq(r.network, '10.0.5.0'); eq(r.prefix, 24);
    const ips = L.sweepList(r, new Set(['10.0.5.20']));
    eq(ips.length, 253); eq(ips[0], '10.0.5.1'); eq(ips[ips.length - 1], '10.0.5.254');
    const small = L.scanRange('192.168.1.10', 28);
    eq(small.network, '192.168.1.0'); eq(L.sweepList(small, new Set()).length, 14);
    assert(!r.contains('10.0.6.1') && r.contains('10.0.5.99'));
    const script = L.SWEEP(8, ['10.0.5.1', "x'; Remove-Item C:\\ ;'"]);
    assert(script.includes("'10.0.5.1'") && !script.includes('Remove-Item'), 'sweep script only holds dotted numbers');
  });

  await t('neighbour parsing', () => {
    const rows = [
      { IPAddress: '255.255.255.255', LinkLayerAddress: 'FF-FF-FF-FF-FF-FF', State: 6 },
      { IPAddress: '239.255.255.250', LinkLayerAddress: '01-00-5E-7F-FF-FA', State: 'Permanent' },
      { IPAddress: '192.168.1.198', LinkLayerAddress: '00-00-00-00-00-00', State: 0 },
      { IPAddress: '192.168.1.185', LinkLayerAddress: '00-26-73-F2-33-98', State: 4 },
      { IPAddress: '192.168.1.1', LinkLayerAddress: 'C2-D7-14-63-BC-1F', State: 'Reachable' },
      { IPAddress: '192.168.1.255', LinkLayerAddress: 'FF-FF-FF-FF-FF-FF', State: 'Permanent' },
      { IPAddress: '192.168.8.5', LinkLayerAddress: '00-26-73-F2-33-99', State: 'Reachable' }
    ];
    const n = L.parseNeighbors(rows, L.scanRange('192.168.1.50', 24));
    eq(n.length, 2, 'count');
    eq(n.find((d) => d.ip === '192.168.1.185').state, 'Stale');
    assert(n.some((d) => d.ip === '192.168.1.1' && d.mac === 'C2:D7:14:63:BC:1F'));
  });

  await t('netsh wlan parsing: WPA2, WPA3, Open, WEP, WPA/TKIP', () => {
    const i = L.parseWlanInterfaces(IFACE_WPA2)[0];
    eq(i.ssid, 'HomeNet'); eq(i.profile, 'HomeNet'); eq(i.auth, 'WPA2-Personal'); eq(i.state, 'connected');
    const p = L.parseWlanProfile(PROFILE_WPA2);
    eq(p.auth.length, 2); eq(p.securityKey, 'Present');
    eq(L.wifiSecurity(i, p).level, 'wpa2');
    const lv = (a, c) => L.wifiSecurity(L.parseWlanInterfaces(iface(a, c))[0], null).level;
    eq(lv('WPA3-Personal', 'GCMP-256'), 'wpa3');
    eq(lv('WPA2-Personal', 'CCMP'), 'wpa2');
    eq(lv('Open', 'None'), 'open');
    eq(lv('Open', 'WEP'), 'wep');
    eq(lv('Shared', 'WEP'), 'wep');
    eq(lv('WPA-Personal', 'TKIP'), 'wpa-tkip');
    eq(lv('WPA2-Personal', 'TKIP'), 'wpa-tkip');
    eq(L.wifiSecurity(null, null).level, 'unknown');
  });

  await t('listening ports: loopback dropped, processes kept', () => {
    const l = L.parseListeners([
      { LocalAddress: '0.0.0.0', LocalPort: 3389, Process: 'svchost' },
      { LocalAddress: '::', LocalPort: 3389, Process: 'svchost' },
      { LocalAddress: '127.0.0.1', LocalPort: 17660, Process: 'node' },
      { LocalAddress: '0.0.0.0', LocalPort: 445, Process: 'System' }
    ]);
    eq(l.length, 2); eq(l[1].port, 3389); eq(l[1].addresses.length, 2); eq(l[1].processes[0], 'svchost');
  });

  await t('SSDP reply parsing', () => {
    const r = L.parseSsdp('HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:x::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nSERVER: Linux UPnP/1.0 miniupnpd/2.0\r\n\r\n');
    assert(L.isIgd(r)); eq(r.server, 'Linux UPnP/1.0 miniupnpd/2.0');
    assert(!L.isIgd(L.parseSsdp('HTTP/1.1 200 OK\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n')));
  });

  await t('new-device diff per network', () => {
    const t1 = '2026-11-01T10:00:00.000Z', t2 = '2026-11-02T10:00:00.000Z';
    const a = [{ ip: '192.168.1.1', mac: 'AA:00:00:00:00:01' }, { ip: '192.168.1.2', mac: '00:00:00:00:00:02' }];
    const d1 = L.diffDevices({}, 'GW1', a, t1);
    assert(d1.firstScan && a.every((x) => !x.new), 'first scan flags nothing');
    const b = [{ ip: '192.168.1.1', mac: 'AA:00:00:00:00:01' }, { ip: '192.168.1.9', mac: '00:00:00:00:00:09' }, { ip: '192.168.1.5', mac: '00:00:00:00:00:05', isThisPc: true }];
    const d2 = L.diffDevices(d1.store, 'GW1', b, t2);
    assert(!d2.firstScan);
    assert(!b[0].new && b[0].firstSeen === t1, 'known device keeps firstSeen');
    assert(b[1].new, 'new device flagged'); assert(!b[2].new, 'this PC is never new');
    const c = [{ ip: '10.0.0.7', mac: '00:00:00:00:00:77' }];
    assert(L.diffDevices(d2.store, 'GW2', c, t2).firstScan && !c[0].new, 'another network starts its own list');
  });

  await t('findings builder', () => {
    const base = { network: { ssid: 'HomeNet', profile: 'Public', gateway: '192.168.1.1', dns: ['192.168.1.1'] }, wifi: { level: 'wpa2' }, router: { http: true, https: false, redirectsToHttps: false }, upnp: { igd: true, fromGateway: true, server: 'miniupnpd' }, listeners: [{ port: 3389, processes: ['svchost'], addresses: ['0.0.0.0'] }, { port: 445, processes: ['System'], addresses: ['0.0.0.0'] }, { port: 135, processes: ['svchost'], addresses: ['0.0.0.0'] }], devices: [{ ip: '192.168.1.1', mac: 'x1', isGateway: true }, { ip: '192.168.1.9', mac: 'x9', new: true, vendor: L.RANDOM_LABEL }], firstScan: false };
    const f = L.buildFindings(base);
    for (const id of ['dns-unfiltered', 'router-http-only', 'upnp-on', 'listen-3389', 'listen-445', 'lan-new-devices', 'lan-unknown']) assert(ids(f).includes(id), 'missing ' + id);
    assert(!ids(f).includes('listen-135') && !ids(f).some((x) => x.startsWith('wifi-')) && !ids(f).includes('net-private'), 'no extra findings: ' + ids(f));
    assert(f.every((x) => x.title && /[\u0600-\u06FF]/.test(x.title) && ['critical', 'danger', 'warn', 'info'].includes(x.severity)), 'Arabic titles and valid severities');
    assert(f.filter((x) => x.severity !== 'info').every((x) => x.fix && x.fix.ar), 'every problem says what to do');
    eq(f[0].severity, 'danger', 'sorted by severity');

    const f2 = L.buildFindings({ ...base, network: { ...base.network, profile: 'Private', dns: ['9.9.9.9', '149.112.112.112'] }, wifi: { level: 'open' }, router: { http: true, https: true }, upnp: { igd: false }, listeners: [{ port: 445, processes: ['System'], addresses: ['0.0.0.0'] }], devices: [], firstScan: true });
    for (const id of ['wifi-open', 'net-private', 'router-hardening', 'lan-first-scan']) assert(ids(f2).includes(id), 'missing ' + id);
    for (const id of ['dns-unfiltered', 'upnp-on', 'listen-445', 'router-http-only']) assert(!ids(f2).includes(id), 'unexpected ' + id);
    eq(f2.find((x) => x.id === 'net-private').severity, 'danger', 'Private on an open Wi-Fi is dangerous');
    assert(ids(L.buildFindings({ ...base, wifi: { level: 'wep' } })).includes('wifi-wep'));
    assert(ids(L.buildFindings({ ...base, wifi: { level: 'wpa-tkip', label: 'WPA-Personal / TKIP' } })).includes('wifi-wpa-tkip'));
    assert(!ids(L.buildFindings({ ...base, router: { http: true, https: false, redirectsToHttps: true } })).includes('router-http-only'), 'redirect to https is fine');
  });

  await t('the check-up never reads the Wi-Fi password and never logs in', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'engine', 'lib', 'lanscan.js'), 'utf8');
    assert(!/key\s*=\s*clear/i.test(src.replace(/NO key=clear|without key=clear/gi, '')), 'key=clear found');
    assert(!/authorization|password\s*[:=]\s*['"]/i.test(src), 'credential header or password literal found');
  });

  // ---------- live, read-only, one pass ----------
  await t('LIVE: one gentle scan of this network', async () => {
    const r = await L.run({ timeoutMs: 60000, log: (s) => console.log('      ' + s) });
    assert(r && Array.isArray(r.findings), 'no result');
    if (!r.network) return 'offline: ' + ids(r.findings).join(', ');
    const n = r.network;
    const known = r.devices.filter((d) => !d.isThisPc);
    assert(fs.existsSync(L.STORE), 'device memory not saved');
    console.log(`      network: ${n.adapter} ${n.ssid ? '"' + n.ssid + '" ' : ''}${n.wifiSecurity || ''} profile=${n.profile} ip=${n.ip}/${n.prefix} gw=${n.gateway} dns=${n.dns.join(',')}`);
    console.log(`      router: http=${n.router && n.router.http} https=${n.router && n.router.https} upnp=${n.upnp && n.upnp.igd} swept=${n.swept}`);
    for (const d of r.devices) console.log(`      ${d.ip.padEnd(15)} ${d.mac} ${d.isGateway ? '[router] ' : ''}${d.isThisPc ? '[this PC] ' : ''}${d.vendor || ''} ${d.name || ''}`);
    return `${known.length} other devices, ${r.ms} ms, findings: ${ids(r.findings).join(', ') || 'none'}`;
  });

  try { fs.rmSync(process.env.KG_DATA, { recursive: true, force: true }); } catch {}
  const failed = results.filter((x) => !x).length;
  console.log(`\n${results.length - failed} PASS, ${failed} FAIL`);
  process.exit(failed ? 1 : 0);
})();
