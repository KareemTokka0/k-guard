'use strict';
// Home/office network check-up ("net scan"), run on demand from the dashboard. Read-only and gentle:
// it reads Windows' own network data, pings the local /24 once to fill the neighbour table, asks the router's
// web page for its headers once on 80 and once on 443, and sends one SSDP search. It never logs in anywhere,
// never sends a password, never scans past the local /24 and never sends more than one probe per port.
const path = require('path');
const http = require('http');
const https = require('https');
const dgram = require('dgram');
const dns = require('dns');
const { execFile } = require('child_process');
const { DATA_DIR, readJson, writeJson, record } = require('./core');

const PS = process.env.SystemRoot ? path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe') : 'powershell.exe';
const STORE = path.join(DATA_DIR, 'lan-devices.json');
const arr = (x) => (x == null ? [] : Array.isArray(x) ? x : [x]);

// ---------- vendors ----------
// A small best-effort list of common OUI prefixes (first 3 bytes of the MAC). Unknown is fine: it only names things.
const OUI = {
  'TP-Link': ['50C7BF', '14CC20', 'C04A00', 'EC086B', '98DAC4', '60E327', 'F4F26D', 'A0F3C1', '5C628B'],
  'Huawei': ['00E0FC', '00259E', '286ED4', '4846FB', 'E0247F'],
  'ZTE': ['0015EB', '0019C6', '001E73', '0026ED'],
  'Apple': ['000393', '001CB3', '001EC2', '28CFE9', '3C0754', 'F01898', 'ACBC32'],
  'Samsung': ['0012FB', '001632', '5C0A5B', '8C7712', 'F025B7'],
  'Xiaomi': ['640980', '286C07', '34CE00', 'F8A45F', '7811DC'],
  'Intel': ['001B21', '0013E8', '3CA9F4', 'A44E31'],
  'Realtek': ['00E04C'],
  'Dell': ['001422', '00219B', 'B8CA3A', 'F8BC12', '18DBF2'],
  'HP': ['001A4B', '3CD92B', '9C8E99', '00215A', '705A0F'],
  'Lenovo': ['8C1645', '28D244'],
  'Cisco': ['00000C', '001B54', '004096'],
  'Ubiquiti': ['00156D', '0418D6', '24A43C', '802AA8', 'F09FC2', 'DC9FDB'],
  'Hikvision (كاميرا)': ['4419B6', 'BCAD28', 'C056E3', '4CBD8F'],
  'Dahua (كاميرا)': ['9002A9', '3CEF8C', 'E0508B'],
  'Espressif (جهاز ذكي IoT)': ['240AC4', '30AEA4', 'A4CF12', '84F3EB', 'ECFABC', '5CCF7F'],
  'Raspberry Pi': ['B827EB', 'DCA632', 'E45F01', 'D83ADD', '28CDC1'],
  'Microsoft': ['00155D', '0050F2', '281878', '7C1E52'],
  'Google': ['3C5AB4', 'F4F5D8', 'F4F5E8', '546009', '001A11'],
  'Amazon': ['44650D', '74C246', 'F0272D', '6837E9', 'FC65DE'],
  'VMware': ['005056', '000C29'],
  'Netgear': ['00095B', '00146C', 'A040A0'],
  'D-Link': ['00055D', '001B11', '1C7EE5'],
  'Tenda': ['C83A35'],
  'MikroTik': ['4C5E0C', '64D154', 'D4CA6D'],
  'Canon (طابعة)': ['001E8F'],
  'Epson (طابعة)': ['0026AB'],
  'Brother (طابعة)': ['008077']
};
const OUI_MAP = new Map();
for (const [vendor, list] of Object.entries(OUI)) for (const p of list) OUI_MAP.set(p, vendor);

const RANDOM_LABEL = 'جهاز موبايل بعنوان عشوائي';
function normMac(mac) {
  const hex = String(mac || '').replace(/[^0-9a-f]/gi, '').toUpperCase();
  return hex.length === 12 ? hex.match(/../g).join(':') : '';
}
// Locally administered bit (second-lowest bit of the first byte): phones use random MACs per Wi-Fi network.
const isRandomMac = (mac) => { const m = normMac(mac); return !!m && (parseInt(m.slice(0, 2), 16) & 0x02) !== 0; };
const isMulticastMac = (mac) => { const m = normMac(mac); return !m || (parseInt(m.slice(0, 2), 16) & 0x01) !== 0 || m === '00:00:00:00:00:00'; };
function vendorOf(mac) {
  const m = normMac(mac);
  if (!m) return null;
  if (isRandomMac(m)) return RANDOM_LABEL;
  return OUI_MAP.get(m.replace(/:/g, '').slice(0, 6)) || null;
}

// ---------- IPv4 helpers ----------
const ipToInt = (ip) => { const p = String(ip).split('.').map(Number); return p.length === 4 && p.every((n) => n >= 0 && n <= 255 && Number.isInteger(n)) ? ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3] : null; };
const intToIp = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
const isPrivate = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(String(ip));
// The scan range: the PC's own subnet, but never wider than its /24.
function scanRange(ip, prefix) {
  const n = ipToInt(ip); if (n == null) return null;
  const pl = Math.max(24, Math.min(30, Number(prefix) || 24));
  const mask = pl === 0 ? 0 : (0xffffffff << (32 - pl)) >>> 0;
  const net = (n & mask) >>> 0, bcast = (net | (~mask >>> 0)) >>> 0;
  return { network: intToIp(net), prefix: pl, first: net + 1, last: bcast - 1, broadcast: intToIp(bcast), contains: (x) => { const v = ipToInt(x); return v != null && v > net && v < bcast; } };
}
function prefixToMask(pl) { const m = pl ? (0xffffffff << (32 - pl)) >>> 0 : 0; return intToIp(m); }

// ---------- parsers (pure) ----------
// Get-NetNeighbor rows (State as name or number) -> live devices in range.
const NEIGH_STATES = ['Unreachable', 'Incomplete', 'Probe', 'Delay', 'Stale', 'Reachable', 'Permanent'];
function parseNeighbors(rows, range) {
  const out = new Map();
  for (const r of arr(rows)) {
    const state = typeof r.State === 'number' ? NEIGH_STATES[r.State] : String(r.State || '');
    if (!/^(Reachable|Stale|Delay|Probe)$/i.test(state)) continue;
    const ip = String(r.IPAddress || ''), mac = normMac(r.LinkLayerAddress);
    if (!mac || isMulticastMac(mac)) continue;
    if (range && !range.contains(ip)) continue;
    out.set(ip, { ip, mac, state });
  }
  return [...out.values()];
}

// netsh wlan show interfaces / show profile: "Key : value" lines; English keys, value-based fallback otherwise.
function kv(text) {
  const out = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const m = line.match(/^\s*([^:]+?)\s+:\s?(.*?)\s*$/);
    if (m) out.push([m[1].trim().toLowerCase(), m[2].trim()]);
  }
  return out;
}
function parseWlanInterfaces(text) {
  const ifaces = []; let cur = null;
  for (const [k, v] of kv(text)) {
    if (k === 'name') { cur = { name: v }; ifaces.push(cur); continue; }
    if (!cur) continue;
    if (k === 'state') cur.state = v;
    else if (k === 'ssid') cur.ssid = v;
    else if (k === 'bssid' || k === 'ap bssid') cur.bssid = v;
    else if (k === 'authentication') cur.auth = v;
    else if (k === 'cipher') cur.cipher = v;
    else if (k === 'profile') cur.profile = v;
    else if (k === 'band') cur.band = v;
    else if (k === 'physical address') cur.mac = normMac(v);
  }
  return ifaces;
}
function parseWlanProfile(text) {
  const auth = [], cipher = []; let key = null;
  for (const [k, v] of kv(text)) {
    if (k === 'authentication') auth.push(v);
    else if (k === 'cipher') cipher.push(v);
    else if (k === 'security key') key = v;
  }
  return { auth, cipher, securityKey: key };
}
// -> { level: 'open'|'wep'|'wpa-tkip'|'wpa2'|'wpa3'|'unknown', label }
function wifiSecurity(iface, profile) {
  const auths = [...(iface && iface.auth ? [iface.auth] : []), ...((profile && profile.auth) || [])].map((s) => s.toLowerCase());
  const ciphers = [...(iface && iface.cipher ? [iface.cipher] : []), ...((profile && profile.cipher) || [])].map((s) => s.toLowerCase());
  const a = (iface && iface.auth ? iface.auth : auths[0] || '').toLowerCase();
  const c = (iface && iface.cipher ? iface.cipher : ciphers[0] || '').toLowerCase();
  const label = [iface && iface.auth, iface && iface.cipher].filter(Boolean).join(' / ') || auths[0] || '';
  if (!a && !c) return { level: 'unknown', label };
  if (/wpa3|sae|owe/.test(a)) return { level: 'wpa3', label };
  if (/wep/.test(c) || /shared/.test(a)) return { level: 'wep', label };
  if (/^open$/.test(a) && (/^none$/.test(c) || !c)) return { level: 'open', label };
  if (/^open$/.test(a) && /wep/.test(c)) return { level: 'wep', label };
  if (/wpa2/.test(a)) return { level: /tkip/.test(c) && !/ccmp|gcmp/.test(c) ? 'wpa-tkip' : 'wpa2', label };
  if (/wpa/.test(a)) return { level: 'wpa-tkip', label };
  return { level: 'unknown', label };
}

// Get-NetTCPConnection Listen rows -> ports reachable from the LAN (not loopback-only), with process names.
function parseListeners(rows) {
  const by = new Map();
  for (const r of arr(rows)) {
    const addr = String(r.LocalAddress || '');
    if (/^127\./.test(addr) || addr === '::1') continue;
    const port = Number(r.LocalPort);
    if (!port) continue;
    const e = by.get(port) || { port, addresses: [], processes: [] };
    if (!e.addresses.includes(addr)) e.addresses.push(addr);
    const pn = r.Process || (r.OwningProcess != null ? 'pid ' + r.OwningProcess : '');
    if (pn && !e.processes.includes(pn)) e.processes.push(pn);
    by.set(port, e);
  }
  return [...by.values()].sort((a, b) => a.port - b.port);
}

// SSDP replies -> does any (preferably the gateway) announce itself as an Internet Gateway Device?
function parseSsdp(msg) {
  const h = {}; const lines = String(msg).split(/\r?\n/);
  for (const l of lines.slice(1)) { const i = l.indexOf(':'); if (i > 0) h[l.slice(0, i).trim().toLowerCase()] = l.slice(i + 1).trim(); }
  return { status: lines[0] || '', st: h.st || '', usn: h.usn || '', server: h.server || '', location: h.location || '' };
}
const isIgd = (r) => /InternetGatewayDevice|WANIPConnection|WANPPPConnection/i.test(r.st + ' ' + r.usn);

// ---------- device memory ----------
// Store: { networks: { <gatewayMac or subnet>: { firstScan, lastScan, devices: { <mac>: {ip, vendor, name, firstSeen, lastSeen} } } } }
// Kept per network so a laptop moving between home and office does not flag every device as new.
function diffDevices(store, netKey, devices, now) {
  store = store && typeof store === 'object' ? store : {};
  store.networks = store.networks || {};
  const prev = store.networks[netKey];
  const firstScan = !prev;
  const net = prev || { firstScan: now, devices: {} };
  for (const d of devices) {
    const old = net.devices[d.mac];
    d.firstSeen = old ? old.firstSeen : now;
    d.new = !firstScan && !old && !d.isThisPc;
    net.devices[d.mac] = { ip: d.ip, vendor: d.vendor || null, name: d.name || null, firstSeen: d.firstSeen, lastSeen: now };
  }
  net.lastScan = now;
  // Forget devices not seen for 180 days so the file stays small.
  for (const [mac, d] of Object.entries(net.devices)) if (Date.parse(now) - Date.parse(d.lastSeen) > 180 * 864e5) delete net.devices[mac];
  store.networks[netKey] = net;
  return { store, firstScan };
}

// ---------- findings (pure) ----------
const FILTERING_DNS = { '9.9.9.9': 'Quad9', '149.112.112.112': 'Quad9', '9.9.9.11': 'Quad9', '1.1.1.2': 'Cloudflare (حماية)', '1.0.0.2': 'Cloudflare (حماية)', '1.1.1.3': 'Cloudflare (حماية عائلية)', '1.0.0.3': 'Cloudflare (حماية عائلية)', '94.140.14.14': 'AdGuard', '94.140.15.15': 'AdGuard' };
const PLAIN_PUBLIC_DNS = { '8.8.8.8': 'Google', '8.8.4.4': 'Google', '1.1.1.1': 'Cloudflare', '1.0.0.1': 'Cloudflare', '208.67.222.222': 'OpenDNS', '208.67.220.220': 'OpenDNS' };
const RISKY_PORTS = {
  3389: { sev: 'danger', name: 'الريموت ديسكتوب (RDP)', why: 'أي حد على نفس الشبكة يقدر يجرّب يدخل على الجهاز بالباسورد. ده من أشهر أبواب الاختراق وبرامج الفدية.' },
  5900: { sev: 'danger', name: 'VNC (تحكم عن بعد)', why: 'برامج VNC كتير بتشتغل بباسورد ضعيف أو من غير تشفير، وأي حد على الشبكة يقدر يشوف الشاشة ويتحكم فيها.' },
  23: { sev: 'danger', name: 'Telnet', why: 'Telnet بيبعت كل حاجة حتى الباسورد مكشوفة من غير تشفير.' },
  21: { sev: 'warn', name: 'FTP', why: 'FTP بيبعت الباسورد والملفات مكشوفة على الشبكة.' },
  22: { sev: 'warn', name: 'SSH', why: 'SSH آمن لو بمفتاح أو باسورد قوي، بس لو مش بتستخدمه اقفله.' },
  5985: { sev: 'warn', name: 'التحكم عن بعد في PowerShell (WinRM)', why: 'بيسمح بتشغيل أوامر على الجهاز من جهاز تاني لو حد عرف باسورد مدير.' },
  445: { sev: 'warn', name: 'مشاركة الملفات (SMB)', why: 'على شبكة عامة (كافيه، فندق، معرض) أي حد ممكن يحاول يوصل لملفاتك المشتركة أو يستغل ثغرة في المشاركة.', publicOnly: true }
};

function buildFindings(ctx) {
  const f = [];
  const add = (x) => f.push(x);
  const n = ctx.network || {};
  const wifi = ctx.wifi;

  // Wi-Fi encryption.
  if (wifi && wifi.level === 'open') add({ id: 'wifi-open', severity: 'critical', title: `شبكة الواي فاي "${n.ssid || ''}" مفتوحة من غير باسورد`, detail: 'أي حد قريب يقدر يدخل الشبكة ويشوف الأجهزة اللي عليها، ولو الموقع مش https يقدر يشوف اللي بتبعته.', fix: { by: 'user', ar: 'لو دي شبكتك: ادخل صفحة الراوتر واختار WPA2-Personal (AES) أو WPA3 وحط باسورد طويل. لو شبكة عامة: ما تفتحش حسابات مهمة عليها أو استخدم نت الموبايل.' } });
  else if (wifi && wifi.level === 'wep') add({ id: 'wifi-wep', severity: 'critical', title: `تشفير الواي فاي "${n.ssid || ''}" قديم جدًا (WEP)`, detail: 'تشفير WEP بيتكسر في دقايق ببرامج مجانية، يعني كأن الشبكة مفتوحة.', fix: { by: 'user', ar: 'من صفحة الراوتر (Wireless ثم Security) غيّر التشفير لـ WPA2-Personal (AES) أو WPA3 وغيّر الباسورد.' } });
  else if (wifi && wifi.level === 'wpa-tkip') add({ id: 'wifi-wpa-tkip', severity: 'danger', title: `تشفير الواي فاي "${n.ssid || ''}" ضعيف (${wifi.label || 'WPA / TKIP'})`, detail: 'WPA الأول وتشفير TKIP فيهم ثغرات معروفة ومش آمنين دلوقتي.', fix: { by: 'user', ar: 'من صفحة الراوتر (Wireless ثم Security) اختار WPA2-Personal مع AES (أو WPA2/WPA3)، مش TKIP.' } });

  // Network profile.
  if (n.profile === 'Private') add({ id: 'net-private', severity: wifi && (wifi.level === 'open' || wifi.level === 'wep') ? 'danger' : 'info', title: 'الشبكة دي متسجلة "خاصة" (Private)', detail: 'ده طبيعي في البيت أو الشغل: الجهاز بيظهر للأجهزة التانية ومشاركة الملفات والطابعات ممكن تشتغل. لو دي شبكة مش بتاعتك (كافيه، فندق، معرض) لازم تبقى "عامة" (Public).', fix: { by: 'user', ar: 'Settings ثم Network & internet ثم اسم الشبكة ثم Network profile type ثم Public' } });

  // DNS.
  const servers = arr(n.dns);
  if (servers.length) {
    const filt = servers.filter((s) => FILTERING_DNS[s]);
    if (filt.length < servers.length) {
      const viaRouter = servers.some((s) => s === n.gateway || !ipToInt(s) || isPrivate(s));
      const plain = servers.filter((s) => PLAIN_PUBLIC_DNS[s]).map((s) => `${s} (${PLAIN_PUBLIC_DNS[s]})`);
      add({ id: 'dns-unfiltered', severity: 'info', title: viaRouter ? 'الجهاز بيسأل الراوتر أو شركة النت عن عناوين المواقع (DNS)' : 'الجهاز بيستخدم DNS عادي من غير فلترة', detail: `السيرفرات الحالية: ${servers.join('، ')}${plain.length ? ' — ' + plain.join('، ') : ''}.\nالـ DNS ده ما بيمنعش مواقع التصيد والبرامج الخبيثة المعروفة. Quad9 (9.9.9.9) مجاني وبيمنعها قبل ما الصفحة تفتح.`, fix: { by: 'kguard', action: 'dns-quad9', ar: 'K Guard هيحوّل الجهاز لـ Quad9 (9.9.9.9 و149.112.112.112)' } });
    }
  }

  // Router admin page.
  const r = ctx.router;
  if (n.gateway && r) {
    const hardening = 'وانت في صفحة الراوتر (الحاجات دي بتبقى غالبًا تحت System أو Management أو Advanced):\n• غيّر باسورد دخول الراوتر الافتراضي (admin/admin أو المكتوب على ضهر الراوتر) لباسورد طويل.\n• اقفل WPS (تحت Wireless): بيسمح بدخول الشبكة برقم من 8 أرقام بيتكسر بسهولة.\n• اقفل الإدارة عن بعد Remote Management / Remote Access (تحت Security أو Management) عشان محدش من النت يوصل لصفحة الراوتر.\n• حدّث سوفت وير الراوتر (Firmware) لو فيه تحديث.';
    if (r.http && !r.https && !r.redirectsToHttps) add({ id: 'router-http-only', severity: 'warn', title: `صفحة إدارة الراوتر (${n.gateway}) شغالة بـ http بس من غير تشفير`, detail: 'لما تدخل باسورد الراوتر، بيتبعت مكشوف على الشبكة، وأي جهاز ملغم على نفس الواي فاي يقدر يلقطه.\n\n' + hardening, fix: { by: 'user', ar: 'ادخل صفحة الراوتر بس من جهاز متوصل بالكابل أو وانت متأكد إن مفيش أجهزة غريبة على الشبكة، ولو فيه اختيار HTTPS للإدارة فعّله.' } });
    else if (r.http || r.https) add({ id: 'router-hardening', severity: 'info', title: `نصايح لتأمين الراوتر (${n.gateway})`, detail: hardening, fix: { by: 'user', ar: 'افتح صفحة الراوتر من المتصفح واعمل الخطوات دي (K Guard عمره ما بيدخل على الراوتر بنفسه)' } });
  }

  // UPnP.
  if (ctx.upnp && ctx.upnp.igd) add({ id: 'upnp-on', severity: 'warn', title: 'خاصية UPnP شغالة في الراوتر', detail: `الراوتر${ctx.upnp.fromGateway ? '' : ' (أو جهاز على الشبكة)'} بيسمح لأي برنامج على أي جهاز إنه يفتح بورت من النت لجوه الشبكة لوحده من غير ما يسألك. برامج التجسس والكاميرات الرخيصة بتستغل ده.${ctx.upnp.server ? '\nالجهاز اللي رد: ' + ctx.upnp.server : ''}`, fix: { by: 'user', ar: 'من صفحة الراوتر (غالبًا Advanced ثم NAT Forwarding أو Network ثم UPnP) اقفل UPnP. لو لعبة أونلاين أو كاميرا وقفت، افتح لها بورت يدوي بدل ما تشغّله تاني.' } });

  // This PC's listening ports.
  for (const l of arr(ctx.listeners)) {
    const rp = RISKY_PORTS[l.port];
    if (!rp) continue;
    if (rp.publicOnly && n.profile !== 'Public') continue;
    add({ id: 'listen-' + l.port, severity: rp.sev, title: `الجهاز ده فاتح ${rp.name} على بورت ${l.port} للشبكة`, detail: `${rp.why}\nالبرنامج: ${l.processes.join('، ') || 'مش معروف'}${rp.publicOnly ? '\nلو الجدار الناري شغال غالبًا هو مقفول من بره، بس الأأمن تتأكد.' : ''}`, fix: { by: 'user', ar: l.port === 445 ? 'لو مش بتشارك ملفات: Settings ثم Network & internet ثم Advanced sharing settings ثم اقفل File and printer sharing' : 'لو مش بتستخدمه اقفله أو شيل البرنامج اللي فاتحه' } });
  }

  // Devices.
  const devs = arr(ctx.devices).filter((d) => !d.isThisPc);
  if (ctx.firstScan) add({ id: 'lan-first-scan', severity: 'info', title: `أول فحص للشبكة دي: لقينا ${devs.length} جهاز`, detail: 'K Guard حفظ الأجهزة دي، والمرة الجاية هيقولك لو ظهر جهاز جديد. بص على القايمة واتأكد إنك عارف كل جهاز.' });
  const fresh = devs.filter((d) => d.new);
  if (fresh.length) add({ id: 'lan-new-devices', severity: 'warn', title: `${fresh.length} جهاز جديد ظهر على الشبكة من آخر فحص`, detail: fresh.slice(0, 10).map((d) => `• ${d.ip} — ${d.name || d.vendor || 'جهاز مش معروف'} (${d.mac})`).join('\n') + '\n\nلو مش عارف الجهاز ده: غيّر باسورد الواي فاي. الموبايلات الحديثة بتغيّر عنوانها (MAC) أحيانًا، فممكن يكون موبايل تعرفه.', devices: fresh.map((d) => d.mac), fix: { by: 'user', ar: 'اتأكد من الأجهزة، ولو فيه جهاز غريب غيّر باسورد الواي فاي من صفحة الراوتر' } });
  const unknown = devs.filter((d) => !d.isGateway && !d.name && (!d.vendor || d.vendor === RANDOM_LABEL));
  if (unknown.length && !ctx.firstScan) add({ id: 'lan-unknown', severity: 'info', title: `${unknown.length} جهاز على الشبكة من غير اسم ولا شركة معروفة`, detail: 'غالبًا موبايلات بعنوان عشوائي أو أجهزة ذكية. لو عدد الأجهزة أكتر من اللي عندك، غيّر باسورد الواي فاي.' });

  const order = { critical: 0, danger: 1, warn: 2, info: 3 };
  f.sort((a, b) => order[a.severity] - order[b.severity]);
  return f;
}

// ---------- live probes ----------
function runPs(script, timeoutMs) {
  return new Promise((resolve, reject) => {
    execFile(PS, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script], { windowsHide: true, timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024, encoding: 'utf8' }, (err, out) => {
      if (err && !out) return reject(err);
      const s = String(out || '').replace(/^﻿/, '').trim();
      const i = s.indexOf('{');
      try { resolve(JSON.parse(s.slice(i))); } catch (e) { reject(new Error('bad PowerShell output: ' + s.slice(0, 200))); }
    });
  });
}

// One PowerShell call: active interface (lowest default-route metric), its address, profile, DNS, neighbours,
// listening ports, and Wi-Fi details from netsh (show profile without key=clear: the password is never read).
const GATHER = [
  "$ErrorActionPreference='SilentlyContinue'",
  '[Console]::OutputEncoding=[Text.Encoding]::UTF8',
  '$best=$null; $bm=[int]::MaxValue',
  "foreach($r in @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 | Where-Object { $_.NextHop -ne '0.0.0.0' })){ $i=Get-NetIPInterface -InterfaceIndex $r.ifIndex -AddressFamily IPv4; if($i.ConnectionState -ne 'Connected'){continue}; $m=[int]$r.RouteMetric+[int]$i.InterfaceMetric; if($m -lt $bm){$bm=$m;$best=$r} }",
  "if(-not $best){ @{ error='no-network' } | ConvertTo-Json -Compress; exit }",
  '$idx=$best.ifIndex',
  "$a=Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1",
  '$ad=Get-NetAdapter -InterfaceIndex $idx',
  '$pr=Get-NetConnectionProfile -InterfaceIndex $idx | Select-Object -First 1',
  '$dns=@((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4).ServerAddresses)',
  "$nb=@(Get-NetNeighbor -InterfaceIndex $idx -AddressFamily IPv4 | ForEach-Object { @{ IPAddress=$_.IPAddress; LinkLayerAddress=$_.LinkLayerAddress; State=[string]$_.State } })",
  '$pn=@{}; Get-Process | ForEach-Object { $pn[[int]$_.Id]=$_.ProcessName }',
  "$ls=@(Get-NetTCPConnection -State Listen | ForEach-Object { @{ LocalAddress=$_.LocalAddress; LocalPort=[int]$_.LocalPort; OwningProcess=[int]$_.OwningProcess; Process=$pn[[int]$_.OwningProcess] } })",
  "$wi=''; $wp=''; $prof=''",
  "if($ad.PhysicalMediaType -match '802\\.11' -or $ad.InterfaceDescription -match 'Wi-?Fi|Wireless|WLAN|802\\.11'){ $lines=@(netsh wlan show interfaces); $wi=$lines -join [string][char]10; $cur=''; foreach($l in $lines){ if($l -match '^\\s*Name\\s*:\\s*(.+?)\\s*$'){$cur=$matches[1]}; if($cur -eq $ad.Name -and $l -match '^\\s*Profile\\s*:\\s*(.+?)\\s*$'){$prof=$matches[1]} }; if(-not $prof){ foreach($l in $lines){ if($l -match '^\\s*Profile\\s*:\\s*(.+?)\\s*$'){$prof=$matches[1];break} } }; if($prof){ $wp=(netsh wlan show profile ('name='+$prof.Replace([string][char]34,''))) -join [string][char]10 } }",
  "@{ ifIndex=$idx; alias=$ad.Name; mac=$ad.MacAddress; media=[string]$ad.PhysicalMediaType; ip=$a.IPAddress; prefix=[int]$a.PrefixLength; gateway=$best.NextHop; profile=[string]$pr.NetworkCategory; profileName=$pr.Name; dns=$dns; neighbors=$nb; listen=$ls; wlanInterfaces=$wi; wlanProfile=$wp; wlanProfileName=$prof } | ConvertTo-Json -Depth 4 -Compress"
].join('; ');

// The ping sweep runs inside ONE PowerShell process (.NET Ping, 32 at a time, 300 ms each, one echo per address)
// instead of 254 ping.exe processes: gentler on the PC and on K Guard's own process watcher. Then it re-reads
// the neighbour table. Addresses come from sweepList(), so the script only ever holds dotted numbers.
function sweepList(range, skip) {
  const ips = [];
  for (let n = range.first; n <= range.last && ips.length < 254; n++) { const ip = intToIp(n); if (!skip.has(ip)) ips.push(ip); }
  return ips;
}
const SWEEP = (idx, ips) => [
  "$ErrorActionPreference='SilentlyContinue'",
  `$ips=@(${ips.filter((ip) => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip)).map((ip) => `'${ip}'`).join(',')})`,
  'for($i=0; $i -lt $ips.Count; $i+=32){ $t=@(); foreach($ip in $ips[$i..([Math]::Min($i+31,$ips.Count-1))]){ $p=New-Object System.Net.NetworkInformation.Ping; $t+=$p.SendPingAsync($ip,300) }; try{ [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$t,1500) }catch{} }',
  'Start-Sleep -Milliseconds 300',
  `@{ swept=$ips.Count; neighbors=@(Get-NetNeighbor -InterfaceIndex ${Number(idx)} -AddressFamily IPv4 | ForEach-Object { @{ IPAddress=$_.IPAddress; LinkLayerAddress=$_.LinkLayerAddress; State=[string]$_.State } }) } | ConvertTo-Json -Depth 3 -Compress`
].join('; ');

function reverseName(ip, ms = 1500) {
  return new Promise((resolve) => {
    const res = new dns.Resolver({ timeout: ms, tries: 1 });
    const t = setTimeout(() => { try { res.cancel(); } catch {} resolve(null); }, ms + 300);
    res.reverse(ip, (err, names) => { clearTimeout(t); resolve(err || !names || !names.length ? null : names[0]); });
  });
}
async function mapLimit(items, limit, fn) {
  let i = 0;
  const run = async () => { while (i < items.length) { const k = i++; await fn(items[k]); } };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run));
}

// One request per port, headers only. No credentials, no paths beyond "/".
function probeHttp(host, secure, ms = 2000) {
  return new Promise((resolve) => {
    const mod = secure ? https : http;
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve(v); } };
    const req = mod.request({ host, port: secure ? 443 : 80, path: '/', method: 'HEAD', timeout: ms, rejectUnauthorized: false, agent: false, headers: { 'User-Agent': 'K Guard network check-up', Connection: 'close' } }, (res) => {
      finish({ status: res.statusCode, location: res.headers.location || '', server: res.headers.server || '' });
      res.resume(); req.destroy();
    });
    req.on('timeout', () => { req.destroy(); finish(null); });
    req.on('error', () => finish(null));
    setTimeout(() => { req.destroy(); finish(null); }, ms + 500);
    req.end();
  });
}
async function probeRouter(gateway) {
  const [h, s] = await Promise.all([probeHttp(gateway, false), probeHttp(gateway, true)]);
  return { http: !!h, https: !!s, httpStatus: h && h.status, server: (h && h.server) || (s && s.server) || '', redirectsToHttps: !!(h && h.status >= 300 && h.status < 400 && /^https:/i.test(h.location)) };
}

function ssdpSearch(localIp, gateway, ms = 2000) {
  return new Promise((resolve) => {
    const out = { igd: false, fromGateway: false, server: '', replies: 0 };
    let sock;
    try { sock = dgram.createSocket({ type: 'udp4', reuseAddr: true }); } catch { return resolve(out); }
    const end = () => { try { sock.close(); } catch {} resolve(out); };
    sock.on('error', end);
    sock.on('message', (msg, rinfo) => {
      out.replies++;
      const r = parseSsdp(msg.toString('utf8'));
      if (isIgd(r)) { out.igd = true; if (rinfo.address === gateway) out.fromGateway = true; if (!out.server || rinfo.address === gateway) out.server = r.server; }
    });
    const m = Buffer.from(['M-SEARCH * HTTP/1.1', 'HOST: 239.255.255.250:1900', 'MAN: "ssdp:discover"', 'MX: 1', 'ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1', '', ''].join('\r\n'));
    sock.bind({ port: 0, address: localIp || undefined }, () => {
      try { sock.send(m, 1900, '239.255.255.250'); } catch { /* no multicast route */ }
      setTimeout(end, ms);
    });
  });
}

const withTimeout = (p, ms, fallback) => Promise.race([p, new Promise((r) => setTimeout(() => r(fallback), ms))]);

async function run({ timeoutMs = 60000, log } = {}) {
  const started = Date.now();
  const step = (s) => { if (typeof log === 'function') try { log(`${Date.now() - started}ms ${s}`); } catch {} };
  const left = () => Math.max(2000, timeoutMs - (Date.now() - started));
  const time = new Date().toISOString();
  const g = await runPs(GATHER, Math.min(30000, left()));
  if (g.error) return { time, network: null, devices: [], findings: [{ id: 'lan-offline', severity: 'info', title: 'الجهاز مش متوصل بشبكة دلوقتي', detail: 'وصّل الجهاز بالواي فاي أو الكابل وجرّب الفحص تاني.' }] };

  step('network read');
  const range = isPrivate(g.ip) ? scanRange(g.ip, g.prefix) : null;
  const wlanIfaces = parseWlanInterfaces(g.wlanInterfaces);
  const wiface = wlanIfaces.find((w) => w.name === g.alias) || wlanIfaces.find((w) => /connected/i.test(w.state || '')) || null;
  const wprof = g.wlanProfile ? parseWlanProfile(g.wlanProfile) : null;
  const wifi = wiface || wprof ? wifiSecurity(wiface, wprof) : null;
  const network = {
    adapter: g.alias, media: g.media, ssid: (wiface && wiface.ssid) || undefined, wifiSecurity: wifi ? wifi.level : undefined, wifiLabel: wifi ? wifi.label : undefined,
    profile: g.profile || 'Unknown', profileName: g.profileName, gateway: g.gateway, gatewayMac: null, dns: arr(g.dns), ip: g.ip, prefix: g.prefix,
    subnet: g.prefix != null ? prefixToMask(g.prefix) : null, scanned: range ? `${range.network}/${range.prefix}` : null
  };

  // Discovery: neighbours, one ping sweep of the local /24, neighbours again.
  let neigh = parseNeighbors(g.neighbors, range);
  if (range) {
    try { const again = await runPs(SWEEP(g.ifIndex, sweepList(range, new Set([g.ip]))), Math.min(30000, left())); network.swept = again.swept; neigh = parseNeighbors([...arr(g.neighbors), ...arr(again.neighbors)], range); } catch { /* keep the first read */ }
  }
  step('sweep done');
  const thisMac = normMac(g.mac);
  const devices = neigh.filter((d) => d.mac !== thisMac).map((d) => ({ ip: d.ip, mac: d.mac, vendor: vendorOf(d.mac) || undefined, isGateway: d.ip === g.gateway, isThisPc: false }));
  if (g.ip && thisMac) devices.push({ ip: g.ip, mac: thisMac, vendor: vendorOf(thisMac) || undefined, isGateway: false, isThisPc: true });
  for (const d of devices) if (d.isGateway && d.vendor === RANDOM_LABEL) d.vendor = undefined; // routers with local MACs are not phones
  const gw = devices.find((d) => d.isGateway);
  network.gatewayMac = gw ? gw.mac : null;

  // Names, router page and UPnP in parallel, each with its own short timeout.
  const [, router, upnp] = await Promise.all([
    withTimeout(mapLimit(devices, 16, async (d) => { const n = await reverseName(d.ip); if (n) d.name = n; }), Math.min(8000, left()), null),
    g.gateway ? withTimeout(probeRouter(g.gateway), 4000, null) : null,
    withTimeout(ssdpSearch(g.ip, g.gateway), 4000, { igd: false })
  ]);
  network.router = router;
  network.upnp = upnp ? { igd: !!upnp.igd, fromGateway: !!upnp.fromGateway } : null;

  // Remember devices per network and flag the new ones.
  step('names, router and UPnP done');
  const netKey = network.gatewayMac || network.scanned || String(g.gateway || 'unknown');
  const { store, firstScan } = diffDevices(readJson(STORE, {}), netKey, devices, time);
  try { writeJson(STORE, store); } catch { /* memory is optional */ }
  devices.sort((a, b) => (ipToInt(a.ip) || 0) - (ipToInt(b.ip) || 0));

  const listeners = parseListeners(g.listen);
  const findings = buildFindings({ network, wifi, router, upnp, listeners, devices, firstScan });
  const result = { time, network, devices, listening: listeners.filter((l) => RISKY_PORTS[l.port]), firstScan, findings, ms: Date.now() - started };
  try { record('lan-scan', findings.some((x) => x.severity === 'critical' || x.severity === 'danger') ? 'warn' : 'info', { devices: devices.length, newDevices: devices.filter((d) => d.new).length, findings: findings.map((x) => x.id) }); } catch {}
  return result;
}

module.exports = {
  run, STORE, RANDOM_LABEL,
  // pure parts, exported for tests
  normMac, isRandomMac, vendorOf, scanRange, sweepList, SWEEP, parseNeighbors, parseWlanInterfaces, parseWlanProfile, wifiSecurity,
  parseListeners, parseSsdp, isIgd, diffDevices, buildFindings, FILTERING_DNS
};
