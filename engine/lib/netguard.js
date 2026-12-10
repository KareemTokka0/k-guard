'use strict';
// Net guard (runs inside the SYSTEM service). Infostealers send what they stole to a Telegram bot, a Discord
// webhook, a paste / file-drop site or a raw-IP server seconds after they start. Every ~3 s this looks at the open
// TCP connections, names the remote side from the Windows DNS cache, and judges each (program, remote IP) pair once:
//   EXFIL_DOMAIN           critical  a program that is not a browser, not the official client and not an installed
//                                    program of a well-known publisher talks to an exfil host -> kill tree + block
//   UNSIGNED_USERDIR_RAWIP danger    an unsigned program in a user-writable folder talks to a public IP that no DNS
//                                    name points to (hard-coded C2), still there a few seconds later -> block + alert
//   anything else          silent    remembered in netguard-seen.json ("programs that used the internet")
// Alerts must be rare: every unsure case is allowed, not reported.
const fs = require('fs');
const path = require('path');
const { threats, lower, DATA_DIR, ROOT, ENGINE, readJson, writeJson } = require('./core');
const exceptions = require('./exceptions');

const arr = (x) => (x == null ? [] : Array.isArray(x) ? x : [x]);
const CONF = readJson(path.join(ENGINE, 'data', 'netguard.json'), { groups: [] });
const SEEN_FILE = path.join(DATA_DIR, 'netguard-seen.json');
const BROWSERS = new Set(threats.browsers.map(lower));
// Where real browsers and Windows components live (same rule as system.js).
const TRUSTED_LOCATION = /^c:\\(windows|program files|program files \(x86\))\\|^c:\\programdata\\microsoft\\windows defender\\|^c:\\users\\[^\\]+\\appdata\\local\\(google\\chrome|microsoft\\edge|bravesoftware\\brave-browser|vivaldi|programs\\opera)[^\\]*\\application\\/i;
// Folders any program running as the user can write to. %LOCALAPPDATA%\Programs (per-user installs) is excluded.
const USER_WRITABLE = /^[a-z]:\\users\\[^\\]+\\(appdata\\(roaming|locallow|local(?!\\programs\\))|downloads|desktop|documents|music|videos|pictures|onedrive[^\\]*)\\|^[a-z]:\\users\\public\\|^c:\\programdata\\(?!microsoft\\windows defender\\)|^[a-z]:\\\$recycle\.bin\\/i;
const IN_WINDOWS = /^[a-z]:\\windows\\/i;
const OWN = [lower(ROOT).replace(/\\?$/, '\\'), 'c:\\program files\\k guard\\'];

const TRUSTED_SIGNERS = new Set(arr(CONF.trustedSigners));
const RUNTIMES = new Set(arr(CONF.runtimes).map(lower));
const LOLBINS = new Set(arr(CONF.windowsLolbins).map(lower));
// Public DNS / DoH servers (normalised form): connections to them carry no cached name.
const RESOLVERS = new Set(['9.9.9.9', '149.112.112.112', '1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.11', '149.112.112.11', '208.67.222.222', '208.67.220.220']);
const RAW = Object.assign({ ignorePorts: [], p2pThreshold: 6, confirmMs: 5000, warmupMs: 60000, minDnsEntries: 5, minNamedRatio: 0.2 }, CONF.rawIp || {});

// host -> group. A host matches itself and every sub-domain (cdn.discordapp.com -> discordapp.com).
function buildGroups(conf) {
  const groups = arr(conf.groups).map((g) => ({ ...g, hosts: arr(g.hosts).map(lower), officialSigners: new Set(arr(g.officialSigners)), knownIps: arr(g.knownIps) }));
  const listed = new Set(groups.flatMap((g) => g.hosts));
  const extra = arr(threats.c2Domains).map(lower).filter((h) => h && !groups.some((g) => g.hosts.some((x) => h === x || h.endsWith('.' + x))) && !listed.has(h));
  if (extra.length) groups.push({ id: 'c2-list', tier: 'deaddrop', hosts: extra, officialSigners: new Set(), knownIps: [], ar: 'سيرفر معروف إن برامج السرقة بتستخدمه' });
  return groups;
}
function groupOfHost(groups, host) {
  const h = lower(host).replace(/\.$/, '');
  for (const g of groups) for (const x of g.hosts) if (h === x || h.endsWith('.' + x)) return g;
  return null;
}

// ---------- addresses ----------
function v4parts(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const p = m.slice(1).map(Number);
  return p.every((n) => n <= 255) ? p : null;
}
// Full, lower-case IPv6 (8 groups of 4 hex digits) so DNS data and connection addresses compare equal.
function expand6(ip) {
  let s = lower(ip).replace(/^\[|\]$/g, '').replace(/%.*$/, '');
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) {
    const p = v4parts(v4[1]); if (!p) return null;
    s = s.slice(0, -v4[1].length) + ((p[0] << 8) | p[1]).toString(16) + ':' + ((p[2] << 8) | p[3]).toString(16);
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const a = halves[0] ? halves[0].split(':') : [];
  const b = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? 8 - a.length - b.length : 0;
  if (fill < 0 || (halves.length === 1 && a.length !== 8)) return null;
  const all = [...a, ...new Array(fill).fill('0'), ...b];
  if (all.length !== 8 || !all.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return all.map((g) => g.padStart(4, '0')).join(':');
}
// Canonical key: dotted IPv4, IPv4-mapped IPv6 turned back into IPv4, other IPv6 expanded.
function normIp(ip) {
  const s = String(ip || '').trim();
  if (v4parts(s)) return s;
  const e = expand6(s);
  if (!e) return null;
  if (e.startsWith('0000:0000:0000:0000:0000:ffff:')) {
    const g = e.split(':'); const hi = parseInt(g[6], 16); const lo = parseInt(g[7], 16);
    return [hi >> 8, hi & 255, lo >> 8, lo & 255].join('.');
  }
  return e;
}
function isPublic(ip) {
  const p = v4parts(ip);
  if (p) {
    const [a, b] = p;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false; // this-net, private, loopback, multicast, reserved
    if (a === 169 && b === 254) return false; // link-local
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // carrier-grade NAT
    if (a === 192 && b === 0 && p[2] === 0) return false;
    if (a === 198 && (b === 18 || b === 19)) return false; // benchmarking
    return true;
  }
  if (!ip || !ip.includes(':')) return false;
  const first = parseInt(ip.slice(0, 4), 16);
  if (ip === '0000:0000:0000:0000:0000:0000:0000:0000' || ip === '0000:0000:0000:0000:0000:0000:0000:0001') return false;
  if ((first & 0xffc0) === 0xfe80) return false; // link-local
  if ((first & 0xfe00) === 0xfc00) return false; // unique local
  if ((first & 0xff00) === 0xff00) return false; // multicast
  if (ip.startsWith('2001:0db8:')) return false; // documentation
  return true;
}

// ---------- the guard ----------
function createNetGuard({ worker, log, firewall, now, options } = {}) {
  if (!worker || typeof worker.call !== 'function') throw new Error('netguard: worker with call() required');
  const clock = now || Date.now;
  const opt = Object.assign({}, RAW, options || {});
  const MAX_PROC_PER_TICK = opt.maxProcPerTick || 8;
  const MAX_SIG_PER_TICK = opt.maxSigPerTick || 8;
  const DNS_EVERY = opt.dnsEveryMs || 10000;
  const DNS_KEEP = opt.dnsKeepMs || 30 * 60000;
  const MAX_SEEN = opt.maxSeen || 400;
  const MAX_DECIDED = opt.maxDecided || 20000;
  const groups = buildGroups(opt.conf || CONF);
  const knownIp = new Map();
  for (const g of groups) for (const ip of g.knownIps) { const n = normIp(ip); if (n) knownIp.set(n, g); }
  const logFn = typeof log === 'function' ? log : () => {};
  const startedAt = clock();

  const dns = new Map(); // ip -> Map(name -> last time seen in the cache)
  let dnsAt = 0; let dnsEntries = 0; let dnsOk = false;
  const pids = new Map(); // pid -> { info|null, lastSeen, created }
  const sigs = new Map(); // lower(path) + mtime + size -> sig
  const decided = new Map(); // lower(path)|ip -> decision
  const pending = new Map(); // lower(path)|ip -> first time seen (raw-IP rule waits for a second look)
  const rawByPath = new Map(); // lower(path) -> Map(ip -> last seen) for the P2P check
  const firstSeen = new Map(); // pid|ip -> first tick time (0 = already open when the guard started)
  const seen = Object.assign({ programs: {} }, readJson(SEEN_FILE, {}));
  if (!seen.programs || typeof seen.programs !== 'object') seen.programs = {};
  let seenDirty = false; let seenWritten = 0;
  const st = { ticks: 0, conns: 0, errors: 0, kills: 0, blocks: 0, alerts: 0, procCalls: 0, sigCalls: 0, dnsCalls: 0, lastTickMs: 0, lastError: null, dnsUnhealthyLogged: false };
  let running = false;

  async function refreshDns() {
    st.dnsCalls++;
    let list; try { list = arr(await worker.call('dnscache', {}, 8000)); } catch (e) { st.errors++; st.lastError = 'dnscache: ' + e.message; return; }
    const t = clock(); dnsAt = t;
    let n = 0;
    for (const e of list) {
      if (!e || !e.name || !e.data) continue;
      const ip = normIp(e.data); if (!ip) continue; // CNAME rows carry a name, not an address
      const name = lower(e.name).replace(/\.$/, '');
      let m = dns.get(ip); if (!m) { m = new Map(); dns.set(ip, m); }
      m.set(name, t); n++;
    }
    dnsEntries = n;
    for (const [ip, m] of dns) { for (const [k, v] of m) if (t - v > DNS_KEEP) m.delete(k); if (!m.size) dns.delete(ip); }
    if (dns.size > 20000) { let drop = dns.size - 20000; for (const k of dns.keys()) { if (drop-- <= 0) break; dns.delete(k); } }
  }
  const namesOf = (ip) => [...(dns.get(ip) || new Map()).keys()];

  // A host is an exfil endpoint only if every name the cache has for that IP belongs to the same exfil group:
  // Discord sits behind Cloudflare, and a shared CDN address must not make some other site look like Discord.
  function exfilGroup(ip, names) {
    const k = knownIp.get(ip); if (k) return k;
    if (!names.length) return null;
    const gs = names.map((n) => groupOfHost(groups, n));
    if (gs.some((g) => !g)) return null;
    return gs.every((g) => g === gs[0]) ? gs[0] : null;
  }

  async function procInfo(pid) {
    st.procCalls++;
    try { return await worker.call('proc', { pid }, 8000); } catch (e) { st.errors++; st.lastError = 'proc: ' + e.message; return undefined; }
  }
  async function sigOf(p) {
    let key = lower(p);
    try { const s = fs.statSync(p); key += '|' + s.mtimeMs + '|' + s.size; } catch { key += '|missing'; }
    if (sigs.has(key)) return sigs.get(key);
    st.sigCalls++;
    let s; try { s = await worker.call('sig', { path: p }, 8000); } catch (e) { st.errors++; st.lastError = 'sig: ' + e.message; return undefined; }
    s = s || { status: 'Unknown' };
    if (sigs.size > 5000) sigs.clear();
    sigs.set(key, s);
    return s;
  }

  function remember(p, sig, ip, names, decision) {
    const k = lower(p);
    let e = seen.programs[k];
    const t = new Date(clock()).toISOString();
    if (!e) { e = seen.programs[k] = { path: p, first: t, last: t, remotes: 0, names: [] }; }
    e.last = t; e.remotes = (e.remotes || 0) + 1;
    if (sig) { e.signature = sig.status; e.signer = sig.signer || null; }
    for (const n of names.length ? names : [ip]) if (!e.names.includes(n) && e.names.length < 15) e.names.push(n);
    if (decision && decision !== 'allow') e.action = decision;
    seenDirty = true;
    const keys = Object.keys(seen.programs);
    if (keys.length > MAX_SEEN) {
      keys.sort((a, b) => String(seen.programs[a].last).localeCompare(String(seen.programs[b].last)));
      for (const x of keys.slice(0, keys.length - MAX_SEEN)) delete seen.programs[x];
    }
  }
  function flush(force) {
    if (!seenDirty || (!force && clock() - seenWritten < 30000)) return;
    try { seen.updated = new Date(clock()).toISOString(); writeJson(SEEN_FILE, seen); seenDirty = false; seenWritten = clock(); } catch (e) { st.errors++; st.lastError = 'seen: ' + e.message; }
  }
  function setDecision(key, d) {
    if (decided.size >= MAX_DECIDED) { let drop = Math.ceil(MAX_DECIDED / 10); for (const k of decided.keys()) { if (drop-- <= 0) break; decided.delete(k); } }
    decided.set(key, d);
  }

  // Pure rule: what to do with one (program, remote) pair. Returns { action, code? , group? }.
  function judge(c) {
    const name = lower(path.win32.basename(c.path));
    const lp = lower(c.path);
    if (OWN.some((o) => lp.startsWith(o))) return { action: 'allow', why: 'k-guard' };
    const browser = BROWSERS.has(name) && TRUSTED_LOCATION.test(c.path);
    const valid = c.sig && c.sig.status === 'Valid';
    const signer = (c.sig && c.sig.signer) || '';
    const inWin = IN_WINDOWS.test(c.path);
    const userDir = USER_WRITABLE.test(c.path);
    const g = exfilGroup(c.ip, c.names);
    if (g) {
      if (browser) return { action: 'allow', why: 'browser' };
      if (valid && g.officialSigners.has(signer)) return { action: 'allow', why: 'official-client' };
      if (inWin) {
        // Windows components never talk to bots or paste sites by themselves; a script host doing it runs attacker code.
        if (LOLBINS.has(name)) return { action: 'kill', code: 'EXFIL_DOMAIN', group: g };
        return { action: 'allow', why: 'windows' };
      }
      if (valid && RUNTIMES.has(name)) return g.tier === 'exfil' ? { action: 'alert', code: 'EXFIL_DOMAIN_RUNTIME', group: g } : { action: 'allow', why: 'runtime-deaddrop' };
      if (valid && TRUSTED_SIGNERS.has(signer)) return { action: 'allow', why: 'trusted-signer' };
      if (valid && !userDir) return { action: 'allow', why: 'signed-installed' };
      // Signed by a company we do not know, installed per-user (Medal, Overwolf, Vesktop...): warn, never kill.
      if (valid) return g.tier === 'exfil' ? { action: 'alert', code: 'EXFIL_DOMAIN_SIGNED', group: g } : { action: 'allow', why: 'signed-deaddrop' };
      if (!c.sig || !c.sig.status || c.sig.status === 'Unknown') return { action: 'retry' }; // signature unknown yet: decide next tick
      if (g.tier === 'deaddrop' && !userDir) return { action: 'allow', why: 'deaddrop-installed' };
      return { action: 'kill+block', code: 'EXFIL_DOMAIN', group: g };
    }
    // ----- raw-IP C2 -----
    if (c.names.length || browser || inWin || !userDir) return { action: 'allow' };
    if (!c.sig) return { action: 'retry' };
    if (valid) return { action: 'allow', why: 'signed' };
    if (LOLBINS.has(name) || RUNTIMES.has(name)) return { action: 'allow', why: 'runtime' };
    if (arr(opt.ignorePorts).includes(Number(c.port))) return { action: 'allow', why: 'port' };
    return { action: 'rawip' };
  }

  async function act(c, d) {
    const name = path.win32.basename(c.path);
    const host = c.names[0] || c.ip;
    const base = { action: d.action, process: c.path, path: c.path, pid: c.pid, remote: c.ip, port: c.port, host, names: c.names.slice(0, 5), signature: c.sig && c.sig.status, signer: c.sig && c.sig.signer };
    if (d.action === 'kill' || d.action === 'kill+block') {
      let killed = [];
      try { killed = arr(await worker.call('kill', { pid: c.pid, tree: true }, 10000)); } catch (e) { st.errors++; st.lastError = 'kill: ' + e.message; }
      killed = killed.map((k) => (k && typeof k === 'object' ? (k.pid || k.Id || JSON.stringify(k)) : k));
      pids.delete(c.pid);
      st.kills++;
      let blocked = null;
      if (d.action === 'kill+block' && firewall) {
        try { blocked = await firewall.blockProgram(c.path, `${d.code}: ${host}`); if (blocked && blocked.ok) st.blocks++; } catch (e) { blocked = { ok: false, error: e.message }; }
      }
      const where = d.group ? d.group.ar : 'موقع بيستقبل بيانات مسروقة';
      const ar = d.action === 'kill+block'
        ? `البرنامج ده (${name}) حاول يبعت بيانات لـ${where} (${host})، وده بالظبط اللي برامج سرقة الباسوردات بتعمله، فـ K Guard قتله وقفل عليه النت`
        : `برنامج من الويندوز (${name}) كان بيشغل كود غريب وحاول يبعت بيانات لـ${where} (${host})، وده أسلوب برامج السرقة، فـ K Guard قتله. ملفات الويندوز نفسها ما اتقفلش عليها النت`;
      logFn('network', 'critical', { ...base, group: d.group && d.group.id, killed, blocked, reasons: [{ code: d.code, ar }] });
    } else if (d.action === 'alert') {
      st.alerts++;
      if (d.code === 'EXFIL_DOMAIN_SIGNED') {
        logFn('network', 'danger', { ...base, group: d.group && d.group.id, reasons: [{ code: d.code, ar: `برنامج موقّع من ${base.signer || 'شركة مش معروفة'} (${name}) بيبعت بيانات لـ${d.group.ar} (${host}). لو ده برنامج إنت مسطّبه وبيرفع حاجة بعلمك (زي كليبات لديسكورد) سيبه، لو مش عارفه اقفله وافحص الجهاز` }] });
        return;
      }
      logFn('network', 'danger', { ...base, group: d.group && d.group.id, reasons: [{ code: d.code, ar: `سكريبت شغال بـ ${name} بيبعت بيانات لـ${d.group.ar} (${host}). لو ده سكريبت إنت عامله سيبه، لو مش عارفه يبقى غالبًا برنامج سرقة: اقفله وافحص الجهاز` }] });
    } else if (d.action === 'block') {
      let blocked = null;
      if (firewall) { try { blocked = await firewall.blockProgram(c.path, `UNSIGNED_USERDIR_RAWIP: ${c.ip}:${c.port}`); if (blocked && blocked.ok) st.blocks++; } catch (e) { blocked = { ok: false, error: e.message }; } }
      st.alerts++;
      logFn('network', 'danger', { ...base, blocked, reasons: [{ code: 'UNSIGNED_USERDIR_RAWIP', ar: `برنامج مش موقّع (${name}) في فولدر المستخدم بيكلم سيرفر بعنوان رقمي مباشر (${c.ip}:${c.port}) من غير أي اسم موقع. برامج السرقة والتحكم عن بعد بتعمل كده، فـ K Guard قفل عليه النت. لو إنت واثق منه تقدر تفتحله النت من لوحة K Guard بموافقة الأدمن` }] });
    }
  }

  async function tick() {
    if (running) return { skipped: true };
    running = true;
    const t0 = clock();
    try {
      st.ticks++;
      let conns; try { conns = arr(await worker.call('netconns', {}, 8000)); } catch (e) { st.errors++; st.lastError = 'netconns: ' + e.message; return { error: e.message }; }
      st.conns = conns.length;
      if (clock() - dnsAt >= DNS_EVERY) await refreshDns();
      const t = clock();
      // Public remote addresses only, one entry per pid|ip.
      const items = new Map();
      for (const c of conns) {
        const pid = Number(c && c.pid);
        if (!pid || pid <= 4) continue;
        const ip = normIp(c.remote);
        if (!ip || !isPublic(ip)) continue;
        const k = pid + '|' + ip;
        if (!items.has(k)) items.set(k, { pid, ip, port: Number(c.port) || 0 });
        const pe = pids.get(pid); if (pe) pe.lastSeen = t;
      }
      for (const [pid, pe] of pids) if (t - pe.lastSeen > 60000) pids.delete(pid);
      // New pids: exfil-looking ones first, at most a few per tick.
      const want = [];
      for (const it of items.values()) if (!pids.has(it.pid) && !want.includes(it.pid)) want.push(it.pid);
      want.sort((a, b) => {
        const ea = [...items.values()].some((i) => i.pid === a && exfilGroup(i.ip, namesOf(i.ip))) ? 0 : 1;
        const eb = [...items.values()].some((i) => i.pid === b && exfilGroup(i.ip, namesOf(i.ip))) ? 0 : 1;
        return ea - eb;
      });
      for (const pid of want.slice(0, MAX_PROC_PER_TICK)) {
        const info = await procInfo(pid);
        if (info === undefined) continue; // worker error: try again next tick
        pids.set(pid, { info: info && info.path ? info : null, lastSeen: clock() });
      }
      // Undecided pairs with no DNS name: look at a fresh cache once before judging (the lookup may be seconds old).
      const undecided = [];
      for (const it of items.values()) {
        const pe = pids.get(it.pid);
        if (!pe || !pe.info) continue;
        it.path = pe.info.path; it.key = lower(it.path) + '|' + it.ip;
        if (!decided.has(it.key) && await exceptions.check('net', it.path)) { setDecision(it.key, 'allow'); continue; } // the user unblocked it (UAC)
        if (!decided.has(it.key) && typeof opt.trust === 'function' && await opt.trust(it.path)) { setDecision(it.key, 'allow'); continue; } // K family, checksum-verified
        if (!decided.has(it.key)) undecided.push(it);
      }
      if (undecided.some((it) => !dns.has(it.ip)) && clock() - dnsAt > 3000) await refreshDns();
      // DNS health: if the cache is empty or most named-looking traffic has no name (cache unreadable, DoH), the
      // raw-IP rule would fire on everything, so it is switched off until the cache looks normal again.
      // Only connections opened after the guard started count: older ones (and every one opened before the
      // installer cleared the cache) can never have a cached name. DNS servers themselves (DoH) are raw IPs by design.
      for (const k of firstSeen.keys()) if (!items.has(k)) firstSeen.delete(k);
      let pub = 0; let named = 0;
      for (const [k, it] of items) {
        if (!firstSeen.has(k)) firstSeen.set(k, st.ticks === 1 ? 0 : clock());
        if (!it.path || !firstSeen.get(k) || RESOLVERS.has(it.ip)) continue;
        const n = lower(path.win32.basename(it.path));
        if (BROWSERS.has(n)) continue;
        pub++; if (dns.has(it.ip)) named++;
      }
      dnsOk = dnsEntries >= opt.minDnsEntries && (pub < 4 || named / pub >= opt.minNamedRatio);
      if (!dnsOk && !st.dnsUnhealthyLogged && clock() - startedAt > opt.warmupMs) { st.dnsUnhealthyLogged = true; logFn('engine', 'info', { message: 'net guard: DNS cache not usable, raw-IP rule paused', dnsEntries, pub, named }); }
      if (dnsOk) st.dnsUnhealthyLogged = false;
      const warm = clock() - startedAt < opt.warmupMs;

      // Raw IPs per program in this tick, for the P2P check.
      for (const it of undecided) {
        if (namesOf(it.ip).length) continue;
        const lp = lower(it.path);
        let m = rawByPath.get(lp); if (!m) { m = new Map(); rawByPath.set(lp, m); }
        m.set(it.ip, clock());
      }
      for (const [lp, m] of rawByPath) { for (const [ip, v] of m) if (clock() - v > 5 * 60000) m.delete(ip); if (!m.size) rawByPath.delete(lp); }

      let sigBudget = MAX_SIG_PER_TICK;
      const doneKill = new Set();
      for (const it of undecided) {
        if (decided.has(it.key)) continue;
        if (doneKill.has(it.pid)) continue;
        let sig = null;
        const cacheHit = [...sigs.keys()].some((k) => k.startsWith(lower(it.path) + '|'));
        if (cacheHit || sigBudget > 0) { if (!cacheHit) sigBudget--; sig = (await sigOf(it.path)) || null; }
        const names = namesOf(it.ip);
        const c = { pid: it.pid, path: it.path, ip: it.ip, port: it.port, names, sig };
        let d = judge(c);
        if (d.action === 'retry') continue;
        if (d.action === 'rawip') {
          const raw = rawByPath.get(lower(it.path));
          if (warm) d = { action: 'allow', why: 'present-at-start' };
          else if (!dnsOk) continue; // judge later, when the cache is readable
          else if (raw && raw.size >= opt.p2pThreshold) d = { action: 'allow', why: 'p2p' };
          else {
            const first = pending.get(it.key);
            if (first === undefined) { pending.set(it.key, clock()); continue; }
            if (clock() - first < opt.confirmMs) continue;
            pending.delete(it.key);
            d = { action: 'block', code: 'UNSIGNED_USERDIR_RAWIP' };
          }
        }
        pending.delete(it.key);
        setDecision(it.key, d.action);
        remember(it.path, sig, it.ip, names, d.action);
        if (d.action !== 'allow') {
          await act(c, d);
          if (d.action === 'kill' || d.action === 'kill+block') {
            doneKill.add(it.pid);
            for (const o of undecided) if (o.path && lower(o.path) === lower(it.path)) setDecision(o.key, d.action);
          }
          flush(true);
        }
      }
      if (pending.size > 5000) pending.clear();
      flush(false);
      return { ok: true };
    } catch (e) {
      st.errors++; st.lastError = 'tick: ' + (e && e.message);
      return { error: e && e.message };
    } finally {
      st.lastTickMs = clock() - t0;
      running = false;
    }
  }

  function stats() {
    return { ticks: st.ticks, conns: st.conns, decided: decided.size, pending: pending.size, pids: pids.size, sigCache: sigs.size, dnsIps: dns.size, dnsEntries, dnsHealthy: dnsOk, kills: st.kills, blocks: st.blocks, alerts: st.alerts, procCalls: st.procCalls, sigCalls: st.sigCalls, dnsCalls: st.dnsCalls, errors: st.errors, lastError: st.lastError, lastTickMs: st.lastTickMs, seenPrograms: Object.keys(seen.programs).length };
  }

  return { tick, stats, flush: () => flush(true), seen: () => seen.programs, judge };
}

module.exports = { createNetGuard, normIp, isPublic, groupOfHost, buildGroups, SEEN_FILE, USER_WRITABLE };
