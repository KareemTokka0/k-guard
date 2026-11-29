'use strict';
// Security check-up of the PC: Defender and Windows protections, vulnerable programs, browser risks (saved
// passwords, risky extensions), remote-access tools and cracked software lying around. Every finding says what is
// wrong in Arabic and how it gets fixed: by K Guard now, by the one-time admin setup, or by the user.
const fs = require('fs');
const path = require('path');
const os = require('os');
const { threats, lower, record, DATA_DIR, writeJson, readJson, settings } = require('./core');
const { slow, arr } = require('./ps');

// Recommended Attack Surface Reduction rules (Microsoft Learn ASR reference). action: 1 block, 2 audit.
const ASR = {
  '56a863a9-875e-4185-98a7-b882c64b5ce5': { action: 1, ar: 'منع استغلال التعريفات (drivers) اللي فيها ثغرات' },
  '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c': { action: 1, ar: 'منع Adobe Reader من تشغيل برامج' },
  'd4f940ab-401b-4efc-aadc-ad5f3c50688a': { action: 1, ar: 'منع Office من تشغيل برامج تانية' },
  '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2': { action: 1, ar: 'منع سرقة الباسوردات من ذاكرة ويندوز (LSASS)' },
  'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550': { action: 1, ar: 'منع البرامج اللي جاية في الإيميل' },
  '01443614-cd74-433a-b99e-2ecdc07bfc25': { action: 1, ar: 'منع أي برنامج جديد ومجهول من التشغيل (القاعدة اللي كانت هتوقف Setup اللعبة)' },
  '5beb7efe-fd9a-4556-801d-275e5ffc04cc': { action: 1, ar: 'منع السكربتات المتشفرة' },
  'd3e037e1-3eb8-44c8-a917-57927947596d': { action: 1, ar: 'منع سكربتات JavaScript وVBScript من تشغيل برامج نازلة من النت' },
  '3b576869-a4ec-4529-8536-b80a7769e899': { action: 1, ar: 'منع Office من عمل ملفات تشغيل' },
  '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84': { action: 1, ar: 'منع Office من حقن كود في برامج تانية' },
  '26190899-1602-49e8-8b27-eb1d0a1ce869': { action: 1, ar: 'منع Outlook من تشغيل برامج' },
  'e6db77e5-3df2-4cf1-b95a-636979351e5b': { action: 1, ar: 'منع التشغيل التلقائي المخفي عن طريق WMI' },
  'd1e49aac-8f56-4280-b9ba-993a6d77406c': { action: 2, ar: 'مراقبة البرامج اللي بتتشغّل عن طريق PsExec وWMI' },
  '33ddedf1-c6e0-47cb-833e-de6133960387': { action: 1, ar: 'منع إعادة تشغيل الجهاز في الوضع الآمن (حيلة برامج الفدية)' },
  'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4': { action: 1, ar: 'منع البرامج غير الموقعة من الفلاشات' },
  'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb': { action: 1, ar: 'منع النسخ المنقولة أو المتنكرة من أدوات ويندوز (زي MSBuild في هجمتك)' },
  '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b': { action: 1, ar: 'منع ماكرو Office من استدعاء ويندوز' },
  'c1db55ab-c21a-4637-bb3f-a12568109d35': { action: 1, ar: 'حماية متقدمة ضد برامج الفدية' }
};

function versionLess(a, b) {
  const pa = String(a).split(/[.\s]/).map((x) => parseInt(x, 10) || 0), pb = String(b).split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) { if ((pa[i] || 0) < (pb[i] || 0)) return true; if ((pa[i] || 0) > (pb[i] || 0)) return false; }
  return false;
}

async function fileVersion(exe) {
  try { const r = await slow.call('version', { path: exe }); return r; } catch { return null; }
}

function chromeProfiles() {
  const roots = [
    { browser: 'Chrome', dir: path.join(process.env.LOCALAPPDATA || '', 'Google', 'Chrome', 'User Data') },
    { browser: 'Edge', dir: path.join(process.env.LOCALAPPDATA || '', 'Microsoft', 'Edge', 'User Data') },
    { browser: 'Brave', dir: path.join(process.env.LOCALAPPDATA || '', 'BraveSoftware', 'Brave-Browser', 'User Data') }
  ];
  const out = [];
  for (const r of roots) {
    let names = []; try { names = fs.readdirSync(r.dir).filter((n) => /^(Default|Profile \d+)$/.test(n)); } catch { continue; }
    for (const n of names) out.push({ browser: r.browser, profile: n, dir: path.join(r.dir, n) });
  }
  return out;
}

// Counts saved passwords without reading them: copies the browser's database and counts rows.
function countSavedPasswords(profileDir) {
  const src = path.join(profileDir, 'Login Data');
  if (!fs.existsSync(src)) return 0;
  // Where K Guard is installed, its password guard kills any program but the installed engine that reads this file
  // (that is the point). A copy run from elsewhere (tests, the project folder) must not trip it: skip the count.
  const installedNode = path.join(process.env.ProgramFiles || 'C:\\Program Files', 'K Guard', 'bin', 'node.exe');
  if (fs.existsSync(path.join(process.env.ProgramData || 'C:\\ProgramData', 'K Guard', 'install.json')) && lower(process.execPath) !== lower(installedNode)) return null;
  let sqlite; try { sqlite = require('node:sqlite'); } catch { return null; }
  const tmp = path.join(DATA_DIR, `ld-${process.pid}.db`);
  try {
    fs.copyFileSync(src, tmp);
    const db = new sqlite.DatabaseSync(tmp, { readOnly: true });
    try { return db.prepare('SELECT COUNT(*) AS n FROM logins WHERE blacklisted_by_user = 0').get().n; } finally { db.close(); }
  } catch { return null; } finally { fs.rmSync(tmp, { force: true }); }
}

function extensions(profileDir) {
  const dir = path.join(profileDir, 'Extensions');
  const out = [];
  let ids = []; try { ids = fs.readdirSync(dir); } catch { return out; }
  for (const id of ids) {
    let vers = []; try { vers = fs.readdirSync(path.join(dir, id)); } catch { continue; }
    const v = vers.sort().pop(); if (!v) continue;
    const m = readJson(path.join(dir, id, v, 'manifest.json'), null); if (!m) continue;
    let name = m.name || id;
    const msg = /^__MSG_(.+)__$/.exec(name);
    if (msg) {
      for (const loc of [m.default_locale, 'en', 'en_US'].filter(Boolean)) {
        const t = readJson(path.join(dir, id, v, '_locales', loc, 'messages.json'), null);
        const k = t && Object.keys(t).find((x) => lower(x) === lower(msg[1]));
        if (k) { name = t[k].message; break; }
      }
    }
    const perms = [...(m.permissions || []), ...(m.host_permissions || [])].map(String);
    out.push({ id, name, version: m.version, allSites: perms.some((p) => p === '<all_urls>' || /^\*:\/\/\*\/\*$|^https?:\/\/\*\/\*$/.test(p)), proxy: perms.includes('proxy'), cookies: perms.includes('cookies') });
  }
  return out;
}

// Places cracked games usually end up: unpack folders, game folders, and repack install locations.
function defaultCrackRoots() {
  const c = ['D:\\temp', 'D:\\Games', 'C:\\Games', 'E:\\Games', 'D:\\P R O\\N E W', 'C:\\Program Files (x86)', 'C:\\Program Files'];
  return c.filter((p) => fs.existsSync(p));
}

async function run(opts = {}) {
  const findings = [];
  const add = (f) => findings.push(f);
  const p = await slow.call('posture', {}, 90000);
  const d = p.defender || {}, pr = p.prefs || {};

  const others = arr(p.avProducts).filter((a) => !/defender/i.test(a.name));
  if (others.length) add({ id: 'other-av', severity: 'danger', title: `برنامج حماية تاني متسطب (${others.map((a) => a.name).join('، ')})`, detail: 'طول ما فيه برنامج حماية تاني، Defender بيتقفل ومعاه قواعد ASR وحماية الفولدرات وحماية الشبكة. K Guard مبني على Defender.', fix: { by: 'user', ar: 'شيل البرنامج التاني من Settings ثم Apps' } });
  // Another antivirus installed (Avast, Kaspersky, McAfee...): Windows puts Defender in passive mode, and with it go
  // ASR rules, protection from ransomware, network protection and Defender scans. K Guard's own guards keep working.
  if (/passive|sxs/i.test(String(d.mode || ''))) add({ id: 'defender-passive', severity: 'danger', title: 'فيه برنامج حماية تاني متسطب، فـ Defender واقف على جنب', detail: 'لما يتسطب أي مضاد فيروسات تاني، ويندوز بيوقف Defender، ومعاه بتقف قواعد الحماية المتقدمة (ASR) والحماية من الفدية وحماية الشبكة وفحوصات Defender اللي K Guard بيستخدمها. حرّاس K Guard نفسهم (الباسوردات، الجدار الناري، الفلاشات، التنزيلات) شغالين عادي.', fix: { by: 'user', ar: 'اختار واحد: يا تشيل البرنامج التاني وK Guard يشغّل كل أسلحة ويندوز، يا تسيبه وتعرف إن الطبقات دي مقفولة' } });
  else if (d.realtime === false || d.mode !== 'Normal') add({ id: 'defender-off', severity: 'critical', title: 'حماية Defender الفورية مقفولة', detail: `وضع Defender الحالي: ${d.mode || 'مش معروف'}`, fix: { by: 'admin', ar: 'التسطيب الكامل بيشغّلها' } });
  if (d.tamper === false) add({ id: 'tamper', severity: 'danger', title: 'حماية Defender من التلاعب مقفولة', detail: 'أي برنامج خبيث بصلاحيات مدير يقدر يقفل Defender.', fix: { by: 'user', ar: 'Windows Security ثم Virus & threat protection settings ثم Tamper Protection' } });
  if (typeof d.sigAgeDays === 'number' && d.sigAgeDays > 2) add({ id: 'sigs-old', severity: 'warn', title: `تعريفات Defender قديمة (${d.sigAgeDays} يوم)`, fix: { by: 'kguard', action: 'update-sigs', ar: 'K Guard يحدّثها' } });

  const ids = arr(pr.asrIds).filter(Boolean).map(lower);
  const acts = arr(pr.asrActions);
  const on = Object.keys(ASR).filter((g) => { const i = ids.indexOf(g); return i >= 0 && Number(acts[i]) === ASR[g].action; });
  const missing = Object.keys(ASR).filter((g) => !on.includes(g));
  if (pr.error) add({ id: 'prefs-unreadable', severity: 'info', title: 'إعدادات Defender المتقدمة محتاجة صلاحيات مدير للقراءة', detail: pr.error });
  else if (missing.length) add({ id: 'asr', severity: missing.includes('01443614-cd74-433a-b99e-2ecdc07bfc25') ? 'critical' : 'danger', title: `${missing.length} من ${Object.keys(ASR).length} قاعدة حماية متقدمة (ASR) مقفولة`, detail: missing.slice(0, 6).map((g) => '• ' + ASR[g].ar).join('\n'), fix: { by: 'admin', ar: 'التسطيب الكامل بيشغّلها كلها' } });
  if (!pr.error) {
    if (pr.cfa !== 1) add({ id: 'cfa', severity: 'danger', title: 'الحماية من برامج الفدية (Controlled Folder Access) مقفولة', detail: 'أي برنامج يقدر يشفّر ملفات شغلك ويطلب فدية.', fix: { by: 'admin', ar: 'التسطيب الكامل بيشغّلها ويحمي فولدر الشغل' } });
    if (pr.network !== 1) add({ id: 'netprot', severity: 'danger', title: 'حماية الشبكة مقفولة', detail: 'من غيرها، البرامج (مش المتصفح بس) تقدر تكلم مواقع خبيثة معروفة.', fix: { by: 'admin', ar: 'التسطيب الكامل' } });
    if (pr.pua !== 1) add({ id: 'pua', severity: 'warn', title: 'منع البرامج غير المرغوب فيها (PUA) مقفول', fix: { by: 'admin', ar: 'التسطيب الكامل' } });
    if (pr.cloudBlock < 2) add({ id: 'cloud', severity: 'warn', title: 'مستوى الحماية السحابية عادي', detail: 'المستوى العالي بيخلي Defender يمنع الملفات المشبوهة أسرع.', fix: { by: 'admin', ar: 'التسطيب الكامل' } });
  }
  if (p.smartAppControl !== 1) add({ id: 'sac', severity: 'info', title: 'Smart App Control مقفول', detail: 'بيمنع أي برنامج مش موقّع، بس ما بيسمحش باستثناءات، فهيمنع K Downloader وبرامج كتير سليمة. K Guard بيعوّضه بسؤالك عن البرامج الغريبة بدل ما يمنعها كلها.' });
  if (!p.sandbox && /Professional|Enterprise|Education/i.test(p.edition || '')) add({ id: 'sandbox', severity: 'info', title: 'Windows Sandbox مش متفعّل', detail: 'من غيره زرار "جرّبه في Sandbox" مش هيظهر. الـ Sandbox بيشغّل أي برنامج مشكوك فيه في ويندوز معزول من غير إنترنت، وكل حاجة بتتمسح لما تقفله.', fix: { by: 'admin', ar: 'التسطيب الكامل بيفعّله (محتاج ريستارت)' } });
  if (p.memoryIntegrity !== 1) add({ id: 'hvci', severity: 'warn', title: 'Memory Integrity مقفول', fix: { by: 'user', ar: 'Windows Security ثم Device security ثم Core isolation' } });
  if (!(p.lsaPpl >= 1)) add({ id: 'lsa', severity: 'warn', title: 'حماية LSA مقفولة', detail: 'بتحمي باسوردات ويندوز من السرقة من الذاكرة.', fix: { by: 'admin', ar: 'التسطيب الكامل' } });
  if (p.rdpDenied === 0) add({ id: 'rdp', severity: 'danger', title: 'الريموت ديسكتوب (RDP) مفتوح', detail: 'لو مش بتستخدمه، اقفله. ده باب مشهور للاختراق.', fix: { by: 'admin', ar: 'التسطيب الكامل يقفله' } });
  if (p.crd) add({ id: 'crd', severity: 'warn', title: 'Chrome Remote Desktop متسطب', detail: 'أي حد يدخل حساب جوجل بتاعك يقدر يتحكم في الجهاز. لو مش بتستخدمه شيله، ولو بتستخدمه اتأكد إن الـ PIN قوي ومش محفوظ.' });
  const fw = arr(p.firewall).filter((f) => f.enabled !== 'True');
  if (fw.length) add({ id: 'firewall', severity: 'danger', title: 'الجدار الناري مقفول على: ' + fw.map((f) => f.name).join('، '), fix: { by: 'admin', ar: 'التسطيب الكامل' } });
  if (p.wsh !== 0 && p.wsh !== '0' && p.wshMachine !== 0 && p.wshMachine !== '0') add({ id: 'wsh', severity: 'warn', title: 'Windows Script Host شغال', detail: 'ملفات .vbs و.vbe و.js بتشتغل بدبل كليك. برنامج السرقة اللي ضربك كان بيستخدم ملف .vbe عشان يشتغل لوحده.', fix: { by: 'kguard', action: 'disable-wsh', ar: 'K Guard يقفله لحسابك' } });
  if (p.uac && Number(p.uac.lua) === 0) add({ id: 'uac', severity: 'critical', title: 'UAC مقفول', fix: { by: 'admin', ar: 'التسطيب الكامل' } });

  // Vulnerable programs.
  for (const v of threats.vulnerableSoftware) {
    if (!fs.existsSync(v.exe)) continue;
    const ver = await fileVersion(v.exe);
    if (ver && versionLess(ver.product || ver.file, v.fixedIn)) add({ id: 'vuln-' + lower(v.name).replace(/\W+/g, '-'), severity: 'danger', title: `${v.name} نسخة ${ver.product || ver.file} فيها ثغرة`, detail: v.why + `. اتصلحت في نسخة ${v.fixedIn}.`, fix: { by: 'user', ar: `حدّث ${v.name} من موقعه الرسمي` } });
  }

  // Browsers.
  for (const prof of chromeProfiles()) {
    const n = countSavedPasswords(prof.dir);
    if (n) add({ id: `pw-${prof.browser}-${prof.profile}`, severity: n > 10 ? 'danger' : 'warn', title: `${n} باسورد محفوظين في ${prof.browser} (${prof.profile})`, detail: 'دي أول حاجة برامج السرقة بتاخدها، وده اللي حصل في أكتوبر: 131 باسورد اتسرقوا مرة واحدة. انقلهم لمدير باسوردات وامسحهم من المتصفح.', fix: { by: 'user', ar: 'المرحلة الجاية في K Guard: مدير باسوردات ونقلهم بأمان' } });
    for (const e of extensions(prof.dir)) {
      const risky = threats.riskyExtensionsNames.some((x) => lower(e.name).includes(x));
      if (risky || (e.proxy && e.allSites)) add({ id: `ext-${e.id}`, severity: risky ? 'danger' : 'warn', title: `إضافة ${prof.browser}: ${e.name}`, detail: risky ? 'إضافات الـ VPN والبروكسي المجانية بتشوف كل الصفحات اللي بتفتحها وتقدر تسرق الجلسات. إضافة 1VPN كانت على الجهاز ده وقت الاختراق.' : 'الإضافة دي تقدر تتحكم في اتصالك بكل المواقع.', fix: { by: 'user', ar: 'شيلها من صفحة الإضافات لو مش محتاجها' } });
    }
  }

  // Cracked software lying in common folders (listing only, nothing is opened).
  if (opts.crackScan !== false) {
    const { analyzeArchive, isArchive } = require('./archive');
    const folders = [path.join(os.homedir(), 'Downloads'), path.join(os.homedir(), 'Desktop'), ...(opts.extraFolders || [])];
    const hits = [];
    for (const dir of folders) {
      let files = []; try { files = fs.readdirSync(dir).filter(isArchive).slice(0, 300); } catch { continue; }
      for (const f of files) {
        try { const r = await analyzeArchive(path.join(dir, f), { checkSignatures: false }); if (r.verdict === 'critical' || r.verdict === 'danger') hits.push({ file: path.join(dir, f), verdict: r.verdict, why: (r.signals.sort((a, b) => b.weight - a.weight)[0] || {}).ar }); } catch { }
      }
    }
    if (hits.length) add({ id: 'cracked', severity: 'danger', title: `${hits.length} ملف مضغوط شكله برامج مكركة أو ملغمة`, detail: hits.slice(0, 8).map((h) => '• ' + path.basename(h.file)).join('\n'), files: hits, fix: { by: 'kguard', action: 'quarantine-files', ar: 'K Guard يعزلهم' } });

    // Cracked games and programs already unpacked or installed.
    const { findCracked } = require('./cracked');
    const roots = [...new Set([...folders, ...defaultCrackRoots()])];
    const keptList = (Array.isArray(settings.keptCracked) ? settings.keptCracked : []).map((k) => String(k).toLowerCase().replace(/\\+$/, ''));
    const isKept = (g) => keptList.some((k) => { const f = String(g.folder).toLowerCase(); return f === k || f.startsWith(k + '\\'); });
    const found = findCracked(roots);
    const kept = found.filter(isKept), games = found.filter((g) => !isKept(g));
    if (kept.length) add({ id: 'cracked-kept', severity: 'info', title: `${kept.length} لعبة مكركة إنت قررت تحتفظ بيها`, detail: kept.slice(0, 10).map((g) => `• ${g.folder}`).join('\n') + '\n\nK Guard سايبهم، بس بيراقبهم: أول مرة كل لعبة تشتغل هيسألك، ولو لعبة منهم حاولت تقرا الباسوردات أو تشغّل أوامر مخفية هيقتلها فورًا.', folders: kept });
    if (games.length) add({ id: 'cracked-installed', severity: 'danger', title: `${games.length} لعبة أو برنامج مكرك على الجهاز`, detail: games.slice(0, 10).map((g) => `• ${g.folder}`).join('\n') + '\n\nالنسخ المكركة الملغمة بتشتغل عادي وهي بتسرق في الخلفية. الأمان إنك تمسحها، ولو محتاج حاجة منها اشتريها أو نزّل النسخة المجانية الرسمية.', folders: games, fix: { by: 'user', ar: 'امسح الفولدرات دي (K Guard هيسألك قبل ما أي برنامج منها يشتغل)' } });
  }

  const order = { critical: 0, danger: 1, warn: 2, info: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);
  const score = Math.max(0, 100 - findings.reduce((s, f) => s + ({ critical: 25, danger: 10, warn: 4, info: 0 }[f.severity]), 0));
  const result = { time: new Date().toISOString(), score, findings, posture: p };
  writeJson(path.join(DATA_DIR, 'last-scan.json'), result);
  record('scan', 'info', { score, count: findings.length });
  return result;
}

module.exports = { run, ASR, versionLess, extensions, chromeProfiles };
