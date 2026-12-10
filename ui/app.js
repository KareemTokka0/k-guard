'use strict';
// K Guard dashboard. Talks only to the local agent; the token comes in the URL fragment (never sent over HTTP).
const HASH = new URLSearchParams(location.hash.slice(1));
const TOKEN = (HASH.get('t') || '').replace(/[^0-9a-z]/gi, '') || sessionStorage.getItem('kgt') || '';
if (HASH.get('t')) { try { sessionStorage.setItem('kgt', TOKEN); } catch { } history.replaceState(null, '', location.pathname); }
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEV = { critical: 'خطير جدًا', danger: 'خطير', warn: 'تحذير', info: 'معلومة', ok: 'تمام' };
const ic = (name, cls = '') => `<svg class="${cls}"><use href="#i-${name}"/></svg>`;
const sevOf = (s) => (s === 'error' ? 'warn' : s || 'info');
const nf = (n) => Number(n || 0).toLocaleString('en-US');

async function api(path, body) {
  const r = await fetch('/api/' + path, { method: body ? 'POST' : 'GET', headers: { 'x-kg-token': TOKEN, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.status);
  return r.json();
}
const act = (name, args) => api('action', { name, args });
function toast(msg) { const t = $('#toast'); t.textContent = msg; t.hidden = false; clearTimeout(toast.t); toast.t = setTimeout(() => { t.hidden = true; }, 4500); }
const when = (iso) => { if (!iso) return '--'; const d = new Date(iso); const s = (Date.now() - d) / 1000; if (s < 60) return 'دلوقتي'; if (s < 3600) return `من ${Math.floor(s / 60)} دقيقة`; if (s < 86400) return `من ${Math.floor(s / 3600)} ساعة`; if (s < 7 * 86400) return `من ${Math.floor(s / 86400)} يوم`; return d.toLocaleDateString('ar-EG'); };

// Shared markup (vault.js uses these too).
function layerHTML(name, st, desc, icon) {
  const label = { on: 'شغالة', off: 'مقفولة', part: 'جزئيًا' }[st] || '';
  return `<div class="layer ${st}"><span class="lic">${ic(icon || 'shield')}</span><div><b>${esc(name)}</b><small>${esc(desc)}</small><span class="st ${st}">${label}</span></div></div>`;
}
function findingHTML({ sev, icon, title, body, note, acts, cls = '' }) {
  const s = sevOf(sev);
  return `<div class="finding ${s} ${cls}"><span class="sevic">${ic(icon || (s === 'ok' ? 'check' : 'alert'))}</span><div><b>${title}</b>${body ? `<p>${body}</p>` : ''}${note ? `<div class="fixnote">${note}</div>` : ''}</div><div class="acts">${acts || ''}</div></div>`;
}

// ---------- theme ----------
const store = { get: (k) => { try { return localStorage.getItem(k); } catch { return null; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch { } } };
function applyTheme(t) {
  if (t === 'dark' || t === 'light') document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme;
  $$('#themePick .chip').forEach((c) => c.classList.toggle('active', c.dataset.theme === (t || 'auto')));
}
applyTheme(store.get('kg-theme') || 'dark');
function applyAccent(a) {
  if (a === 'orange' || a === 'gold') document.documentElement.dataset.accent = a; else delete document.documentElement.dataset.accent;
  $$('#accentPick .chip').forEach((c) => c.classList.toggle('active', c.dataset.accent === (a || 'emerald')));
}
applyAccent(store.get('kg-accent') || 'emerald');

// ---------- navigation ----------
function go(tab) {
  if (!$('#' + tab)) return;
  $$('.tab').forEach((x) => x.classList.toggle('active', x.dataset.tab === tab));
  $$('.page').forEach((x) => x.classList.toggle('active', x.id === tab));
  window.scrollTo({ top: 0 });
  if (tab === 'scanpage') { scanRefresh(); usbRefresh(); }
  if (tab === 'events') renderEvents();
  if (tab === 'browser') brRefresh();
}

let status = null; let events = []; let stats = null; let mp = null; let mpAt = 0;
async function refresh() {
  try { status = await api('status'); } catch (e) {
    $('#hero').dataset.state = 'bad'; $('#heroTitle').textContent = 'مش قادر أوصل لـ K Guard';
    $('#heroSub').textContent = 'اقفل الصفحة وافتحها تاني من أيقونة K Guard جنب الساعة.'; return;
  }
  $('#ver').textContent = 'نسخة ' + status.version;
  if (Date.now() - mpAt > 10 * 60000) { mpAt = Date.now(); act('mp-info').then((x) => { mp = x; renderHero(); }).catch(() => {}); }
  renderHero(); renderModules(); renderLayers(); renderFindings(); renderQuarantine(); renderSettings(); renderGame();
  $('#scanPip').hidden = !status.scan;
  try { events = await api('events?limit=400'); } catch { events = []; }
  renderFeed($('#recent'), events.filter((e) => important(e)).slice(0, 6));
  if ($('#events').classList.contains('active')) renderEvents();
  if (!stats || Date.now() - stats.at > 60000) act('stats').then((s) => { stats = { ...s, at: Date.now() }; renderStats(); }).catch(() => {});
}

// ---------- home ----------
function heroState() {
  const s = status; const f = (s.lastScan && s.lastScan.findings) || [];
  const serious = f.filter((x) => x.severity === 'critical' || x.severity === 'danger').length;
  const warn = f.filter((x) => x.severity === 'warn').length;
  const sys = s.systemService && s.systemService.alive;
  if (!s.hardened) return { state: 'attention', eyebrow: 'الحماية ناقصة', title: 'الحماية الكاملة لسه مقفولة', sub: 'حرّاس K Guard شغالين، بس أسلحة ويندوز المتقدمة (قواعد ASR، الحماية من الفدية، حماية الشبكة) وخدمة حماية الباسوردات لسه ما اتفعّلتش.', cta: ['شغّل الحماية الكاملة', harden], hint: true };
  if (!sys) return { state: 'bad', eyebrow: 'في خطر', title: 'خدمة النظام واقفة', sub: 'حماية الباسوردات والجدار الناري الذكي وطُعم الفدية شغالين من خدمة النظام، وهي مش بترد دلوقتي. أعد تشغيل الجهاز، ولو فضلت كده سطّب K Guard تاني.', cta: ['افحص الجهاز', () => startScan('quick')] };
  if (s.scan) return { state: 'good', eyebrow: 'محمي', title: 'جهازك محمي، والفحص شغال', sub: `Defender بيفحص دلوقتي (${scanName(s.scan.type)}). تقدر تكمّل شغلك عادي.`, cta: ['تابع الفحص', () => go('scanpage')] };
  if (serious) return { state: s.lastScan.score < 50 ? 'bad' : 'attention', eyebrow: 'محتاج انتباهك', title: `فيه ${serious} حاجة خطر محتاجة تتصلح`, sub: 'كل واحدة مكتوب جنبها هي إيه وإزاي تتصلح. الأخطر الأول.', cta: ['شوفهم', () => $('#findings').scrollIntoView({ behavior: 'smooth', block: 'start' })] };
  return { state: 'good', eyebrow: 'محمي', title: 'جهازك محمي', sub: `كل طبقات الحماية شغالة.${warn ? ` فيه ${warn} ملاحظة صغيرة تحت.` : ''}${s.gameMode && s.gameMode.active ? ' وضع الألعاب شغال: K Guard ساكت لحد ما تخلّص.' : ''}`, cta: ['افحص الجهاز', () => startScan('quick')] };
}
let heroCta = null;
function renderHero() {
  const h = heroState(); const s = status.lastScan;
  const hero = $('#hero'); hero.dataset.state = h.state;
  $('#heroEyebrow').textContent = h.eyebrow; $('#heroTitle').textContent = h.title; $('#heroSub').textContent = h.sub;
  $('#heroCta').textContent = h.cta[0]; heroCta = h.cta[1];
  $('#hardenHint').hidden = !h.hint;
  const score = s ? s.score : null;
  $('#score').textContent = score == null ? '--' : score;
  $('#scoreBar').style.strokeDashoffset = 553 - (553 * (score || 0)) / 100;
  $('#factScan').textContent = s ? when(s.time) : 'لسه';
  $('#factMode').textContent = status.mode === 'strict' ? 'صارم' : 'مراقبة بس';
  $('#factSigs').textContent = mp ? (mp.sigAge === 0 ? 'محدّثة النهارده' : mp.sigAge == null ? '--' : `من ${mp.sigAge} يوم`) : '--';
}
function renderStats() {
  if (!stats) return;
  $('#stStops').textContent = nf(stats.stops); $('#stChecks').textContent = nf(stats.checks); $('#stUsb').textContent = nf(stats.usb);
  const max = Math.max(1, ...stats.days.map((d) => d.checks + d.stops));
  const dn = ['أحد', 'اتنين', 'تلات', 'أربع', 'خميس', 'جمعة', 'سبت'];
  $('#stBars').innerHTML = stats.days.map((d) => { const v = d.checks + d.stops; return `<div title="${esc(d.date)}: ${v}"><i class="${d.stops ? 'hasStop' : ''}" style="height:${Math.max(3, Math.round((v / max) * 40))}px"></i><span>${dn[new Date(d.date + 'T12:00').getDay()]}</span></div>`; }).join('');
}
function coreLayers() {
  const sys = (status.systemService || {}).alive;
  return [
    ['حارس العمليات', status.procMode ? 'on' : 'part', status.procMode === 'trace' ? 'بيشوف كل برنامج لحظة ما يبدأ، ويوقف سلاسل الهجوم' : status.procMode ? 'بيشوف كل برنامج خلال نص ثانية' : 'بيبدأ...', 'bolt'],
    ['حماية الباسوردات', sys ? 'on' : 'off', sys ? 'أي برنامج غير المتصفح يلمس باسوردات كروم بيتقتل' : 'محتاجة خدمة النظام', 'key'],
    ['طُعم برامج الفدية', sys ? 'on' : 'off', 'أي برنامج يلمس ملفات "K Guard - do not touch" بيتقتل', 'flame'],
    ['الجدار الناري الذكي', sys ? 'on' : 'off', 'بيقطع البرامج اللي بتبعت بيانات لبوتات تليجرام وديسكورد', 'net']
  ];
}
function renderModules() { $('#modules').innerHTML = coreLayers().map((l) => layerHTML(...l)).join(''); }
function renderLayers() {
  const L = coreLayers().concat([
    ['حارس التنزيلات', 'on', 'بيفحص أي ملف مضغوط أو برنامج أول ما ينزل', 'down'],
    ['حارس الفلاشات', 'on', 'بيفحص أي فلاشة أول ما تدخل، وبيمسك فيروس الاختصارات', 'usb'],
    ['حارس التشغيل التلقائي', 'on', 'بيراقب أي برنامج يحاول يشتغل لوحده مع الجهاز', 'refresh'],
    ['حارس الفولدرات المخفية', 'on', 'بيدوّر على أدوات برامج السرقة في AppData', 'file'],
    ['حارس الكاميرا والمايك', 'on', 'أي برنامج مجهول يشغّلهم من وراك بيتقفل', 'cam'],
    ['أسلحة ويندوز المتقدمة', status.hardened ? 'on' : 'off', status.hardened ? '18 قاعدة ASR والحماية من الفدية وحماية الشبكة' : 'مقفولة: محتاجة الحماية الكاملة', 'shield'],
    ['DNS بيفلتر المواقع', status.hardened ? 'on' : 'off', 'Quad9 مشفّر: بيمنع مواقع التصيد قبل ما تفتح', 'net'],
    ['وضع الحماية', status.mode === 'strict' ? 'on' : 'part', status.mode === 'strict' ? 'صارم: بيمنع ويسأل' : 'مراقبة بس: مش بيمنع', 'lock']
  ]);
  $('#layers').innerHTML = L.map((l) => layerHTML(...l)).join('');
}
function renderFindings() {
  const all = (status.lastScan && status.lastScan.findings) || [];
  const f = all.filter((x) => x.severity !== 'info' || x.id === 'sac' || x.id === 'cracked-kept');
  const rank = { critical: 0, danger: 1, warn: 2, info: 3 };
  f.sort((a, b) => (rank[a.severity] ?? 3) - (rank[b.severity] ?? 3));
  $('#findCount').textContent = f.filter((x) => x.severity !== 'info').length || '';
  if (!status.lastScan) { $('#findings').innerHTML = '<div class="empty">الكشف الأول بيشتغل...</div>'; return; }
  if (!f.length) { $('#findings').innerHTML = `<div class="empty good">${ic('check')} مفيش حاجة محتاجة انتباهك.</div>`; return; }
  $('#findings').innerHTML = f.map((x, i) => {
    const fix = x.fix || {};
    const btn = fix.by === 'kguard' ? `<button class="small primary" data-fix="${i}">صلّحها</button>` : fix.by === 'admin' && !status.hardened ? '<button class="small" data-harden>الحماية الكاملة</button>' : '';
    return findingHTML({ sev: x.severity, title: esc(x.title), body: x.detail ? esc(x.detail) : '', note: fix.ar && fix.by !== 'kguard' ? 'الحل: ' + esc(fix.ar) : '', acts: btn });
  }).join('');
  $$('#findings [data-fix]').forEach((b) => b.addEventListener('click', async () => {
    const x = f[Number(b.dataset.fix)]; b.disabled = true;
    try { await act(x.fix.action, { files: (x.files || []).map((h) => h.file) }); toast('اتصلحت'); await act('scan'); refresh(); } catch (e) { toast('حصلت مشكلة: ' + e.message); b.disabled = false; }
  }));
  $$('#findings [data-harden]').forEach((b) => b.addEventListener('click', harden));
}

// ---------- events ----------
const TYPE_IC = { process: 'bolt', download: 'down', file: 'file', persistence: 'refresh', credential: 'key', defender: 'shield', protection: 'shield', privacy: 'cam', ransomware: 'flame', network: 'net', usb: 'usb', scan: 'scan', vault: 'lock', quarantine: 'box', engine: 'gear', decision: 'game', updates: 'refresh', settings: 'gear', 'lan-scan': 'net', fix: 'check', browser: 'browser', uninstall: 'trash', kfamily: 'check' };
function important(e) { return (e.severity !== 'info' && e.type !== 'engine') || e.type === 'usb' || (e.type === 'scan' && e.action === 'defender-done'); }
function describe(e) {
  const r = (e.reasons || e.signals || []).filter((x) => x && (x.weight == null || x.weight > 0))[0];
  const why = r ? r.ar : '';
  const name = e.name || (e.path || e.file || e.target || e.process || '').split('\\').pop();
  const map = {
    'process:killed': ['K Guard وقّف هجوم وقتل البرنامج', why], 'process:blocked': ['K Guard منع برنامج', why],
    'process:user-allowed': ['إنت سمحت لبرنامج يشتغل', why], 'process:audit': ['برنامج مشبوه (وضع المراقبة)', why],
    'process:logged': ['المتصفح اتفتح بالتحكم الآلي على بروفايل جديد فاضي (مفيش خطر)', why],
    'download:quarantined': ['ملف خطير اتعزل أول ما نزل', why], 'download:warned': ['ملف مشبوه في التنزيلات', why], 'download:checked': ['ملف اتفحص وطلع سليم', ''],
    'file:quarantined': ['ملف خبيث في فولدر مخفي اتعزل', why], 'file:reported': ['ملف مشبوه في فولدر مخفي', why],
    'persistence:removed': ['برنامج كان بيشتغل لوحده اتشال', why], 'persistence:quarantined': ['اختصار تشغيل تلقائي اتعزل', why],
    'persistence:disabled': ['مهمة مجدولة مشبوهة اتقفلت', why], 'persistence:reported': ['برنامج جديد بيشتغل لوحده مع الجهاز', why], 'persistence:new': ['برنامج جديد بيشتغل مع الجهاز', ''],
    'credential:killed': ['K Guard منع سرقة باسوردات', why], 'defender:detected': ['Defender لقى برنامج خبيث', why], 'defender:acted': ['Defender تعامل مع برنامج خبيث', why],
    'defender:asr-block': ['قاعدة حماية منعت برنامج', why], 'defender:cfa-block': ['برنامج اتمنع من تعديل فولدر محمي', why],
    'protection:exclusion-removed': ['استثناء مشبوه في Defender اتشال', why], 'protection:reapplied': ['الحماية اتقفلت ورجعت تاني', why],
    'protection:auto-trusted': ['برنامج موثوق اتسمح له بعد تحديثه', e.signer || ''], 'protection:asr-noise': ['ويندوز لمس حماية الباسوردات (طبيعي)', ''],
    'protection:asr-blocked': ['Defender منع برنامج بقاعدة حماية', why], 'protection:cfa-blocked': ['برنامج اتمنع من تعديل فولدر محمي', why],
    'privacy:killed': ['K Guard قفل برنامج بيتجسس بالكاميرا أو المايك', why], 'privacy:unsigned-use': ['برنامج مش معروف شغّل الكاميرا أو المايك', why],
    'privacy:first-use': ['برنامج شغّل الكاميرا أو المايك لأول مرة', why], 'privacy:used': [e.cap === 'webcam' ? 'برنامج استخدم الكاميرا' : 'برنامج استخدم المايك', e.signer || ''],
    'ransomware:killed': ['K Guard وقّف برنامج فدية', why], 'ransomware:bait-touched-by-user': ['إنت لمست ملف طُعم الفدية، واترجع مكانه', ''],
    'network:kill+block': ['K Guard قطع برنامج بيسرّب بيانات وقفل عليه النت', why], 'network:kill': ['K Guard قتل برنامج بيسرّب بيانات', why],
    'network:block': ['K Guard قفل النت على برنامج مشبوه', why], 'network:alert': ['برنامج بيبعت بيانات لموقع مشبوه', why],
    'settings:user-unblocked-net': ['إنت فتحت النت لبرنامج', why], 'settings:user-allowed-asr': ['إنت سمحت لبرنامج', why], 'settings:user-allowed-cfa': ['إنت سمحت لبرنامج يعدّل الفولدرات المحمية', why],
    'quarantine:restored': ['ملف رجع من العزل', ''], 'quarantine:quarantined': ['ملف اتعزل', e.reason || ''],
    'usb:inserted': [`فلاشة دخلت: ${e.label || e.drive || ''}`, e.findings ? why : 'اتفحصت وطلعت نضيفة'], 'usb:cleaned': [`الفلاشة ${e.drive || ''} اتنضفت`, `${e.quarantined || 0} ملف فيروس اتعزل، ${e.unhidden || 0} فولدر رجع ظاهر`],
    'scan:defender-start': [`بدأ ${scanName(e.scan)}`, e.path || ''], 'scan:defender-done': [`${scanName(e.scan)} خلص${e.threats ? `: لقى ${e.threats}` : ': مفيش حاجة'}`, why || (e.minutes != null ? `خد ${e.minutes} دقيقة` : '')],
    'decision:held-game-mode': ['اتمنع وانت بتلعب', why],
    'uninstall:vendor-done': [`اتشال: ${e.name || ''}`, e.leftovers ? `لقى ${e.leftovers} حاجة فاضلة` : ''], 'uninstall:cleaned': [`اتنضّفت بواقي ${e.name || ''}`, `${e.removed || 0} حاجة اتشالت ومتحفوظة نسخة منها`],
    'settings:exception-added': ['إنت عملت استثناء', why], 'settings:exception-removed': ['استثناء اتشال', ''],
    'kfamily:installer-trusted': [`K Downloader ${e.version || ''} الرسمي اتأكد منه واتسمح له`, why],
    'browser:extension': [`إضافة خطر في ${e.browserName || 'المتصفح'}: ${e.name || ''}`, why], 'browser:shortcut': ['اختصار المتصفح اتلعب فيه', why],
    'settings:browser-shield-on': ['مانع الإعلانات اتسطب في كروم', ''], 'settings:user-trusted-extension': ['إنت قلت إن إضافة بتاعتك', why], 'updates:checked': [`تحديثات البرامج: ${e.count || 0} برنامج قديم`, e.risky ? `${e.risky} منهم مهم` : '']
  };
  const m = map[`${e.type}:${e.action}`];
  if (m) return { title: m[0], why: m[1], name: e.type === 'usb' || e.type === 'scan' ? '' : name };
  if (e.type === 'engine') return { title: { 'game mode on': 'وضع الألعاب اشتغل', 'game mode off': 'وضع الألعاب خلص' }[e.message] || e.message || 'K Guard', why: e.app || '', name: '' };
  if (e.type === 'scan') return { title: `كشف الأمان: ${e.score}/100`, why: `${e.count} ملاحظة`, name: '' };
  if (e.type === 'vault') return { title: { 'vault-created': 'الخزنة اتعملت', unlocked: 'الخزنة اتفتحت', locked: 'الخزنة اتقفلت', 'unlock-failed': `محاولة فتح الخزنة بباسورد غلط (${e.attempts})`, 'breach-check': `فحص التسريب: ${e.breached} متسرّب من ${e.checked}`, 'chrome-import': `استيراد من كروم: ${e.imported} باسورد`, 'session-refused': 'طلب قراءة للخزنة اترفض' }[e.action] || 'الخزنة', why: '', name: '' };
  if (e.type === 'lan-scan') return { title: `فحص الشبكة: ${e.devices} جهاز`, why: e.newDevices ? `${e.newDevices} جهاز جديد` : '', name: '' };
  return { title: `${e.type} ${e.action || ''}`, why, name };
}
function renderFeed(el, list) {
  if (!list.length) { el.innerHTML = '<div class="empty">مفيش حاجة لسه.</div>'; return; }
  el.innerHTML = list.map((e) => {
    const d = describe(e); const s = sevOf(e.severity);
    const allow = e.type === 'defender' && (e.action === 'asr-block' || e.action === 'cfa-block') && e.path ? `<button class="small ghost" data-allow="${esc(e.action.slice(0, 3))}" data-file="${esc(e.path)}">ده برنامج سليم، اسمح له</button>` : '';
    return `<div class="ev ${s}"><span class="evic">${ic(TYPE_IC[e.type] || 'alert')}</span><div><b>${esc(d.title)}${d.name ? ' — ' + esc(d.name) : ''}</b>${d.why ? `<div class="why">${esc(d.why)}</div>` : ''}${(e.path || e.file) && e.type !== 'usb' ? `<div class="path">${esc(e.path || e.file)}</div>` : ''}${allow}</div><span class="t">${when(e.time)}</span></div>`;
  }).join('');
  el.querySelectorAll('[data-allow]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm('هتسمح للبرنامج ده بموافقة ويندوز:\n' + b.dataset.file + '\n\nاعمل كده بس لو إنت متأكد إنه سليم. K Guard هيفضل يراقب أي حاجة يعملها.')) return;
    b.disabled = true; b.textContent = 'مستني موافقة ويندوز...';
    const r = await act('allow-blocked', { kind: b.dataset.allow, file: b.dataset.file }).catch((e) => ({ ok: false, reason: e.message }));
    toast(r.ok ? 'اتسمح له. جرّب تشغّله تاني' : r.declined ? 'اتلغت' : 'ما اتسمحش: ' + (r.reason || ''));
    b.textContent = r.ok ? 'اتسمح له' : 'ده برنامج سليم، اسمح له'; b.disabled = !!r.ok;
  }));
}
let evFilter = 'important';
function renderEvents() {
  const f = { important, all: () => true, download: (e) => e.type === 'download' || e.type === 'quarantine', network: (e) => e.type === 'network' || e.type === 'lan-scan', usb: (e) => e.type === 'usb', scan: (e) => e.type === 'scan' }[evFilter] || important;
  renderFeed($('#allEvents'), events.filter(f).slice(0, 250));
}

// ---------- quarantine / settings ----------
function renderQuarantine() {
  const q = status.quarantine || [];
  $('#qCount').textContent = q.length || '';
  if (!q.length) { $('#qList').innerHTML = `<div class="empty good">${ic('check')} مفيش ملفات معزولة.</div>`; return; }
  $('#qList').innerHTML = q.map((m) => findingHTML({ sev: 'danger', icon: 'box', title: esc(m.name), body: `<span class="path">${esc(m.original)}</span>${when(m.time)} • ${esc(m.reason || '')}`, acts: `<button class="small ghost" data-restore="${esc(m.id)}">رجّعه</button><button class="small danger-outline" data-del="${esc(m.id)}">امسحه</button>` })).join('');
  $$('#qList [data-restore]').forEach((b) => b.addEventListener('click', async () => { if (!confirm('متأكد؟ الملف ده اتعزل لأنه خطر.')) return; b.disabled = true; const r = await act('restore', { id: b.dataset.restore }).catch((e) => ({ ok: false, reason: e.message })); toast(r.ok ? 'الملف رجع مكانه' : 'ما اترجعش'); refresh(); }));
  $$('#qList [data-del]').forEach((b) => b.addEventListener('click', async () => { if (!confirm('الملف هيتمسح نهائي. تمام؟')) return; await act('delete-quarantined', { id: b.dataset.del }); refresh(); }));
}
function renderSettings() {
  $$('input[name=mode]').forEach((r) => { r.checked = r.value === status.mode; });
  $('#watchList').textContent = (status.watching || []).join('\n');
  $('#protectList').textContent = 'Documents, Pictures, Videos, Music, Desktop' + (status.protectFolders && status.protectFolders.length ? '\n' + status.protectFolders.join('\n') : '');
}

// ---------- game mode ----------
function renderGame() {
  const g = status.gameMode || {}; const b = $('#gameBtn');
  b.setAttribute('aria-pressed', g.active ? 'true' : 'false');
  $('#gameSub').textContent = g.active ? (g.manualUntil ? `شغال لحد ${new Date(g.manualUntil).toLocaleTimeString('ar-EG', { hour: 'numeric', minute: '2-digit' })}` : `شغال: ${g.app || 'شاشة كاملة'}`) : g.auto ? 'تلقائي مع الألعاب' : 'مقفول';
  $('#gameAuto').checked = g.auto !== false;
  $('#gameOff').hidden = !g.manualUntil;
}
async function gameToggle() {
  const g = (status && status.gameMode) || {};
  if (g.manualUntil) { await act('game-mode', { minutes: 0 }); toast('وضع الألعاب اتقفل'); }
  else if (g.active) { toast('وضع الألعاب شغال لوحده عشان فيه لعبة أو فيلم شاشة كاملة. هيقفل لما تقفلها.'); return; }
  else { await act('game-mode', { minutes: 180 }); toast('وضع الألعاب شغال 3 ساعات: مفيش أي شباك هيقاطعك، والحماية شغالة'); }
  refresh();
}

// ---------- scans ----------
const scanName = (t) => ({ quick: 'الفحص السريع', full: 'الفحص الكامل', custom: 'فحص المكان المختار' }[t] || 'الفحص');
const SCAN_DESC = { quick: 'بيفحص الذاكرة وأماكن التشغيل التلقائي والفولدرات اللي برامج السرقة بتستخدمها.', full: 'كل ملف على كل الدرايفات. الجهاز ممكن يبقى أبطأ شوية لحد ما يخلص.', custom: 'اكتب مسار ملف أو فولدر أو درايف (زي E:\\) وK Guard هيخلّي Defender يفحصه.' };
let scanMode = 'quick'; let scanTick = null; let scanState = null;
function pickMode(m) {
  scanMode = m;
  $$('.mode').forEach((b) => { b.classList.toggle('active', b.dataset.scan === m); b.setAttribute('aria-checked', b.dataset.scan === m); });
  if (!(scanState && scanState.running)) { $('#scanTitle').textContent = scanName(m); $('#scanDesc').textContent = SCAN_DESC[m]; }
  $('#pathRow').hidden = m !== 'custom';
}
const SCAN_ERR = { 'scan-path': 'اكتب مسار كامل زي D:\\Downloads\\file.zip', 'scan-missing': 'المسار ده مش موجود', 'scan-busy': 'فيه فحوصات كتير مستنية', 'scan-type': 'نوع فحص مش معروف' };
async function startScan(type, p) {
  try {
    const r = await act('mp-scan', { type, path: p });
    toast(r.already ? 'الفحص ده شغال بالفعل' : r.queued && r.queued.length ? 'الفحص اتحط في الدور بعد اللي شغال' : `${scanName(type)} بدأ`);
    go('scanpage'); scanRefresh(); refresh();
  } catch (e) { toast(SCAN_ERR[e.message] || 'ما بدأش: ' + e.message); }
}
const mmss = (s) => `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
async function scanRefresh() {
  try { scanState = await act('mp-status'); } catch { return; }
  const run = scanState.running; const last = scanState.last; const v = $('#scanVisual');
  v.classList.toggle('running', !!run); v.classList.toggle('done', !run && !!last && !last.threats.length && last.status === 'done'); v.classList.toggle('bad', !run && !!last && (last.threats.length > 0));
  $('#scanGo').disabled = false;
  if (run) {
    $('#scanTitle').textContent = scanName(run.type) + ' شغال'; $('#scanDesc').textContent = run.path ? run.path : 'Defender بيفحص. تقدر تقفل الصفحة، K Guard هيقولك النتيجة.';
    $('#scanState').textContent = 'بيفحص'; $('#scanTime').textContent = mmss(run.seconds);
    $('#scanGo').textContent = 'افحص حاجة تانية بعده';
    clearInterval(scanTick); let s = run.seconds; scanTick = setInterval(() => { s++; $('#scanTime').textContent = mmss(s); }, 1000);
    $('#scanResult').innerHTML = scanState.queued.length ? `<div class="muted small">مستني في الدور: ${scanState.queued.map((q) => esc(scanName(q.type))).join('، ')}</div>` : '';
  } else {
    clearInterval(scanTick); $('#scanGo').textContent = 'ابدأ الفحص';
    $('#scanTitle').textContent = scanName(scanMode); $('#scanDesc').textContent = SCAN_DESC[scanMode];
    if (last) {
      $('#scanTime').textContent = mmss(last.seconds); $('#scanState').textContent = last.threats.length ? 'لقى حاجات' : last.status === 'done' ? 'نضيف' : 'ما كملش';
      $('#scanResult').innerHTML = last.threats.length
        ? last.threats.map((t) => findingHTML({ sev: 'critical', icon: 'shield', title: esc(t.threat || 'برنامج خبيث'), body: `<span class="path">${esc((t.resources || []).slice(0, 3).join('\n'))}</span>`, note: t.done ? 'Defender اتعامل معاه (اتعزل أو اتمسح)' : 'Defender ما قدرش يشيله لوحده: افتح Windows Security' })).join('')
        : findingHTML({ sev: last.status === 'done' ? 'ok' : 'warn', title: last.status === 'done' ? `${scanName(last.type)} خلص، ومفيش أي حاجة خبيثة` : `${scanName(last.type)} ما كملش`, body: `${when(last.ended)}${last.path ? ' • ' + esc(last.path) : ''}${last.error ? ' • ' + esc(last.error) : ''}` });
    } else { $('#scanTime').textContent = '00:00'; $('#scanState').textContent = 'جاهز'; $('#scanResult').innerHTML = ''; }
  }
  renderFeed($('#scanHistory'), events.filter((e) => e.type === 'scan' && (e.action === 'defender-done' || e.score != null)).slice(0, 8));
}
async function usbRefresh() {
  let list = []; try { list = await act('usb-list'); } catch { }
  if (!list.length) { $('#usbList').innerHTML = `<div class="empty">${ic('usb', 'ic')} مفيش فلاشة متوصلة دلوقتي.</div>`; return; }
  $('#usbList').innerHTML = list.map((r) => {
    const gb = r.size ? (r.size / 1073741824).toFixed(1) + ' GB' : '';
    const bad = r.verdict === 'critical' || r.verdict === 'danger';
    const def = { pending: 'Defender لسه بيفحصها', clean: 'Defender فحصها: نضيفة', threats: `Defender لقى ${(r.threats || []).length} حاجة`, failed: 'فحص Defender ما كملش', skipped: '' }[r.defender] || '';
    const body = (r.findings.length ? r.findings.map((f) => '• ' + esc(f.ar)).join('<br>') : 'مفيش فيروس اختصارات ولا ملفات تشغيل تلقائي.') + (def ? `<br><span class="muted">${esc(def)}</span>` : '');
    return findingHTML({ sev: bad ? r.verdict : r.verdict === 'warn' ? 'warn' : 'ok', icon: 'usb', title: `${esc(r.label || 'فلاشة')} <span class="muted">(${esc(r.drive)} ${esc(gb)})</span>`, body, acts: (bad ? `<button class="small danger" data-clean="${esc(r.drive)}">نضّف الفلاشة</button>` : '') + `<button class="small ghost" data-rescan="${esc(r.drive)}">افحصها تاني</button>` });
  }).join('');
  $$('#usbList [data-clean]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm('K Guard هينقل ملفات الفيروس (الاختصارات المزيّفة والسكريبتات) للعزل، ويرجّع فولدراتك المتخبية ظاهرة. ملفاتك نفسها مش هتتلمس. نكمّل؟')) return;
    b.disabled = true; b.textContent = 'بينضّف...';
    try { const r = await act('usb-clean', { drive: b.dataset.clean }); toast(`اتنضفت: ${r.quarantined.length} ملف فيروس اتعزل، ${r.unhidden.length} فولدر رجع ظاهر`); } catch (e) { toast('ما اتنضفتش: ' + e.message); }
    usbRefresh(); refresh();
  }));
  $$('#usbList [data-rescan]').forEach((b) => b.addEventListener('click', async () => { b.disabled = true; await act('usb-recheck', { drive: b.dataset.rescan }).catch(() => {}); usbRefresh(); }));
}

// ---------- browser ----------
let br = null;
async function brRefresh() {
  try { br = await act('browser-status'); } catch { return; }
  const issues = br.extensions.filter((x) => x.severity === 'critical' || x.severity === 'danger').length + br.shortcuts.length;
  $('#brCount').textContent = issues || '';
  $('#extCount').textContent = br.extensions.filter((x) => x.severity !== 'ok').length || '';
  const on = br.shield;
  $('#shieldCard').classList.toggle('on', on);
  $('#shieldBtn').textContent = on ? 'شغال' : 'شغّل مانع الإعلانات';
  $('#shieldBtn').disabled = on; $('#shieldBtn').hidden = on;
  $('#shieldSt').className = 'st ' + (on ? 'on' : 'off'); $('#shieldSt').textContent = on ? 'شغال في كروم: الإعلانات والتتبع مقفولين' : 'مقفول';
  const blockers = br.extensions.filter((x) => /adblock|ad block|poper|pop.?up blocker|ublock|adguard|ghostery/i.test(x.name));
  $('#brLayers').innerHTML = [
    layerHTML('مانع الإعلانات والتتبع', on ? 'on' : 'off', on ? 'uBlock Origin Lite متثبّت في كروم' : 'مش متسطب', 'eye-off'),
    layerHTML('حفظ الباسوردات في المتصفح', br.lockdown ? 'on' : 'part', br.lockdown ? 'مقفول: الباسوردات في K Vault بس' : 'لسه شغال: اقفله من صفحة الباسوردات', 'key'),
    layerHTML('اختصارات المتصفح', br.shortcuts.length ? 'off' : 'on', br.shortcuts.length ? `${br.shortcuts.length} اختصار اتلعب فيه` : 'سليمة: محدش زرع إضافة مخفية', 'browser')
  ].join('');
  const shortcuts = br.shortcuts.map((s) => findingHTML({ sev: 'critical', icon: 'browser', title: 'اختصار متصفح بيشغّل حاجة مخفية', body: `${esc(s.ar)}<span class="path">${esc(s.file)}</span><span class="path">${esc(s.args)}</span>`, note: 'امسح الاختصار ده واعمل واحد جديد من قايمة ابدأ، وبعدها افحص الجهاز فحص كامل' })).join('');
  const dupNote = on && blockers.length ? findingHTML({ sev: 'warn', icon: 'eye-off', title: `عندك ${blockers.length} مانع إعلانات تاني`, body: `${blockers.map((b) => esc(b.name)).join('، ')}: مانع K Guard بيعمل شغلهم، وأكتر من مانع بيبطّأ المتصفح وبيبوّظ مواقع. امسحهم من chrome://extensions.` }) : '';
  $('#extList').innerHTML = shortcuts + dupNote + (br.extensions.length ? br.extensions.map((x) => {
    const why = x.reasons.map((r) => '• ' + esc(r.ar)).join('<br>');
    const perms = [...x.permissions, ...x.hosts].filter((p) => /all_urls|\*:\/\/\*|cookies|webRequest|debugger|nativeMessaging|proxy|clipboard|management/.test(p)).slice(0, 6);
    const trust = (x.severity === 'critical' || x.severity === 'danger') ? `<button class="small ghost" data-trust="${esc(x.id)}" data-name="${esc(x.name)}">دي بتاعتي، ثق فيها</button>` : '';
    return findingHTML({ sev: x.severity, icon: x.severity === 'ok' ? 'check' : 'browser', title: `${esc(x.name)} <span class="muted small">${esc(x.browserName)} • ${esc(x.version || '')}${x.enabled ? '' : ' • متوقفة'}${x.trusted ? ' • إنت قلت إنها بتاعتك' : ''}</span>`, body: (why || (x.fromStore ? 'من المتجر الرسمي.' : '')) + (x.path ? `<span class="path">${esc(x.path)}</span>` : '') + (perms.length ? `<span class="ext-perm">${perms.map((p) => `<span>${esc(p)}</span>`).join('')}</span>` : ''), acts: trust });
  }).join('') : '<div class="empty">مفيش إضافات.</div>');
  $$('#extList [data-trust]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm(`هتقول لـ K Guard إن "${b.dataset.name}" إضافة إنت سطّبتها بنفسك وعارفها.\nويندوز هيطلب موافقة مدير.\n\nلو مش متأكد، ماتدوسش: امسحها من chrome://extensions.`)) return;
    b.disabled = true; b.textContent = 'مستني موافقة ويندوز...';
    const r = await act('trust-extension', { id: b.dataset.trust }).catch((e) => ({ ok: false, reason: e.message }));
    toast(r.ok ? 'تمام، K Guard مش هينبّه عليها تاني' : r.declined ? 'اتلغت' : 'ما اتسجلتش'); brRefresh();
  }));
}

async function harden() {
  const b = $('#heroCta'); b.disabled = true; b.textContent = 'مستني موافقة ويندوز...';
  try {
    const r = await act('harden');
    if (r.declined) toast('الموافقة اتلغت، ما اتغيرش حاجة');
    else { const failed = r.report ? r.report.steps.filter((s) => s.status === 'failed') : []; toast(failed.length ? `اتفعّلت، و${failed.length} خطوة محتاجة مراجعة` : 'الحماية الكاملة اتفعّلت'); await act('scan'); }
  } catch (e) { toast('حصلت مشكلة: ' + e.message); }
  b.disabled = false; refresh();
}

// ---------- wiring ----------
$$('.tab').forEach((t) => t.addEventListener('click', () => go(t.dataset.tab)));
$$('[data-goto]').forEach((b) => b.addEventListener('click', () => go(b.dataset.goto)));
$('#heroCta').addEventListener('click', () => heroCta && heroCta());
$('#hardenBtn').addEventListener('click', harden);
$('#scanBtn').addEventListener('click', async () => { const b = $('#scanBtn'); b.disabled = true; b.textContent = 'بيكشف...'; try { await act('scan'); toast('كشف الأمان خلص'); } catch (e) { toast('حصلت مشكلة: ' + e.message); } b.disabled = false; b.textContent = 'اعمل كشف أمان سريع'; refresh(); });
$('#unhardenBtn').addEventListener('click', async () => { if (!confirm('ده هيقفل أسلحة ويندوز اللي K Guard شغّلها. متأكد؟')) return; const r = await act('unharden'); toast(r.declined ? 'اتلغت' : 'الإعدادات رجعت زي الأول'); refresh(); });
$$('input[name=mode]').forEach((r) => r.addEventListener('change', async () => { const x = await act('set-mode', { mode: r.value }); toast(x.ok ? 'اتغير الوضع' : 'ما اتغيرش'); refresh(); }));
$$('#evFilter .chip').forEach((c) => c.addEventListener('click', () => { evFilter = c.dataset.f; $$('#evFilter .chip').forEach((x) => x.classList.toggle('active', x === c)); renderEvents(); }));
$$('#themePick .chip').forEach((c) => c.addEventListener('click', () => { store.set('kg-theme', c.dataset.theme); applyTheme(c.dataset.theme); }));
$$('#accentPick .chip').forEach((c) => c.addEventListener('click', () => { store.set('kg-accent', c.dataset.accent); applyAccent(c.dataset.accent); }));
$('#gameBtn').addEventListener('click', () => gameToggle().catch(() => {}));
$('#gameAuto').addEventListener('change', async () => { await act('game-auto', { on: $('#gameAuto').checked }); refresh(); });
$$('[data-game]').forEach((b) => b.addEventListener('click', async () => { await act('game-mode', { minutes: Number(b.dataset.game) }); toast(Number(b.dataset.game) ? 'وضع الألعاب اشتغل' : 'وضع الألعاب اتقفل'); refresh(); }));
$$('.mode').forEach((b) => b.addEventListener('click', () => pickMode(b.dataset.scan)));
$('#scanGo').addEventListener('click', async () => {
  if (scanMode === 'custom' && !$('#scanPath').value.trim()) { const p = await pickPath('folder', 'اختار الفولدر اللي عاوز تفحصه'); if (!p) return; $('#scanPath').value = p; $('#scanPathShow').textContent = p; }
  startScan(scanMode, $('#scanPath').value);
});
for (const [id, mode, title] of [['#pickScanFolder', 'folder', 'اختار الفولدر اللي عاوز تفحصه'], ['#pickScanFile', 'file', 'اختار الملف اللي عاوز تفحصه']]) {
  $(id).addEventListener('click', async () => { const p = await pickPath(mode, title); if (p) { $('#scanPath').value = p; $('#scanPathShow').textContent = p; startScan('custom', p); } });
}
$('#brRefresh').addEventListener('click', brRefresh);
$('#shieldBtn').addEventListener('click', async () => {
  const b = $('#shieldBtn'); b.disabled = true; b.textContent = 'مستني موافقة ويندوز...';
  const r = await act('browser-shield', { on: true }).catch((e) => ({ ok: false, reason: e.message }));
  toast(r.ok ? 'مانع الإعلانات اتسطب. اقفل كروم وافتحه تاني' : r.declined ? 'الموافقة اتلغت' : 'ما اتسطبش'); b.disabled = false; brRefresh();
});
$('#scanPath').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#scanGo').click(); });

refresh();
brRefresh(); // for the nav badge
if (HASH.get('p') === 'scan') go('scanpage');
setInterval(refresh, 5000);
setInterval(() => { if ($('#scanpage').classList.contains('active') || (status && status.scan)) scanRefresh(); if ($('#scanpage').classList.contains('active')) usbRefresh(); }, 4000);
// Background windows throttle timers; catch up the moment the window is looked at again.
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
window.addEventListener('focus', refresh);
