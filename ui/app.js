'use strict';
// K Guard dashboard. Talks only to the local agent; the token comes in the URL fragment (never sent over HTTP).
const TOKEN = (location.hash.match(/t=([0-9a-f]+)/) || [])[1] || sessionStorage.getItem('kgt') || '';
if (TOKEN) { try { sessionStorage.setItem('kgt', TOKEN); } catch { } history.replaceState(null, '', location.pathname); }
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEV = { critical: 'خطير جدًا', danger: 'خطير', warn: 'تحذير', info: 'معلومة', ok: 'تمام' };

async function api(path, body) {
  const r = await fetch('/api/' + path, { method: body ? 'POST' : 'GET', headers: { 'x-kg-token': TOKEN, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.status);
  return r.json();
}
const act = (name, args) => api('action', { name, args });
function toast(msg) { const t = $('#toast'); t.textContent = msg; t.hidden = false; clearTimeout(toast.t); toast.t = setTimeout(() => { t.hidden = true; }, 4200); }
const when = (iso) => { const d = new Date(iso); const s = (Date.now() - d) / 1000; if (s < 60) return 'دلوقتي'; if (s < 3600) return `من ${Math.floor(s / 60)} دقيقة`; if (s < 86400) return `من ${Math.floor(s / 3600)} ساعة`; return d.toLocaleString('ar-EG'); };

let status = null;
async function refresh() {
  try { status = await api('status'); } catch (e) { $('#heroTitle').textContent = 'مش قادر أوصل لـ K Guard'; $('#heroSub').textContent = 'اقفل الصفحة وافتحها تاني من أيقونة K Guard جنب الساعة.'; return; }
  $('#ver').textContent = 'نسخة ' + status.version;
  renderHero(); renderLayers(); renderFindings(); renderQuarantine(); renderSettings();
  const ev = await api('events?limit=300');
  renderFeed($('#recent'), ev.filter((e) => e.severity !== 'info').slice(0, 8));
  renderFeed($('#allEvents'), $('#showInfo').checked ? ev : ev.filter((e) => e.severity !== 'info' || e.type === 'download'));
}

function renderHero() {
  const s = status.lastScan;
  const score = s ? s.score : null;
  $('#score').textContent = score == null ? '--' : score;
  const bar = $('#scoreBar');
  bar.style.strokeDashoffset = 327 - (327 * (score || 0)) / 100;
  bar.style.stroke = score >= 80 ? 'var(--ok)' : score >= 50 ? 'var(--warn)' : 'var(--critical)';
  const hero = $('#hero');
  hero.className = 'hero ' + (score >= 80 && status.hardened ? 'good' : score != null && score < 50 ? 'bad' : '');
  if (!status.hardened) {
    $('#heroTitle').textContent = 'K Guard شغال، بس الحماية الكاملة لسه ما اتفعّلتش';
    $('#heroSub').textContent = 'حرّاس K Guard شغالين دلوقتي. الحماية الكاملة بتشغّل أسلحة ويندوز المقفولة (قواعد ASR، والحماية من الفدية، وحماية الشبكة) وخدمة النظام اللي بتحمي الباسوردات.';
    $('#hardenBtn').hidden = false; $('#hardenHint').hidden = false;
  } else {
    $('#heroTitle').textContent = score >= 80 ? 'جهازك محمي' : 'جهازك محمي، وفيه حاجات محتاجة انتباهك';
    $('#heroSub').textContent = s ? `آخر فحص ${when(s.time)}. ${status.alerts ? status.alerts + ' تنبيه لحد دلوقتي.' : ''}` : '';
    $('#hardenBtn').hidden = true; $('#hardenHint').hidden = true;
  }
}

function renderLayers() {
  const sys = status.systemService || {};
  const L = [
    ['حارس العمليات', status.procMode ? 'on' : 'part', status.procMode === 'trace' ? 'بيشوف كل برنامج لحظة ما يبدأ' : status.procMode ? 'بيشوف كل برنامج خلال نص ثانية' : 'بيبدأ...'],
    ['حارس التنزيلات', 'on', 'بيفحص أي ملف مضغوط أو برنامج أول ما ينزل'],
    ['حارس التشغيل التلقائي', 'on', 'بيراقب أي برنامج يحاول يشتغل لوحده مع الجهاز'],
    ['حارس الفولدرات المخفية', 'on', 'بيدوّر على أدوات برامج السرقة في AppData'],
    ['حارس الكاميرا والمايك', 'on', 'أي برنامج مجهول يشغّلهم من وراك بيتقفل'],
    ['طُعم برامج الفدية', sys.alive ? 'on' : 'off', 'ملفات "K Guard - do not touch": أي برنامج يشفّرها بيتقتل'],
    ['الجدار الناري الذكي', sys.alive ? 'on' : 'off', 'بيقطع أي برنامج بيبعت بيانات لبوتات تليجرام وديسكورد'],
    ['حماية الباسوردات', sys.alive ? 'on' : 'off', sys.alive ? 'أي برنامج غير المتصفح يلمس ملفات الباسوردات بيتقتل' : 'محتاجة الحماية الكاملة'],
    ['أسلحة ويندوز المتقدمة', status.hardened ? 'on' : 'off', status.hardened ? '18 قاعدة ASR والحماية من الفدية وحماية الشبكة' : 'مقفولة: محتاجة الحماية الكاملة'],
    ['وضع الحماية', status.mode === 'strict' ? 'on' : 'part', status.mode === 'strict' ? 'صارم: بيمنع ويسأل' : 'مراقبة بس: مش بيمنع']
  ];
  $('#layers').innerHTML = L.map(([n, st, d]) => `<div class="layer"><span class="dot ${st}"></span><div><b>${esc(n)}</b><small>${esc(d)}</small></div></div>`).join('');
}

function renderFindings() {
  const f = (status.lastScan && status.lastScan.findings || []).filter((x) => x.severity !== 'info' || x.id === 'sac' || x.id === 'cracked-kept');
  $('#findCount').textContent = f.filter((x) => x.severity !== 'info').length || '';
  if (!status.lastScan) { $('#findings').innerHTML = '<div class="empty">الفحص الأول بيشتغل...</div>'; return; }
  if (!f.length) { $('#findings').innerHTML = '<div class="empty">مفيش مشاكل. كل حاجة تمام.</div>'; return; }
  $('#findings').innerHTML = f.map((x, i) => {
    const fix = x.fix || {};
    const btn = fix.by === 'kguard' ? `<button class="small primary" data-fix="${i}">صلّحها</button>` : fix.by === 'admin' && !status.hardened ? `<button class="small" data-harden>الحماية الكاملة</button>` : '';
    return `<div class="finding ${x.severity}"><span class="badge ${x.severity}">${SEV[x.severity]}</span><div><b>${esc(x.title)}</b>${x.detail ? `<p>${esc(x.detail)}</p>` : ''}${fix.ar && fix.by !== 'kguard' ? `<div class="fixnote">الحل: ${esc(fix.ar)}</div>` : ''}</div><div>${btn}</div></div>`;
  }).join('');
  $('#findings').querySelectorAll('[data-fix]').forEach((b) => b.addEventListener('click', async () => {
    const x = f[Number(b.dataset.fix)]; b.disabled = true;
    try { await act(x.fix.action, { files: (x.files || []).map((h) => h.file) }); toast('اتصلحت'); await act('scan'); refresh(); } catch (e) { toast('حصلت مشكلة: ' + e.message); b.disabled = false; }
  }));
  $('#findings').querySelectorAll('[data-harden]').forEach((b) => b.addEventListener('click', harden));
}

// Arabic one-liners for the log.
function describe(e) {
  const r = (e.reasons || e.signals || []).filter((x) => x && (x.weight == null || x.weight > 0))[0];
  const why = r ? r.ar : '';
  const name = e.name || (e.path || e.file || e.target || '').split('\\').pop();
  const map = {
    'process:killed': ['K Guard وقّف هجوم وقتل البرنامج', why],
    'process:blocked': ['K Guard منع برنامج', why],
    'process:user-allowed': ['إنت سمحت لبرنامج يشتغل', why],
    'process:audit': ['برنامج مشبوه (وضع المراقبة)', why],
    'download:quarantined': ['ملف خطير اتعزل أول ما نزل', why],
    'download:warned': ['ملف مشبوه في التنزيلات', why],
    'download:checked': ['ملف اتفحص وطلع سليم', ''],
    'file:quarantined': ['ملف خبيث في فولدر مخفي اتعزل', why],
    'file:reported': ['ملف مشبوه في فولدر مخفي', why],
    'persistence:removed': ['برنامج كان بيشتغل لوحده اتشال', why],
    'persistence:quarantined': ['اختصار تشغيل تلقائي اتعزل', why],
    'persistence:disabled': ['مهمة مجدولة مشبوهة اتقفلت', why],
    'persistence:reported': ['برنامج جديد بيشتغل لوحده مع الجهاز', why],
    'persistence:new': ['برنامج جديد بيشتغل مع الجهاز', ''],
    'credential:killed': ['K Guard منع سرقة باسوردات', why],
    'defender:detected': ['Defender لقى برنامج خبيث', why],
    'protection:exclusion-removed': ['استثناء مشبوه في Defender اتشال', why],
    'protection:reapplied': ['الحماية اتقفلت ورجعت تاني', why],
    'protection:auto-trusted': ['برنامج موثوق اتسمح له بعد تحديثه', e.signer || ''],
    'privacy:killed': ['K Guard قفل برنامج بيتجسس بالكاميرا أو المايك', why],
    'privacy:unsigned-use': ['برنامج مش معروف شغّل الكاميرا أو المايك', why],
    'privacy:first-use': ['برنامج شغّل الكاميرا أو المايك لأول مرة', why],
    'privacy:used': [e.cap === 'webcam' ? 'برنامج استخدم الكاميرا' : 'برنامج استخدم المايك', e.signer || ''],
    'ransomware:killed': ['K Guard وقّف برنامج فدية', why],
    'ransomware:bait-touched-by-user': ['إنت لمست ملف طُعم الفدية، واترجع مكانه', ''],
    'network:kill+block': ['K Guard قطع برنامج بيسرّب بيانات وقفل عليه النت', why],
    'network:kill': ['K Guard قتل برنامج بيسرّب بيانات', why],
    'network:block': ['K Guard قفل النت على برنامج مشبوه', why],
    'network:alert': ['سكريبت بيبعت بيانات لموقع مشبوه', why],
    'protection:asr-noise': ['ويندوز لمس حماية الباسوردات (طبيعي)', ''],
    'protection:asr-blocked': ['Defender منع برنامج بقاعدة حماية', why],
    'protection:cfa-blocked': ['برنامج اتمنع من تعديل فولدر محمي', why],
    'settings:user-unblocked-net': ['إنت فتحت النت لبرنامج', why],
    'settings:user-allowed-asr': ['إنت سمحت لبرنامج', why],
    'settings:user-allowed-cfa': ['إنت سمحت لبرنامج يعدّل الفولدرات المحمية', why],
    'quarantine:restored': ['ملف رجع من العزل', ''],
    'quarantine:quarantined': ['ملف اتعزل', e.reason || '']
  };
  const m = map[`${e.type}:${e.action}`];
  if (m) return { title: m[0], why: m[1], name };
  if (e.type === 'engine') return { title: e.message || 'K Guard', why: '', name: '' };
  if (e.type === 'scan') return { title: `فحص الجهاز: ${e.score}/100`, why: `${e.count} ملاحظة`, name: '' };
  if (e.type === 'vault') return { title: { 'vault-created': 'الخزنة اتعملت', unlocked: 'الخزنة اتفتحت', locked: 'الخزنة اتقفلت', 'unlock-failed': `محاولة فتح الخزنة بباسورد غلط (${e.attempts})`, 'breach-check': `فحص التسريب: ${e.breached} متسرّب من ${e.checked}`, 'chrome-import': `استيراد من كروم: ${e.imported} باسورد` }[e.action] || 'الخزنة', why: '', name: '' };
  if (e.type === 'lan-scan') return { title: `فحص الشبكة: ${e.devices} جهاز`, why: e.newDevices ? `${e.newDevices} جهاز جديد` : '', name: '' };
  if (e.type === 'network') return { title: 'الجدار الناري', why, name: (e.process || '').split('\\').pop() };
  return { title: `${e.type} ${e.action || ''}`, why, name };
}
function renderFeed(el, list) {
  if (!list.length) { el.innerHTML = '<div class="empty">مفيش حاجة لسه.</div>'; return; }
  el.innerHTML = list.map((e) => { const d = describe(e); return `<div class="ev"><span class="badge ${e.severity === 'error' ? 'warn' : e.severity}">${SEV[e.severity] || e.severity}</span><div><b>${esc(d.title)}${d.name ? ' — ' + esc(d.name) : ''}</b>${d.why ? `<div class="why">${esc(d.why)}</div>` : ''}${e.path || e.file ? `<div class="path">${esc(e.path || e.file)}</div>` : ''}${e.type === 'defender' && (e.action === 'asr-block' || e.action === 'cfa-block') && e.path ? `<button class="small" data-allow="${esc(e.action.slice(0, 3))}" data-file="${esc(e.path)}">ده برنامج سليم، اسمح له</button>` : ''}</div><span class="t">${when(e.time)}</span></div>`; }).join('');
  el.querySelectorAll('[data-allow]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm('هتسمح للبرنامج ده بموافقة ويندوز:\n' + b.dataset.file + '\n\nاعمل كده بس لو إنت متأكد إنه سليم. K Guard هيفضل يراقب أي حاجة يعملها.')) return;
    b.disabled = true; b.textContent = 'مستني موافقة ويندوز...';
    const r = await act('allow-blocked', { kind: b.dataset.allow, file: b.dataset.file }).catch((e) => ({ ok: false, reason: e.message }));
    toast(r.ok ? 'اتسمح له. جرّب تشغّله تاني' : r.declined ? 'اتلغت' : 'ما اتسمحش: ' + (r.reason || ''));
    b.textContent = r.ok ? 'اتسمح له' : 'ده برنامج سليم، اسمح له'; b.disabled = !!r.ok;
  }));
}

function renderQuarantine() {
  const q = status.quarantine || [];
  if (!q.length) { $('#qList').innerHTML = '<div class="empty">مفيش ملفات معزولة.</div>'; return; }
  $('#qList').innerHTML = q.map((m) => `<div class="finding danger"><span class="badge danger">معزول</span><div><b>${esc(m.name)}</b><p>${esc(m.original)}<br>${when(m.time)} • ${esc(m.reason || '')}</p></div><div><button class="small" data-restore="${esc(m.id)}">رجّعه</button> <button class="small danger-outline" data-del="${esc(m.id)}">امسحه</button></div></div>`).join('');
  $('#qList').querySelectorAll('[data-restore]').forEach((b) => b.addEventListener('click', async () => { if (!confirm('متأكد؟ الملف ده اتعزل لأنه خطر.')) return; b.disabled = true; const r = await act('restore', { id: b.dataset.restore }).catch((e) => ({ ok: false, reason: e.message })); toast(r.ok ? 'الملف رجع مكانه' : 'ما اترجعش'); refresh(); }));
  $('#qList').querySelectorAll('[data-del]').forEach((b) => b.addEventListener('click', async () => { if (!confirm('الملف هيتمسح نهائي. تمام؟')) return; await act('delete-quarantined', { id: b.dataset.del }); refresh(); }));
}

function renderSettings() {
  document.querySelectorAll('input[name=mode]').forEach((r) => { r.checked = r.value === status.mode; });
  $('#watchList').textContent = (status.watching || []).join('\n');
  $('#protectList').textContent = 'Documents, Pictures, Videos, Music, Desktop' + (status.protectFolders ? '\n' + status.protectFolders.join('\n') : '');
}

async function harden() {
  const b = $('#hardenBtn'); b.disabled = true; b.textContent = 'مستني موافقة ويندوز...';
  try {
    const r = await act('harden');
    if (r.declined) toast('الموافقة اتلغت، ما اتغيرش حاجة');
    else { const failed = r.report ? r.report.steps.filter((s) => s.status === 'failed') : []; toast(failed.length ? `اتفعّلت، و${failed.length} خطوة محتاجة مراجعة` : 'الحماية الكاملة اتفعّلت'); await act('scan'); }
  } catch (e) { toast('حصلت مشكلة: ' + e.message); }
  b.disabled = false; b.textContent = 'شغّل الحماية الكاملة'; refresh();
}

document.querySelectorAll('.tab').forEach((t) => t.addEventListener('click', () => {
  document.querySelectorAll('.tab, .page').forEach((x) => x.classList.remove('active'));
  t.classList.add('active'); $('#' + t.dataset.tab).classList.add('active');
}));
$('#hardenBtn').addEventListener('click', harden);
$('#scanBtn').addEventListener('click', async () => { const b = $('#scanBtn'); b.disabled = true; b.textContent = 'بيفحص...'; try { await act('scan'); toast('الفحص خلص'); } catch (e) { toast('حصلت مشكلة: ' + e.message); } b.disabled = false; b.textContent = 'افحص الجهاز دلوقتي'; refresh(); });
$('#unhardenBtn').addEventListener('click', async () => { if (!confirm('ده هيقفل أسلحة ويندوز اللي K Guard شغّلها. متأكد؟')) return; const r = await act('unharden'); toast(r.declined ? 'اتلغت' : 'الإعدادات رجعت زي الأول'); refresh(); });
document.querySelectorAll('input[name=mode]').forEach((r) => r.addEventListener('change', async () => { const x = await act('set-mode', { mode: r.value }); toast(x.ok ? 'اتغير الوضع' : 'ما اتغيرش'); refresh(); }));
$('#showInfo').addEventListener('change', refresh);
refresh();
setInterval(refresh, 5000);
// Background windows throttle timers; catch up the moment the window is looked at again.
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
window.addEventListener('focus', refresh);
