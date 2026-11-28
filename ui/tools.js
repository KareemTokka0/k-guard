'use strict';
// Tools page: software updater and the complete uninstaller. Uses globals from app.js / guards.js.
function openTool(name) {
  $$('.toolpage').forEach((p) => { p.hidden = p.id !== 'tool-' + name; });
  $$('.tool[data-tool]').forEach((b) => b.classList.toggle('active', b.dataset.tool === name));
  if (name === 'updater') updLoad();
  if (name === 'uninstaller') unLoad();
  const p = $('#tool-' + name); if (p) p.scrollIntoView({ behavior: 'smooth', block: 'start' });
}
$$('.tool[data-tool]').forEach((b) => b.addEventListener('click', () => openTool(b.dataset.tool)));

// ---------- updater ----------
let upd = null; let updFilter = 'risky';
const ignored = () => ((gSettings && gSettings.updIgnore) || []);
async function updLoad() {
  try { upd = await act('updates'); } catch { upd = null; }
  if (!gSettings) gSettings = await act('settings-get').catch(() => null);
  $('#updAuto').checked = !gSettings || gSettings.updatesAuto !== false;
  updRender();
}
function updRender() {
  const r = upd;
  if (!r) { $('#updList').innerHTML = '<div class="empty">لسه ما اتفحصش. دوس "دوّر دلوقتي".</div>'; $('#updSum').innerHTML = ''; return; }
  $('#updWhen').textContent = 'آخر فحص ' + when(r.time);
  const ign = new Set(ignored());
  const apps = (r.apps || []).slice().sort((a, b) => (b.risky - a.risky) || a.name.localeCompare(b.name));
  const live = apps.filter((a) => !ign.has(a.id));
  const risky = live.filter((a) => a.risky);
  $('#updCount').textContent = risky.length || '';
  $('#toolUpdSub').textContent = risky.length ? `${risky.length} برنامج محتاج تحديث مهم` : live.length ? `${live.length} تحديث عادي` : 'كل البرامج متحدّثة';
  $('#updSum').innerHTML = `<div class="stat"><span class="k">محتاج تحديث مهم</span><b class="${risky.length ? 'warnc' : ''}">${risky.length}</b><small>متصفحات، فك ضغط، شات، أدوات</small></div><div class="stat"><span class="k">تحديثات عادية</span><b>${live.length - risky.length}</b><small>مش عاجلة</small></div><div class="stat"><span class="k">متجاهَل</span><b>${apps.length - live.length}</b><small>إنت قلت سيبه</small></div>`;
  $('#updAllBtn').hidden = !risky.length;
  const shown = updFilter === 'all' ? live : updFilter === 'ignored' ? apps.filter((a) => ign.has(a.id)) : risky;
  $('#updList').innerHTML = shown.length ? shown.map((a) => findingHTML({
    sev: ign.has(a.id) ? 'info' : a.risky ? 'warn' : 'info', icon: 'refresh',
    title: esc(a.name) + (a.risky && !ign.has(a.id) ? ' <span class="badge warn">مهم</span>' : ''),
    body: `<span class="path">${esc(a.version)} → ${esc(a.available)} • ${esc(a.id)}</span>`,
    acts: ign.has(a.id) ? `<button class="small ghost" data-unign="${esc(a.id)}">ارجع تابعه</button>` : `<button class="small ${a.risky ? 'primary' : 'ghost'}" data-upd="${esc(a.id)}">حدّث</button><button class="small ghost" data-ign="${esc(a.id)}" title="مش هيظهر في المهم تاني (مثلًا برنامج مكرك)">تجاهل</button>`
  })).join('') : `<div class="empty good">${ic('check')} ${updFilter === 'ignored' ? 'مفيش برامج متجاهَلة.' : 'مفيش تحديثات هنا.'}</div>`;
  $$('#updList [data-upd]').forEach((b) => b.addEventListener('click', () => updOne(apps.find((x) => x.id === b.dataset.upd), b)));
  $$('#updList [data-ign]').forEach((b) => b.addEventListener('click', () => setIgnore(b.dataset.ign, true)));
  $$('#updList [data-unign]').forEach((b) => b.addEventListener('click', () => setIgnore(b.dataset.unign, false)));
}
async function setIgnore(id, on) {
  const list = new Set(ignored()); if (on) list.add(id); else list.delete(id);
  gSettings = await act('settings-set', { updIgnore: [...list] }).catch(() => gSettings);
  toast(on ? 'مش هيظهر في المهم تاني' : 'رجع يتابعه'); updRender();
}
async function updOne(a, b, quiet) {
  if (!quiet && !confirm(`هيتحدّث ${a.name} من ${a.version} لـ ${a.available} من مصدره الرسمي (winget).\n\n• اقفل البرنامج الأول لو مفتوح.\n• لو البرنامج مكرك، التحديث ممكن يبوّظ الكراك (دوس "تجاهل" بدل كده).\n• بعض البرامج ويندوز هيطلب موافقة مدير ليها.\n\nنكمّل؟`)) return false;
  if (b) { b.disabled = true; b.textContent = 'بيتحدّث...'; }
  const x = await act('update-app', { id: a.id }).catch((e) => ({ ok: false, tail: e.message }));
  if (!quiet) toast(x.ok ? `${a.name} اتحدّث` : `${a.name} ما اتحدّثش (${x.code || x.reason || ''})`);
  return !!x.ok;
}
$('#updAllBtn').addEventListener('click', async () => {
  const ign = new Set(ignored());
  const list = (upd.apps || []).filter((a) => a.risky && !ign.has(a.id));
  if (!confirm(`هيتحدّث ${list.length} برنامج واحد ورا التاني من مصادرهم الرسمية:\n${list.map((a) => '• ' + a.name).join('\n')}\n\nاقفل البرامج دي الأول. لو فيهم برنامج مكرك دوس "تجاهل" جنبه بدل كده.`)) return;
  const b = $('#updAllBtn'); b.disabled = true; let ok = 0;
  for (const [i, a] of list.entries()) { b.textContent = `بيحدّث ${i + 1} من ${list.length}...`; if (await updOne(a, null, true)) ok++; }
  b.disabled = false; b.textContent = 'حدّث المهم كله'; toast(`اتحدّث ${ok} من ${list.length}`);
  upd = await act('updates-check').catch(() => upd); updRender();
});
$('#updCheckBtn').addEventListener('click', async () => { const b = $('#updCheckBtn'); b.disabled = true; $('#updWhen').textContent = 'بيدوّر (دقيقة تقريبًا)...'; try { upd = await act('updates-check'); } catch (e) { toast('حصلت مشكلة: ' + e.message); } b.disabled = false; updRender(); });
$('#updAuto').addEventListener('change', async () => { gSettings = await act('settings-set', { updatesAuto: $('#updAuto').checked }).catch(() => gSettings); toast('اتحفظ'); });
$$('#updFilter .chip').forEach((c) => c.addEventListener('click', () => { updFilter = c.dataset.uf; $$('#updFilter .chip').forEach((x) => x.classList.toggle('active', x === c)); updRender(); }));
act('updates').then((r) => { upd = r; updRender(); }).catch(() => {});

// ---------- uninstaller ----------
let unApps = []; let unPlan = null;
const fmtMB = (kb) => (kb ? (kb > 1048576 ? (kb / 1048576).toFixed(1) + ' GB' : Math.max(1, Math.round(kb / 1024)) + ' MB') : '');
async function unLoad(force) {
  if (unApps.length && !force) { unRender(); return; }
  $('#unList').innerHTML = '<div class="muted small pad">بيجمع البرامج المتسطبة...</div>';
  try { unApps = await act('apps-list'); } catch (e) { $('#unList').innerHTML = `<div class="empty">ما قدرتش أجيب قايمة البرامج (${esc(e.message)}).</div>`; return; }
  unRender(); unBackups();
}
function unRender() {
  const q = ($('#unSearch').value || '').trim().toLowerCase();
  const list = unApps.filter((a) => !q || (a.name + ' ' + (a.publisher || '')).toLowerCase().includes(q));
  $('#unList').innerHTML = list.length ? list.map((a) => `<div class="app ${a.protected ? 'prot' : ''}"><span class="vicon">${esc((a.name || '?').slice(0, 1).toUpperCase())}</span><div><b>${esc(a.name)}</b><small>${esc(a.publisher || '')}${a.version ? ' • ' + esc(a.version) : ''}${a.size ? ' • ' + fmtMB(a.size) : ''}${a.installDate ? ' • ' + esc(a.installDate) : ''}</small></div><div class="acts">${a.protected ? '<span class="badge info">من ويندوز، سيبه</span>' : `<button class="small ghost" data-unapp="${esc(a.key)}">شيله</button>`}</div></div>`).join('') : '<div class="empty">مفيش برامج بالاسم ده.</div>';
  $$('#unList [data-unapp]').forEach((b) => b.addEventListener('click', () => unStart(unApps.find((x) => x.key === b.dataset.unapp))));
}
$('#unSearch').addEventListener('input', unRender);
$('#unRefresh').addEventListener('click', () => unLoad(true));

async function unStart(a) {
  const broken = !a.uninstallString;
  if (!confirm(`هتشيل ${a.name}${a.publisher ? ' (' + a.publisher + ')' : ''}.\n\n1. ${broken ? 'البرنامج ده مالوش برنامج إزالة، فهيتشال بالقوة.' : 'برنامج الإزالة بتاعه هيفتح: كمّل خطواته.'}\n2. بعدها K Guard هيدوّر على اللي فضل ويوريهولك تختار.\n\nنكمّل؟`)) return;
  unFlow(`<div class="card flow"><b>${esc(a.name)}</b><p class="muted">${broken ? 'بيدوّر على بواقي البرنامج...' : 'برنامج الإزالة الأصلي شغال. كمّل خطواته، وK Guard مستني.'}</p><div class="bar indet"><i></i></div></div>`);
  let r; try { r = await act('app-uninstall', { key: a.key, force: broken }); } catch (e) { unFlow(findingHTML({ sev: 'warn', title: 'الإزالة ما كملتش', body: /^refused/.test(e.message) ? 'K Guard مش بيشيل البرنامج ده عشان ويندوز أو برامج تانية محتاجاه.' : esc(e.message) })); return; }
  if (r.cancelled) { unFlow(findingHTML({ sev: 'info', title: 'الإزالة اتلغت', body: 'برنامج الإزالة اتقفل قبل ما يكمّل، فمفيش حاجة اتشالت.' })); return; }
  unPlan = { app: a, items: r.leftovers || [], vendor: r.vendor };
  unShowPlan();
}
function unFlow(html) { $('#unFlow').innerHTML = html; $('#unFlow').scrollIntoView({ behavior: 'smooth', block: 'start' }); }
const KIND_AR = { folder: 'فولدر', file: 'ملف', regkey: 'مفتاح ريجستري', regvalue: 'قيمة ريجستري', task: 'مهمة مجدولة', service: 'خدمة', shortcut: 'اختصار', firewall: 'قاعدة جدار ناري' };
function unShowPlan() {
  const p = unPlan; const items = p.items;
  const vend = p.vendor ? (p.vendor.ok ? 'برنامج الإزالة الأصلي خلص.' : p.vendor.skipped ? 'اتشال بالقوة (مالوش برنامج إزالة).' : `برنامج الإزالة الأصلي رجّع كود ${esc(p.vendor.code)}.`) : '';
  if (!items.length) { unFlow(findingHTML({ sev: 'ok', title: `${esc(p.app.name)} اتشال ومفيش بواقي`, body: vend })); unLoad(true); return; }
  unFlow(`<div class="card flow"><h3>${esc(p.app.name)}: لقيت ${items.length} حاجة فاضلة</h3><p class="muted">${vend} المعلَّم عليه هو اللي متأكدين إنه تبع البرنامج. الباقي راجعه بنفسك. كل حاجة هتتنقل لنسخة احتياطية تقدر ترجّعها.</p>
    <div class="leftovers">${items.map((x, i) => `<label class="lo ${x.confidence}"><input type="checkbox" data-lo="${i}" ${x.checked ? 'checked' : ''}><span class="badge ${x.confidence === 'high' ? 'ok' : x.confidence === 'medium' ? 'warn' : 'info'}">${KIND_AR[x.kind] || x.kind}</span><span><span class="path">${esc(x.path)}</span><small class="muted">${esc(x.why || '')}${x.size ? ' • ' + fmtMB(x.size / 1024) : ''}</small></span></label>`).join('')}</div>
    <div class="hero-actions"><button class="danger" id="unClean">شيل المعلَّم عليه</button><button class="ghost" id="unSkip">سيبهم</button></div><p class="hint">ويندوز هيطلب موافقة مدير مرة واحدة.</p></div>`);
  $('#unSkip').addEventListener('click', () => { unFlow(''); unLoad(true); });
  $('#unClean').addEventListener('click', async () => {
    const pick = $$('#unFlow [data-lo]').filter((c) => c.checked).map((c) => items[Number(c.dataset.lo)]);
    if (!pick.length) { toast('ما اخترتش حاجة'); return; }
    const b = $('#unClean'); b.disabled = true; b.textContent = 'مستني موافقة ويندوز...';
    const r = await act('app-clean', { key: p.app.key, ids: pick.map((x) => x.id) }).catch((e) => ({ ok: false, error: e.message }));
    if (r.ok) { unFlow(findingHTML({ sev: 'ok', title: `${esc(p.app.name)} اتشال من جذوره`, body: `اتشال ${r.removed || pick.length} حاجة.${r.failed ? ` ${r.failed} ما اتشالوش (مفتوحين): هيتشالوا بعد إعادة التشغيل.` : ''} النسخة الاحتياطية تحت لو احتجتها.` })); unLoad(true); }
    else { b.disabled = false; b.textContent = 'شيل المعلَّم عليه'; toast(r.declined ? 'الموافقة اتلغت' : 'ما اتشالوش: ' + (r.error || '')); }
  });
}
async function unBackups() {
  let list = []; try { list = await act('uninstall-backups'); } catch { }
  $('#unBackups').innerHTML = list.length ? list.map((x) => `<div class="exrow"><div><b>${esc(x.app || x.name || '')}</b><small class="muted">${when(x.time)} • ${x.count || 0} حاجة</small></div><button class="ghost small" data-unrest="${esc(x.id)}">رجّعه</button></div>`).join('') : '<div class="muted small pad">مفيش.</div>';
  $$('#unBackups [data-unrest]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm('هيرجّع الفولدرات والريجستري اللي اتشالوا. البرنامج نفسه ممكن تحتاج تسطّبه تاني. نكمّل؟')) return;
    b.disabled = true; const r = await act('uninstall-restore', { id: b.dataset.unrest }).catch(() => ({})); toast(r.ok ? 'اترجعوا' : r.declined ? 'اتلغت' : 'ما اترجعوش'); unBackups();
  }));
}
