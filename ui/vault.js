'use strict';
// K Vault page and the network page. Uses $, esc, act, toast, when from app.js.
const VERR = {
  'vault-bad-master': 'الباسورد الرئيسي غلط', 'vault-master-too-short': 'الباسورد الرئيسي لازم يبقى 12 حرف على الأقل',
  'vault-locked': 'الخزنة اتقفلت لوحدها، افتحها تاني', 'vault-exists': 'الخزنة موجودة بالفعل', 'vault-missing': 'مفيش خزنة لسه',
  'vault-damaged': 'ملف الخزنة بايظ. فيه نسخة احتياطية vault.kgv.bak في فولدر K Guard', 'vault-csv-header': 'الملف ده مش ملف باسوردات من كروم أو إيدج',
  'vault-csv-empty': 'الملف فاضي', 'vault-no-password': 'لازم تكتب الباسورد', 'vault-not-found': 'الباسورد ده مش موجود'
};
const WEAK = { short: 'قصير', 'digits-only': 'أرقام بس', 'letters-only': 'حروف بس', common: 'مشهور جدًا', repeated: 'حرف متكرر', sequence: 'ترتيب سهل زي 1234', year: 'فيه سنة', 'has-username': 'فيه اسم المستخدم', 'has-site-name': 'فيه اسم الموقع' };
const verr = (e) => VERR[e && e.message] || ('حصلت مشكلة: ' + (e && e.message));

let vEntries = []; let vAudit = { weak: [], reused: [] }; let vEditing = null;
// The vault session secret from unlock: kept only in this variable, so a reload means unlocking again.
let vS = null;
const vact = (name, args) => act(name, { ...(args || {}), s: vS });

async function vRefresh() {
  let st; try { st = await act('vault-status'); } catch (e) { toast(verr(e)); return; }
  if (!st.unlocked) vS = null;
  const open = st.unlocked && !!vS;
  $('#vCreate').hidden = st.exists; $('#vLocked').hidden = !st.exists || open; $('#vOpen').hidden = !open;
  $('#vWait').textContent = st.waitSeconds ? `محاولات غلط كتير: استنى ${st.waitSeconds} ثانية` : '';
  if (!open) { vEntries = []; return; }
  try { vEntries = await vact('vault-list'); vAudit = await vact('vault-audit'); } catch (e) { if (e.message === 'vault-locked') return vRefresh(); toast(verr(e)); }
  vRender();
}

function vRender() {
  const q = ($('#vSearch').value || '').trim().toLowerCase();
  const weak = new Map(vAudit.weak.map((w) => [w.id, w.reasons]));
  const reused = new Map(); for (const g of vAudit.reused) for (const id of g.ids) reused.set(id, g.count);
  const breached = vEntries.filter((e) => e.breached > 0).length;
  const unchecked = vEntries.filter((e) => e.breached == null).length;
  $('#vSummary').innerHTML = `<span><b>${vEntries.length}</b> باسورد</span>` +
    (breached ? `<span class="bad"><b>${breached}</b> اتسرّب قبل كده: غيّرهم فورًا</span>` : '') +
    (reused.size ? `<span class="warnc"><b>${reused.size}</b> متكرر في أكتر من موقع</span>` : '') +
    (weak.size ? `<span class="warnc"><b>${weak.size}</b> ضعيف</span>` : '') +
    (unchecked ? `<span class="muted">${unchecked} لسه ما اتفحصش</span>` : '');
  const list = vEntries.filter((e) => !q || (e.site + ' ' + e.username + ' ' + e.url).toLowerCase().includes(q));
  // The most urgent first: leaked, then reused, then weak.
  const rank = (e) => (e.breached > 0 ? 0 : reused.has(e.id) ? 1 : weak.has(e.id) ? 2 : 3);
  list.sort((a, b) => rank(a) - rank(b) || a.site.localeCompare(b.site));
  if (!list.length) { $('#vList').innerHTML = `<div class="empty">${vEntries.length ? 'مفيش نتايج' : 'الخزنة فاضية. ضيف باسورد أو استورد من كروم.'}</div>`; return; }
  $('#vList').innerHTML = list.map((e) => {
    const tags = [];
    if (e.breached > 0) tags.push(`<span class="badge critical">اتسرّب ${e.breached.toLocaleString('ar-EG')} مرة</span>`);
    if (reused.has(e.id)) tags.push(`<span class="badge warn">متكرر في ${reused.get(e.id)} مواقع</span>`);
    if (weak.has(e.id)) tags.push(`<span class="badge warn">ضعيف: ${esc(weak.get(e.id).map((r) => WEAK[r] || r).join('، '))}</span>`);
    if (e.breached === 0) tags.push('<span class="badge ok">مش متسرّب</span>');
    const link = /^https?:\/\//i.test(e.url) ? `<a href="${esc(e.url)}" target="_blank" rel="noopener noreferrer" dir="ltr">${esc(e.url)}</a>` : esc(e.url);
    return `<div class="finding ${e.breached > 0 ? 'critical' : reused.has(e.id) || weak.has(e.id) ? 'warn' : 'info'} vrow"><div class="vicon">${esc((e.site || '?').slice(0, 1).toUpperCase())}</div>
      <div><b>${esc(e.site)}</b> <span class="mono">${esc(e.username)}</span><div class="path">${link}</div><div class="vtags">${tags.join(' ')}</div><div class="vpw mono" id="pw-${esc(e.id)}"></div></div>
      <div class="vbtns"><button class="small primary" data-copy="${esc(e.id)}">انسخ الباسورد</button> <button class="small" data-copyu="${esc(e.id)}">انسخ اليوزر</button> <button class="small" data-show="${esc(e.id)}">اعرض</button> <button class="small" data-edit="${esc(e.id)}">عدّل</button> <button class="small danger-outline" data-del="${esc(e.id)}">امسح</button></div></div>`;
  }).join('');
  const on = (sel, fn) => $('#vList').querySelectorAll(sel).forEach((b) => b.addEventListener('click', () => fn(b).catch((e) => { if (e.message === 'vault-locked') vRefresh(); toast(verr(e)); })));
  on('[data-copy]', async (b) => { const x = await vact('vault-get', { id: b.dataset.copy }); await copySecret(x.password); toast('الباسورد اتنسخ، وهيتمسح من الحافظة بعد 30 ثانية'); });
  on('[data-copyu]', async (b) => { const x = vEntries.find((e) => e.id === b.dataset.copyu); await navigator.clipboard.writeText(x.username || ''); toast('اليوزر اتنسخ'); });
  on('[data-show]', async (b) => {
    const el = document.getElementById('pw-' + b.dataset.show);
    if (el.textContent) { el.textContent = ''; b.textContent = 'اعرض'; return; }
    const x = await vact('vault-get', { id: b.dataset.show }); el.textContent = x.password + (x.notes ? '\n' + x.notes : ''); b.textContent = 'خبّي';
    setTimeout(() => { el.textContent = ''; b.textContent = 'اعرض'; }, 20000);
  });
  on('[data-edit]', async (b) => { const x = await vact('vault-get', { id: b.dataset.edit }); openForm(x); });
  on('[data-del]', async (b) => { const x = vEntries.find((e) => e.id === b.dataset.del); if (!confirm(`هتمسح باسورد ${x.site} (${x.username}) نهائي. تمام؟`)) return; await vact('vault-remove', { id: x.id }); vRefresh(); });
}

let clipTimer = null;
async function copySecret(text) {
  await navigator.clipboard.writeText(text);
  clearTimeout(clipTimer);
  clipTimer = setTimeout(() => navigator.clipboard.writeText('').catch(() => {}), 30000);
}

function openForm(x) {
  vEditing = x ? x.id : null;
  $('#vFormTitle').textContent = x ? 'عدّل ' + x.site : 'باسورد جديد';
  $('#fSite').value = x ? x.site : ''; $('#fUrl').value = x ? x.url : ''; $('#fUser').value = x ? x.username : '';
  $('#fPass').value = x ? x.password : ''; $('#fNotes').value = x ? x.notes || '' : '';
  $('#vForm').hidden = false; $('#fSite').focus();
}
function closeForm() { $('#vForm').hidden = true; vEditing = null; $('#vEntryForm').reset(); }

function vInit() {
  $('#vCreateForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const a = $('#vNew1').value, b = $('#vNew2').value;
    if (a !== b) return toast('الباسوردين مش زي بعض');
    if ([...a].length < 12) return toast(VERR['vault-master-too-short']);
    const btn = ev.submitter; btn.disabled = true; btn.textContent = 'بيعمل الخزنة...';
    try { const r = await act('vault-create', { master: a }); vS = r.session || null; $('#vCreateForm').reset(); toast('الخزنة اتعملت ومفتوحة'); } catch (e) { toast(verr(e)); }
    btn.disabled = false; btn.textContent = 'اعمل الخزنة'; vRefresh();
  });
  $('#vUnlockForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = ev.submitter; btn.disabled = true; btn.textContent = 'بيفتح...';
    try {
      const r = await act('vault-unlock', { master: $('#vMaster').value });
      if (!r.ok) toast(r.reason === 'wait' ? `استنى ${r.waitSeconds} ثانية` : VERR['vault-bad-master']); else { vS = r.session || null; $('#vMaster').value = ''; }
    } catch (e) { toast(verr(e)); }
    btn.disabled = false; btn.textContent = 'افتح'; vRefresh();
  });
  $('#vLockBtn').addEventListener('click', async () => { vS = null; await act('vault-lock').catch(() => {}); vRefresh(); });
  $('#vAddBtn').addEventListener('click', () => openForm(null));
  $('#fCancel').addEventListener('click', closeForm);
  $('#fGen').addEventListener('click', async () => { const r = await act('vault-generate', { length: 20 }); $('#fPass').value = r.password; });
  $('#vEntryForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const entry = { site: $('#fSite').value, url: $('#fUrl').value, username: $('#fUser').value, password: $('#fPass').value, notes: $('#fNotes').value };
    try { if (vEditing) await vact('vault-update', { id: vEditing, patch: entry }); else await vact('vault-add', { entry }); closeForm(); toast('اتحفظ'); } catch (e) { toast(verr(e)); }
    vRefresh();
  });
  $('#vSearch').addEventListener('input', vRender);
  $('#vCsv').addEventListener('change', async () => {
    const f = $('#vCsv').files[0]; if (!f) return;
    const csv = await f.text(); $('#vCsv').value = '';
    try {
      const r = await vact('vault-import', { csv });
      alert(`اتنقل ${r.imported} باسورد للخزنة.\n${r.duplicates ? r.duplicates + ' كانوا موجودين بالفعل.\n' : ''}${r.conflicts ? r.conflicts + ' موجودين بباسورد مختلف (ما اتغيروش، راجعهم بنفسك).\n' : ''}${r.skipped ? r.skipped + ' من غير باسورد اتسابوا.\n' : ''}\nمهم جدًا: امسح ملف ${f.name} دلوقتي (وفضّي سلة المحذوفات)، لأن فيه كل الباسوردات مكشوفة.\nبعدها دوس "افحص لو اتسرّبت".`);
    } catch (e) { toast(verr(e)); }
    vRefresh();
  });
  $('#vCheckBtn').addEventListener('click', async () => {
    const b = $('#vCheckBtn'); b.disabled = true; b.textContent = 'بيفحص...';
    try {
      const r = await vact('vault-breach');
      toast(r.breached ? `${r.breached} باسورد اتسرّب قبل كده. غيّرهم من المواقع نفسها` : `اتفحص ${r.checked} باسورد، ومفيش ولا واحد متسرّب`);
    } catch (e) { toast(verr(e)); }
    b.disabled = false; b.textContent = 'افحص لو اتسرّبت'; vRefresh();
  });
  $('#lockBrowsersBtn').addEventListener('click', async () => {
    if (!confirm('كروم وإيدج مش هيعرضوا يحفظوا باسوردات تاني، وهيكتبوا "managed by your organization". الباسوردات المحفوظة فيهم دلوقتي بتفضل لحد ما تمسحها بنفسك. تمام؟')) return;
    const r = await act('browser-lockdown').catch((e) => ({ ok: false, error: e.message }));
    toast(r.ok ? 'اتقفل. اقفل كروم وإيدج وافتحهم تاني' : r.declined ? 'اتلغت' : 'ما اتقفلش');
  });
}

// ---------- network page ----------
async function netRefresh() {
  let r; try { r = await act('net-status'); } catch { return; }
  const s = r.stats;
  $('#netStats').innerHTML = [
    ['الجدار الناري الذكي', s && Date.now() - Date.parse(s.time) < 3 * 60000 ? 'on' : 'off', s ? `شاف ${s.seenPrograms} برنامج بيستخدم النت` : 'بيبدأ مع خدمة النظام'],
    ['برامج اتقتلت', s && s.kills ? 'part' : 'on', s ? `${s.kills} برنامج حاول يسرّب بيانات` : '-'],
    ['DNS بيفلتر المواقع', 'on', 'Quad9 مشفّر: بيمنع مواقع التصيد والبرامج الخبيثة']
  ].map(([n, st, d], i) => layerHTML(n, st, d, ['net', 'bolt', 'shield'][i])).join('');
  const bl = r.blocked || [];
  $('#netBlocked').innerHTML = bl.length ? bl.map((b) => findingHTML({ sev: 'danger', icon: 'net', title: esc((b.program || '').split('\\').pop()) + ' <span class="badge danger">النت مقفول</span>', body: `<span class="path">${esc(b.program)}</span>${esc(b.description || '')}`, acts: `<button class="small ghost" data-unblock="${esc(b.program)}">افتحله النت</button>` })).join('') : `<div class="empty good">${ic('check')} مفيش برامج مقفول عليها النت.</div>`;
  $('#netBlocked').querySelectorAll('[data-unblock]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm('البرنامج ده اتقفل عليه النت لأنه عمل حاجة زي برامج السرقة:\n' + b.dataset.unblock + '\n\nافتحله النت بس لو إنت متأكد 100% إنه سليم.')) return;
    b.disabled = true; b.textContent = 'مستني موافقة ويندوز...';
    const x = await act('net-unblock', { file: b.dataset.unblock }).catch((e) => ({ ok: false, reason: e.message }));
    toast(x.ok ? 'اتفتحله النت' : x.declined ? 'اتلغت' : 'ما اتفتحش'); netRefresh();
  }));
  const p = r.programs || [];
  $('#netSeenCount').textContent = p.length ? `(${p.length})` : '';
  $('#netSeen').innerHTML = p.map((x) => { const s = x.action ? 'danger' : x.signature === 'Valid' ? 'ok' : 'warn'; return `<div class="ev ${s}"><span class="evic">${ic(x.action ? 'alert' : x.signature === 'Valid' ? 'check' : 'net')}</span><div><b>${esc(x.path.split('\\').pop())} <span class="badge ${s}">${x.action ? 'اتمنع' : x.signature === 'Valid' ? 'موقّع' : 'مش موقّع'}</span></b>${x.signer ? `<div class="why">${esc(x.signer)}</div>` : ''}<div class="path">${esc(x.path)}</div><div class="path">${esc((x.names || []).slice(0, 6).join(', '))}</div></div><span class="t">${when(x.last)}</span></div>`; }).join('') || '<div class="empty">لسه.</div>';
}

const SEC = { open: 'مفتوحة من غير باسورد', wep: 'WEP قديم جدًا', 'wpa-tkip': 'WPA/TKIP ضعيف', wpa2: 'WPA2 كويس', wpa3: 'WPA3 ممتاز', unknown: 'مش معروف' };
function lanRender(r) {
  if (!r) { $('#lanInfo').innerHTML = '<div class="empty">ما اتعملش فحص لسه.</div>'; return; }
  const n = r.network || {};
  $('#lanInfo').innerHTML = n.gateway ? `<div class="card lan"><div><small>الشبكة</small><b>${esc(n.ssid || n.adapter || '')}</b></div><div><small>الأمان</small><b>${esc(SEC[n.wifiSecurity] || (n.media || 'كابل'))}</b></div><div><small>نوع الشبكة</small><b>${n.profile === 'Public' ? 'عامة (أأمن)' : n.profile === 'Private' ? 'خاصة' : esc(n.profile)}</b></div><div><small>الراوتر</small><b dir="ltr">${esc(n.gateway)}</b></div><div><small>DNS</small><b dir="ltr">${esc((n.dns || []).join(', '))}</b></div><div><small>آخر فحص</small><b>${when(r.time)}</b></div></div>` : '';
  const f = r.findings || [];
  $('#lanFindings').innerHTML = f.map((x) => findingHTML({ sev: x.severity, icon: 'net', title: esc(x.title), body: x.detail ? esc(x.detail) : '', note: x.fix && x.fix.ar && x.fix.by !== 'kguard' ? 'الحل: ' + esc(x.fix.ar) : '', acts: x.fix && x.fix.by === 'kguard' ? `<button class="small primary" data-lanfix="${esc(x.fix.action)}">صلّحها</button>` : '' })).join('');
  $('#lanFindings').querySelectorAll('[data-lanfix]').forEach((b) => b.addEventListener('click', async () => { b.disabled = true; const x = await act(b.dataset.lanfix).catch(() => ({})); toast(x.declined ? 'اتلغت' : 'اتصلحت'); }));
  const d = r.devices || [];
  $('#lanDevices').innerHTML = d.length ? `<h3>الأجهزة على الشبكة (${d.length})</h3><table class="tbl"><thead><tr><th>العنوان</th><th>الجهاز</th><th>MAC</th><th></th></tr></thead><tbody>${d.map((x) => `<tr class="${x.new ? 'newdev' : ''}"><td dir="ltr">${esc(x.ip)}</td><td>${x.isThisPc ? '<b>الجهاز ده</b>' : x.isGateway ? '<b>الراوتر</b>' : ''} ${esc(x.name || x.vendor || 'مش معروف')}</td><td dir="ltr" class="mono">${esc(x.mac)}</td><td>${x.new ? '<span class="badge warn">جديد</span>' : ''}</td></tr>`).join('')}</tbody></table>` : '';
}
function lanInit() {
  act('lan-last').then(lanRender).catch(() => {});
  $('#lanBtn').addEventListener('click', async () => {
    const b = $('#lanBtn'); b.disabled = true; b.textContent = 'بيفحص الشبكة (حوالي 15 ثانية)...';
    try { lanRender(await act('lan-scan')); } catch (e) { toast('حصلت مشكلة: ' + e.message); }
    b.disabled = false; b.textContent = 'افحص الشبكة';
  });
}

// ---------- software updates (home page) ----------
let updShowAll = false;
function updRender(r) {
  if (!r) { $('#updList').innerHTML = '<div class="empty">لسه ما اتفحصش. أول فحص بيحصل بعد كام دقيقة من تشغيل الجهاز.</div>'; $('#updCount').textContent = ''; return; }
  $('#updWhen').textContent = 'آخر فحص ' + when(r.time);
  const apps = (r.apps || []).slice().sort((a, b) => (b.risky - a.risky) || a.name.localeCompare(b.name));
  $('#updCount').textContent = r.risky || '';
  if (!apps.length) { $('#updList').innerHTML = '<div class="empty">كل البرامج متحدّثة.</div>'; return; }
  const shown = updShowAll ? apps : apps.filter((a) => a.risky);
  $('#updList').innerHTML = (shown.length ? shown.map((a) => findingHTML({ sev: a.risky ? 'warn' : 'info', icon: 'refresh', title: esc(a.name) + (a.risky ? ' <span class="badge warn">مهم</span>' : ''), body: `<span class="path">${esc(a.version)} → ${esc(a.available)}</span>`, acts: `<button class="small ${a.risky ? 'primary' : 'ghost'}" data-upd="${esc(a.id)}">حدّث</button>` })).join('') : `<div class="empty good">${ic('check')} مفيش تحديثات مهمة.</div>`) +
    (apps.length > shown.length ? `<button id="updAll" class="small ghost">اعرض كل البرامج (${apps.length})</button>` : '');
  const all = $('#updAll'); if (all) all.addEventListener('click', () => { updShowAll = true; updRender(r); });
  $('#updList').querySelectorAll('[data-upd]').forEach((b) => b.addEventListener('click', async () => {
    const a = apps.find((x) => x.id === b.dataset.upd);
    if (!confirm(`هيتحدّث ${a.name} من ${a.version} لـ ${a.available} من مصدره الرسمي (winget).\n\n• التحديث بيوافق على شروط ترخيص البرنامج بالنيابة عنك.\n• اقفل البرنامج الأول لو مفتوح.\n• لو البرنامج ده مكرك، التحديث ممكن يبوّظ الكراك.\n• بعض البرامج ويندوز هيطلب موافقة مدير ليها.\n\nنكمّل؟`)) return;
    b.disabled = true; b.textContent = 'بيتحدّث...';
    const x = await act('update-app', { id: a.id }).catch((e) => ({ ok: false, tail: e.message }));
    toast(x.ok ? `${a.name} اتحدّث` : `ما اتحدّثش (${x.code || x.reason || ''})`);
    updRender(await act('updates').catch(() => r));
  }));
}
function updInit() {
  act('updates').then(updRender).catch(() => {});
  $('#updCheckBtn').addEventListener('click', async () => {
    const b = $('#updCheckBtn'); b.disabled = true; b.textContent = 'بيدوّر (دقيقة تقريبًا)...';
    try { updRender(await act('updates-check')); } catch (e) { toast('حصلت مشكلة: ' + e.message); }
    b.disabled = false; b.textContent = 'دوّر على تحديثات دلوقتي';
  });
}

vInit(); lanInit(); updInit();
document.querySelectorAll('.tab').forEach((t) => t.addEventListener('click', () => { if (t.dataset.tab === 'vault') vRefresh(); if (t.dataset.tab === 'network') netRefresh(); }));
setInterval(() => { if ($('#network').classList.contains('active')) netRefresh(); if ($('#vault').classList.contains('active') && !$('#vOpen').hidden && $('#vForm').hidden) act('vault-status').then((s) => { if (!s.unlocked) vRefresh(); }).catch(() => {}); }, 30000);
