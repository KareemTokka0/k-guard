'use strict';
// K Vault page and the network page. Uses $, esc, act, toast, when from app.js.
const VERR = {
  'vault-bad-master': 'الباسورد الرئيسي غلط', 'vault-master-too-short': 'الباسورد الرئيسي لازم يبقى 12 حرف على الأقل',
  'vault-locked': 'الخزنة اتقفلت لوحدها، افتحها تاني', 'vault-exists': 'الخزنة موجودة بالفعل', 'vault-missing': 'مفيش خزنة لسه',
  'vault-damaged': 'ملف الخزنة بايظ. فيه نسخة احتياطية vault.kgv.bak في فولدر K Guard', 'vault-csv-header': 'الملف ده مش ملف باسوردات من كروم أو إيدج',
  'vault-csv-empty': 'الملف فاضي', 'vault-no-password': 'لازم تكتب الباسورد', 'vault-not-found': 'الباسورد ده مش موجود',
  'vault-too-long-password': 'الباسورد أطول من 1024 حرف، فما اتحفظش', 'vault-too-long-notes': 'الملاحظة أطول من 8192 حرف، فما اتحفظتش. قصّرها وجرّب تاني'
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

// ---------- changing passwords ----------
// Accounts that unlock other accounts or money come first: e-mail (password resets), social, banks and wallets.
const KEY_SITES = [
  [/(^|\.)(google|gmail|youtube)\./, 1], [/(^|\.)(live|outlook|hotmail|microsoft|office)\./, 1], [/(^|\.)(icloud|apple)\./, 1], [/(^|\.)yahoo\./, 1],
  [/(^|\.)(facebook|instagram|whatsapp|meta|threads)\./, 2], [/(^|\.)(x|twitter|tiktok|linkedin|snapchat|telegram|discord)\./, 2],
  [/bank|banque|cib|nbe|qnb|hsbc|alahli|misr|instapay|fawry|paypal|payoneer|binance|wallet|vodafone|etisalat|orange|we\.com\.eg/, 2],
  [/(^|\.)(amazon|noon|jumia|aliexpress|github|godaddy|namecheap|hostinger|cpanel|adobe|steam|epicgames|playstation|xbox)\./, 3]
];
// Pages where each site changes a password. Others use the standard address /.well-known/change-password, which
// sites that support it redirect to their own page (the site's home otherwise).
const CHANGE_URLS = [
  [/(^|\.)(google|gmail|youtube)\./, 'https://myaccount.google.com/signinoptions/password'],
  [/(^|\.)(facebook|meta)\./, 'https://accountscenter.facebook.com/password_and_security/password/change'],
  [/(^|\.)instagram\./, 'https://accountscenter.instagram.com/password_and_security/password/change'],
  [/(^|\.)(live|outlook|hotmail|microsoft|office)\./, 'https://account.live.com/password/Change'],
  [/(^|\.)(x|twitter)\./, 'https://x.com/settings/password'],
  [/(^|\.)(apple|icloud)\./, 'https://account.apple.com/account/manage'],
  [/(^|\.)linkedin\./, 'https://www.linkedin.com/mypreferences/d/change-password'],
  [/(^|\.)github\./, 'https://github.com/settings/security'],
  [/(^|\.)amazon\./, 'https://www.amazon.com/ax/account/manage'],
  [/(^|\.)discord\./, 'https://discord.com/channels/@me'],
  [/(^|\.)tiktok\./, 'https://www.tiktok.com/setting']
];
const hostOf = (u) => { try { return new URL(/^https?:\/\//i.test(u) ? u : 'https://' + u).hostname.toLowerCase(); } catch { return ''; } };
function changeUrl(e) {
  const h = hostOf(e.url) || hostOf(e.site); if (!h) return null;
  const known = CHANGE_URLS.find(([re]) => re.test(h)); if (known) return known[1];
  return `https://${h}/.well-known/change-password`;
}
const keyTier = (e) => { const h = hostOf(e.url) + ' ' + String(e.site || '').toLowerCase(); const k = KEY_SITES.find(([re]) => re.test(h)); return k ? k[1] : 9; };
let vFilter = 'todo'; let vChanging = null; // { id, pw }

function vRender() {
  const q = ($('#vSearch').value || '').trim().toLowerCase();
  const weak = new Map(vAudit.weak.map((w) => [w.id, w.reasons]));
  const reused = new Map(); for (const g of vAudit.reused) for (const id of g.ids) reused.set(id, g.count);
  // Every password that was in Chrome before the vault may already be known to a thief, so each one needs a new password once.
  const done = (e) => !!e.passwordChanged;
  const changed = vEntries.filter(done).length;
  const breached = vEntries.filter((e) => e.breached > 0).length;
  const pct = vEntries.length ? Math.round((changed / vEntries.length) * 100) : 0;
  $('#vSummary').innerHTML = `<div class="vprog"><div><b>اتغيّر ${changed} من ${vEntries.length}</b><small>كل باسورد كان محفوظ في المتصفح الأحسن يتغيّر مرة. ابدأ بالمهمين: الإيميل، وبعده السوشيال، وبعده البنوك.</small></div><div class="bar"><i style="width:${pct}%"></i></div></div>
    <div class="chips" id="vFilter"><button class="chip ${vFilter === 'todo' ? 'active' : ''}" data-vf="todo">محتاج يتغيّر (${vEntries.length - changed})</button><button class="chip ${vFilter === 'done' ? 'active' : ''}" data-vf="done">اتغيّر (${changed})</button><button class="chip ${vFilter === 'all' ? 'active' : ''}" data-vf="all">الكل</button></div>` +
    (breached ? `<span class="bad"><b>${breached}</b> متسرّب في اختراقات معروفة</span> ` : '') +
    (reused.size ? `<span class="warnc"><b>${reused.size}</b> متكرر في أكتر من موقع</span> ` : '') +
    (weak.size ? `<span class="warnc"><b>${weak.size}</b> ضعيف</span>` : '');
  $$('#vFilter [data-vf]').forEach((c) => c.addEventListener('click', () => { vFilter = c.dataset.vf; vRender(); }));
  const list = vEntries.filter((e) => (!q || (e.site + ' ' + e.username + ' ' + e.url).toLowerCase().includes(q)) && (vFilter === 'all' || (vFilter === 'done' ? done(e) : !done(e))));
  // Most urgent first: important accounts, then leaked, reused, weak.
  const rank = (e) => keyTier(e) * 10 + (e.breached > 0 ? 0 : reused.has(e.id) ? 1 : weak.has(e.id) ? 2 : 3);
  list.sort((a, b) => rank(a) - rank(b) || a.site.localeCompare(b.site));
  if (!list.length) { $('#vList').innerHTML = `<div class="empty ${vFilter === 'todo' && vEntries.length ? 'good' : ''}">${!vEntries.length ? 'الخزنة فاضية. ضيف باسورد أو استورد من كروم.' : vFilter === 'todo' ? 'كل الباسوردات اتغيّرت. برافو.' : 'مفيش نتايج'}</div>`; return; }
  $('#vList').innerHTML = list.map((e) => {
    const tags = [];
    if (done(e)) tags.push(`<span class="badge ok">اتغيّر ${when(e.passwordChanged)}</span>`);
    else if (keyTier(e) <= 2) tags.push('<span class="badge critical">حساب مهم: غيّره الأول</span>');
    if (e.breached > 0) tags.push(`<span class="badge critical">اتسرّب ${e.breached.toLocaleString('ar-EG')} مرة</span>`);
    if (reused.has(e.id)) tags.push(`<span class="badge warn">متكرر في ${reused.get(e.id)} مواقع</span>`);
    if (weak.has(e.id)) tags.push(`<span class="badge warn">ضعيف: ${esc(weak.get(e.id).map((r) => WEAK[r] || r).join('، '))}</span>`);
    if (e.breached === 0) tags.push('<span class="badge ok">مش متسرّب</span>');
    const link = /^https?:\/\//i.test(e.url) ? `<a href="${esc(e.url)}" target="_blank" rel="noopener noreferrer" dir="ltr">${esc(e.url)}</a>` : esc(e.url);
    const chg = vChanging && vChanging.id === e.id;
    const steps = chg ? `<div class="chgbox">
        <b>غيّر الباسورد في 4 خطوات</b>
        <ol>
          <li><button class="small ghost" data-chopen="${esc(e.id)}">افتح صفحة التغيير</button> <span class="muted small">بتفتح في المتصفح. لو طلبت تسجيل دخول، سجّل الأول.</span></li>
          <li><button class="small ghost" data-copy="${esc(e.id)}">انسخ الباسورد القديم</button> <span class="muted small">والزقه في خانة الباسورد الحالي.</span></li>
          <li><button class="small primary" data-chnew="${esc(e.id)}">انسخ الباسورد الجديد</button> <span class="mono">${esc(vChanging.pw)}</span> <span class="muted small">والزقه في خانة الجديد (ومرة كمان للتأكيد).</span></li>
          <li><button class="small primary" data-chsave="${esc(e.id)}">اتغيّر في الموقع، احفظه في الخزنة</button> <button class="small ghost" data-chcancel="1">إلغاء</button></li>
        </ol>
        <p class="hint">الحافظة بتتمسح لوحدها بعد 30 ثانية. ماتدوسش "احفظه" غير لما الموقع يقولك إن الباسورد اتغيّر.</p></div>` : '';
    return `<div class="finding ${done(e) ? 'ok' : e.breached > 0 || keyTier(e) <= 2 ? 'critical' : reused.has(e.id) || weak.has(e.id) ? 'warn' : 'info'} vrow"><div class="vicon">${esc((e.site || '?').slice(0, 1).toUpperCase())}</div>
      <div><b>${esc(e.site)}</b> <span class="mono">${esc(e.username)}</span><div class="path">${link}</div><div class="vtags">${tags.join(' ')}</div><div class="vpw mono" id="pw-${esc(e.id)}"></div>${steps}</div>
      <div class="vbtns">${!chg && changeUrl(e) ? `<button class="small ${done(e) ? 'ghost' : 'primary'}" data-change="${esc(e.id)}">${done(e) ? 'غيّره تاني' : 'غيّره'}</button> ` : ''}<button class="small" data-copy="${esc(e.id)}">انسخ الباسورد</button> <button class="small" data-copyu="${esc(e.id)}">انسخ اليوزر</button> <button class="small" data-show="${esc(e.id)}">اعرض</button> <button class="small" data-edit="${esc(e.id)}">عدّل</button> <button class="small danger-outline" data-del="${esc(e.id)}">امسح</button></div></div>`;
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
  // Change flow: a new strong password is made here, the site's change page opens in the browser, the user pastes
  // old and new there, and only after the site confirms does the new one replace the old in the vault.
  on('[data-change]', async (b) => {
    const e = vEntries.find((x) => x.id === b.dataset.change);
    const r = await act('vault-generate', { length: 20 });
    vChanging = { id: e.id, pw: r.password };
    vRender();
    window.open(changeUrl(e), '_blank', 'noopener');
  });
  on('[data-chopen]', async (b) => { const e = vEntries.find((x) => x.id === b.dataset.chopen); window.open(changeUrl(e), '_blank', 'noopener'); });
  on('[data-chnew]', async () => { await copySecret(vChanging.pw); toast('الباسورد الجديد اتنسخ'); });
  on('[data-chcancel]', async () => { vChanging = null; vRender(); });
  on('[data-chsave]', async (b) => {
    const e = vEntries.find((x) => x.id === b.dataset.chsave);
    if (!confirm(`الموقع قالك إن باسورد ${e.site} اتغيّر؟\nلو دوست "احفظه" قبل ما يتغيّر فعلًا، الباسورد اللي في الخزنة هيبقى غلط.`)) return;
    await vact('vault-update', { id: e.id, patch: { password: vChanging.pw } });
    vChanging = null; toast(`${e.site}: الباسورد الجديد اتحفظ في الخزنة`); vRefresh();
  });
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
      alert(`اتنقل ${r.imported} باسورد للخزنة.\n${r.duplicates ? r.duplicates + ' كانوا موجودين بالفعل.\n' : ''}${r.conflicts ? r.conflicts + ' موجودين بباسورد مختلف (ما اتغيروش، راجعهم بنفسك).\n' : ''}${r.skipped ? r.skipped + ' من غير باسورد اتسابوا.\n' : ''}${r.tooLong ? r.tooLong + ' أطول من المسموح ما اتنقلوش، راجعهم بنفسك.\n' : ''}\nمهم جدًا: امسح ملف ${f.name} دلوقتي (وفضّي سلة المحذوفات)، لأن فيه كل الباسوردات مكشوفة.\nبعدها دوس "افحص لو اتسرّبت".`);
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

vInit(); lanInit();
document.querySelectorAll('.tab').forEach((t) => t.addEventListener('click', () => { if (t.dataset.tab === 'vault') vRefresh(); if (t.dataset.tab === 'network') netRefresh(); }));
setInterval(() => { if ($('#network').classList.contains('active')) netRefresh(); if ($('#vault').classList.contains('active') && !$('#vOpen').hidden && $('#vForm').hidden) act('vault-status').then((s) => { if (!s.unlocked) vRefresh(); }).catch(() => {}); }, 30000);
