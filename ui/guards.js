'use strict';
// Guards: one definition per protection layer. Each one draws its card, its segment in the home ring, and its
// own panel (what it does, its settings, its exceptions, what it did lately). Uses globals from app.js.
let gSettings = null; let gExc = null; let gBr = null;

const sysOn = () => !!(status && status.systemService && status.systemService.alive);
const GUARDS = [
  { id: 'proc', name: 'حارس العمليات', icon: 'bolt', exc: 'process', ev: (e) => e.type === 'process' || (e.type === 'decision' && e.action === 'held-game-mode'),
    st: () => (status.procMode ? 'on' : 'part'), sub: () => (status.mode === 'strict' ? 'صارم: بيجمّد المشبوه ويسألك' : 'مراقبة بس: مش بيمنع'),
    what: 'بيشوف كل برنامج لحظة ما يبدأ. لو برنامج نازل من النت أو طالع من ملف مضغوط بيحاول يشغّل أدوات النظام بالطريقة اللي برامج السرقة بتعملها، K Guard بيجمّده ويسألك، ولو الهجوم مؤكد بيقتله على طول.',
    settings: () => `${row('وضع الحماية', 'صارم بيمنع ويسأل. مراقبة بس بيسجّل من غير ما يمنع (محتاج موافقة مدير).', `<div class="chips"><button class="chip ${status.mode === 'strict' ? 'active' : ''}" data-mode="strict">صارم</button><button class="chip ${status.mode === 'audit' ? 'active' : ''}" data-mode="audit">مراقبة بس</button></div>`)}
      ${row('وقت القرار', `البرنامج المتجمّد بيستنى ردك ${gSettings ? gSettings.decisionTimeout : 120} ثانية، وبعدها بيتقفل.`, '')}
      ${row('ألعاب مكركة إنت قررت تسيبها', (gSettings && gSettings.keptCracked.length ? gSettings.keptCracked.map((x) => esc(typeof x === 'string' ? x : x.path || x.folder || '')).join('<br>') : 'مفيش'), '')}` },
  { id: 'dl', name: 'حارس التنزيلات', icon: 'down', exc: 'file', ev: (e) => e.type === 'download' || e.type === 'file',
    st: () => 'on', sub: () => `بيراقب ${(gSettings ? gSettings.watchDownloads : status.watching || []).length} فولدر`,
    what: 'أي ملف مضغوط أو برنامج بينزل بيتفحص أول ما يوصل: بيبص جوه الملفات المضغوطة من غير ما يفتحها، وبيعرف الكراكات المزيّفة والملفات المتنكرة. الخطير بيتعزل قبل ما تفتحه.',
    settings: () => `${row('الفولدرات المراقبة', (gSettings ? gSettings.watchDownloads : status.watching || []).map((d) => `<span class="path">${esc(d)}</span>`).join(''), `<button class="ghost small" id="gWatchBtn">${ic('plus', 'ic')} اختار فولدر</button>`)}
      ${row('عزل الملفات الخطيرة', 'الملف المؤكد إنه خبيث بيتنقل للعزل فورًا.', `<span class="st on">شغال</span>`)}` },
  { id: 'usb', name: 'حارس الفلاشات', icon: 'usb', ev: (e) => e.type === 'usb',
    st: () => 'on', sub: () => (gSettings && gSettings.usbDefenderScan === false ? 'بيدوّر على فيروس الاختصارات بس' : 'فيروس الاختصارات + فحص Defender'),
    what: 'أي فلاشة أو كارت يدخل الجهاز بيتفحص فورًا: بيدوّر على فيروس الاختصارات اللي بيخبّي فولدراتك، وعلى ملفات التشغيل التلقائي، وبعدها Defender بيفحص الفلاشة كلها. مفيش ملف عليها بيتفتح.',
    settings: () => row('فحص Defender الكامل للفلاشة', 'بيفحص كل ملف على الفلاشة في الخلفية أول ما تدخل.', sw('usbDefenderScan', !gSettings || gSettings.usbDefenderScan !== false)) },
  { id: 'cred', name: 'حماية الباسوردات', icon: 'key', ev: (e) => e.type === 'credential',
    st: () => (sysOn() ? 'on' : 'off'), sub: () => (sysOn() ? 'أي برنامج غريب يلمسها بيتقتل' : 'محتاجة خدمة النظام'),
    what: 'ملفات الباسوردات والكوكيز في كروم وإيدج وفايرفوكس وتليجرام وديسكورد عليها حراسة من ويندوز نفسه. أي برنامج غير المتصفح نفسه أو برامج مايكروسوفت يحاول يقراها بيتقتل في نفس اللحظة. دي أول حاجة برامج السرقة بتدوّر عليها.',
    settings: () => row('مين مسموح له', 'المتصفح نفسه من مكان تسطيبه، وبرامج مايكروسوفت الموقّعة (ويندوز وPC Manager). مفيش استثناءات تانية عشان دي أخطر نقطة في الجهاز.', '') },
  { id: 'ransom', name: 'الحماية من الفدية', icon: 'flame', ev: (e) => e.type === 'ransomware' || (e.type === 'protection' && /cfa/.test(e.action || '')) || (e.type === 'defender' && e.action === 'cfa-block'),
    st: () => (status.hardened && sysOn() ? 'on' : status.hardened ? 'part' : 'off'), sub: () => 'فولدرات محمية + ملفات طُعم',
    what: 'برنامج الفدية بيشفّر ملفاتك ويطلب فلوس عشان يرجّعها. الحماية هنا طبقتين: (1) ويندوز نفسه (Controlled Folder Access) بيمنع أي برنامج مش معروف إنه يعدّل أو يمسح أو يشفّر أي ملف جوه الفولدرات المحمية، والبرامج المعروفة (أوفيس، فوتوشوب، المتصفح) بتشتغل عادي. (2) K Guard بيحط في كل فولدر محمي ملفين طُعم اسمهم "K Guard - do not touch"، وأي برنامج يلمسهم بيتقتل فورًا قبل ما يكمّل على ملفاتك.',
    settings: () => {
      const mine = status.protectFolders || [];
      return `${row('محميين دايمًا من ويندوز', 'Documents، Pictures، Videos، Music، Desktop، Favorites. دول ويندوز بيحميهم لوحده ومش بيتشالوا.', '')}
      <div class="srow"><div><b>فولدرات إنت ضفتها</b><small>أي فولدر شغل مهم (مشاريع، صور العملاء، الحسابات). الملفات جوه الفولدر وكل الفولدرات اللي جواه بتتحمى. الطُعم بيتحط فيه خلال نص ساعة.</small>
        ${mine.length ? mine.map((d) => `<div class="exrow"><span class="path">${esc(d)}</span><button class="ghost small" data-unprotect="${esc(d)}">${ic('trash', 'ic')} شيل الحماية</button></div>`).join('') : '<div class="muted small">مفيش لسه.</div>'}</div></div>
      <div class="pathadd"><button class="primary" id="gProtectBtn">${ic('plus', 'ic')} اختار فولدر واحميه</button></div>
      ${defList('cfa', 'برامج مسموح لها تعدّل الفولدرات المحمية')}
      ${row('لو برنامج سليم اتمنع', 'هيوصلك إشعار من ويندوز، وفي سجل K Guard هتلاقي زرار "ده برنامج سليم، اسمح له" جنب المنع.', '')}`;
    } },
  { id: 'net', name: 'الجدار الناري الذكي', icon: 'net', exc: 'net', ev: (e) => e.type === 'network' || (e.type === 'settings' && /net/.test(e.action || '')),
    st: () => (sysOn() ? 'on' : 'off'), sub: () => 'بيقطع تسريب البيانات لتليجرام وديسكورد',
    what: 'برامج السرقة بتبعت اللي سرقته لبوت تليجرام أو webhook ديسكورد أو موقع رفع ملفات في ثواني. K Guard بيبص على كل اتصال، وأي برنامج (مش المتصفح ومش البرنامج الرسمي) يعمل كده بيتقتل ويتقفل عليه النت.',
    settings: () => `<div id="gNetBlocked">${spinner()}</div>` },
  { id: 'cam', name: 'الكاميرا والمايك', icon: 'cam', exc: 'cam', ev: (e) => e.type === 'privacy',
    st: () => 'on', sub: () => 'أي برنامج مجهول يشغّلهم بيتقفل',
    what: 'ويندوز بيسجّل كل برنامج بيستخدم الكاميرا أو المايك. K Guard بيقرا السجل ده: برنامج مش موقّع من فولدر المستخدم يشغّلهم من وراك بيتقفل فورًا، وأي برنامج تاني بيستخدمهم لأول مرة بيتسجّل.',
    settings: () => '' },
  { id: 'persist', name: 'حارس التشغيل التلقائي', icon: 'refresh', ev: (e) => e.type === 'persistence',
    st: () => 'on', sub: () => 'بيراقب البرامج اللي بتشتغل مع الجهاز',
    what: 'البرامج الخبيثة بتحط نفسها تشتغل مع ويندوز (Run، المهام المجدولة، الخدمات، فولدر Startup). K Guard بياخد صورة من الموجود وبيقولك على أي جديد، والخبيث المؤكد بيتشال لوحده.',
    settings: () => row('شيل الخبيث لوحده', 'أي تشغيل تلقائي مؤكد إنه خبيث بيتشال ويتعزل.', `<span class="st on">شغال</span>`) },
  { id: 'asr', name: 'أسلحة ويندوز المتقدمة', icon: 'shield', ev: (e) => (e.type === 'defender' && e.action === 'asr-block') || (e.type === 'protection' && /asr|exclusion|reapplied/.test(e.action || '')),
    st: () => (status.hardened ? 'on' : 'off'), sub: () => (status.hardened ? '18 قاعدة ASR + حماية الشبكة' : 'مقفولة'),
    what: 'Defender فيه أسلحة قوية مقفولة في العادي: 18 قاعدة ASR بتمنع الحيل المعروفة (ماكرو أوفيس، سكريبتات متشفّرة، سرقة lsass)، وحماية الشبكة. K Guard بيشغّلها وبيرجّعها لو حاجة قفلتها.',
    settings: () => `${status.hardened ? '' : row('الحماية الكاملة', 'مقفولة دلوقتي.', '<button class="primary small" id="gHarden">شغّلها</button>')}${defList('asr', 'برامج مستثناة من قواعد ASR')}` },
  { id: 'browser', name: 'حماية المتصفح', icon: 'browser', ev: (e) => e.type === 'browser',
    st: () => (gBr ? (gBr.shield ? 'on' : 'part') : 'part'), sub: () => (gBr && gBr.shield ? 'مانع الإعلانات شغال' : 'مانع الإعلانات مقفول'), link: 'browser',
    what: 'مانع إعلانات وتتبع في كروم، ومراجعة لكل إضافة، وكشف الاختصارات المتلعب فيها.', settings: () => '' },
  { id: 'dns', name: 'DNS بيفلتر المواقع', icon: 'net', ev: () => false,
    st: () => (status.hardened ? 'on' : 'off'), sub: () => 'Quad9 مشفّر',
    what: 'كل اسم موقع بتفتحه بيتسأل عنه Quad9 بشكل مشفّر، وQuad9 بيمنع مواقع التصيد والبرامج الخبيثة قبل ما الصفحة تفتح أصلًا. ومحدش على الشبكة يقدر يشوف إنت بتفتح إيه.', settings: () => '' },
  { id: 'game', name: 'وضع الألعاب', icon: 'game', ev: (e) => e.type === 'engine' && /game mode/.test(e.message || ''),
    st: () => (status.gameMode && status.gameMode.active ? 'on' : 'part'), sub: () => (status.gameMode && status.gameMode.active ? 'شغال دلوقتي' : status.gameMode && status.gameMode.auto !== false ? 'بيشتغل لوحده مع الألعاب' : 'يدوي'),
    what: 'وانت بتلعب أو بتتفرج على حاجة شاشة كاملة، مفيش أي شباك بيطلعلك. الحماية شغالة زي ما هي، والأسئلة بتاخد الإجابة الآمنة (منع). لما تقفل اللعبة بيوصلك إشعار واحد بكل اللي حصل.',
    settings: () => `${row('يشتغل لوحده', 'أول ما لعبة أو فيلم يبقى شاشة كاملة.', sw('gameModeAuto', !status.gameMode || status.gameMode.auto !== false))}${row('شغّله يدوي', '', '<div class="chips"><button class="chip" data-gm="60">ساعة</button><button class="chip" data-gm="180">3 ساعات</button><button class="chip" data-gm="0">اقفله</button></div>')}` }
];
const LABEL = { on: 'شغال', off: 'مقفول', part: 'جزئيًا' };
const row = (t, d, c) => `<div class="srow"><div><b>${t}</b>${d ? `<small>${d}</small>` : ''}</div><div class="sctl">${c}</div></div>`;
const sw = (key, on) => `<label class="switch"><input type="checkbox" data-set="${key}" ${on ? 'checked' : ''}><span></span></label>`;
const spinner = () => '<div class="muted small">بيحمّل...</div>';
function defList(kind, title) {
  const d = gExc && gExc.defender; const list = d ? d[kind] || [] : null;
  const body = !d ? 'القايمة بتتحدّث من خدمة النظام كل 10 دقايق.' : list.length ? list.map((p) => `<div class="exrow"><span class="path">${esc(p)}</span><button class="ghost small" data-defrm="${kind}" data-file="${esc(p)}">شيله</button></div>`).join('') : 'مفيش.';
  return row(title, body, '');
}

// ---------- cards, home modules, ring ----------
function guardCard(g) {
  const s = g.st();
  return `<button class="layer ${s}" data-guard="${g.id}"><span class="lic">${ic(g.icon)}</span><div><b>${esc(g.name)}</b><small>${esc(g.sub())}</small><span class="st ${s}">${LABEL[s]}</span></div><span class="chev">${ic('chev')}</span></button>`;
}
renderLayers = function () {
  $('#layers').innerHTML = GUARDS.map(guardCard).join('');
  const off = GUARDS.filter((g) => g.st() === 'off').length; $('#offCount').textContent = off || '';
};
renderModules = function () { $('#modules').innerHTML = GUARDS.filter((g) => ['proc', 'cred', 'ransom', 'net'].includes(g.id)).map(guardCard).join(''); renderRing(); };
function renderRing() {
  const svg = $('#layerRing'); if (!svg) return;
  const n = GUARDS.length; const gap = 2.2; const r = 88; const cx = 100;
  const pt = (a) => [cx + r * Math.cos((a - 90) * Math.PI / 180), cx + r * Math.sin((a - 90) * Math.PI / 180)];
  svg.innerHTML = GUARDS.map((g, i) => {
    const a0 = (360 / n) * i + gap; const a1 = (360 / n) * (i + 1) - gap;
    const [x0, y0] = pt(a0); const [x1, y1] = pt(a1);
    return `<path class="seg ${g.st()}" data-guard="${g.id}" d="M${x0.toFixed(2)} ${y0.toFixed(2)} A${r} ${r} 0 0 1 ${x1.toFixed(2)} ${y1.toFixed(2)}"><title>${esc(g.name)}: ${LABEL[g.st()]}</title></path>`;
  }).join('');
}
document.addEventListener('click', (ev) => { const el = ev.target.closest('[data-guard]'); if (el) openGuard(el.dataset.guard); });

// ---------- drawer ----------
let openId = null;
async function openGuard(id) {
  const g = GUARDS.find((x) => x.id === id); if (!g) return;
  if (g.link) { go(g.link); return; }
  openId = id;
  $('#drawer').classList.add('open'); $('#drawer').setAttribute('aria-hidden', 'false'); $('#scrim').hidden = false;
  drawGuard();
  [gSettings, gExc] = await Promise.all([act('settings-get').catch(() => gSettings), act('exceptions').catch(() => gExc)]);
  if (openId === id) drawGuard();
  if (id === 'net') netPanel();
}
function closeGuard() { openId = null; $('#drawer').classList.remove('open'); $('#drawer').setAttribute('aria-hidden', 'true'); $('#scrim').hidden = true; }
function drawGuard() {
  const g = GUARDS.find((x) => x.id === openId); if (!g) return;
  const s = g.st();
  $('#dwIcon').innerHTML = ic(g.icon); $('#dwTitle').textContent = g.name; $('#dwSt').className = 'st ' + s; $('#dwSt').textContent = LABEL[s] + ' • ' + g.sub();
  const exc = g.exc && gExc ? gExc.list.filter((x) => x.kind === g.exc) : [];
  const evs = events.filter(g.ev).slice(0, 8);
  $('#dwBody').innerHTML = `<p class="what">${esc(g.what)}</p>
    ${g.settings() ? `<h3>الإعدادات</h3><div class="sgroup">${g.settings()}</div>` : ''}
    ${g.exc ? `<h3>الاستثناءات <span class="muted small">(${exc.length})</span></h3><div class="sgroup">${exc.length ? exc.map(excRow).join('') : '<div class="muted small pad">مفيش استثناءات. ده الأحسن.</div>'}
      <div class="pathadd"><button class="ghost small" id="dwExcAdd" data-kind="${g.exc}">${ic('plus', 'ic')} اختار برنامج تستثنيه</button></div></div>` : ''}
    <h3>آخر حاجات عملها</h3><div class="feed" id="dwFeed"></div>`;
  renderFeed($('#dwFeed'), evs);
  bindDrawer();
}
function excRow(x) {
  return `<div class="exrow"><div><span class="path">${esc(x.path || ('SHA-256 ' + (x.sha256 || '').slice(0, 16)))}</span><small class="muted">${when(x.time)}${x.note === 'restored' ? ' • رجع من العزل' : x.note === 'unblock' ? ' • فتحتله النت' : ''}</small></div><button class="ghost small" data-excrm="${esc(x.id)}">${ic('trash', 'ic')} شيل الاستثناء</button></div>`;
}
async function netPanel() {
  let r; try { r = await act('net-status'); } catch { return; }
  const el = $('#gNetBlocked'); if (!el) return;
  const bl = r.blocked || [];
  el.innerHTML = row('برامج اتقفل عليها النت', bl.length ? bl.map((b) => `<div class="exrow"><span class="path">${esc(b.program)}</span><button class="ghost small" data-unblock2="${esc(b.program)}">افتحله النت</button></div>`).join('') : 'مفيش.', '') +
    row('شاف', `${r.stats ? r.stats.seenPrograms : 0} برنامج بيستخدم النت • اتقتل ${r.stats ? r.stats.kills : 0}`, '<button class="link" data-goto="network">التفاصيل</button>');
  el.querySelectorAll('[data-unblock2]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm('البرنامج ده اتقفل عليه النت لأنه عمل حاجة زي برامج السرقة:\n' + b.dataset.unblock2 + '\n\nافتحله النت بس لو إنت متأكد 100% إنه سليم.')) return;
    b.disabled = true; const x = await act('net-unblock', { file: b.dataset.unblock2 }).catch(() => ({})); toast(x.ok ? 'اتفتحله النت واتسجل استثناء' : x.declined ? 'اتلغت' : 'ما اتفتحش'); netPanel();
  }));
  el.querySelectorAll('[data-goto]').forEach((b) => b.addEventListener('click', () => { closeGuard(); go(b.dataset.goto); }));
}
const EXC_ERR = { 'bad-path': 'اكتب المسار الكامل زي C:\\Program Files\\App\\app.exe', missing: 'الملف ده مش موجود', 'bad-kind': 'نوع استثناء مش معروف' };
async function addException(kind, file, btn) {
  if (!file) { toast(EXC_ERR['bad-path']); return; }
  if (!confirm(`هتعمل استثناء:\n${file}\n\nK Guard هيسيب البرنامج ده في حاله. ويندوز هيطلب موافقة مدير.`)) return;
  if (btn) { btn.disabled = true; }
  const r = await act('exception-add', { kind, file }).catch((e) => ({ ok: false, error: EXC_ERR[e.message] || e.message }));
  toast(r.ok ? 'الاستثناء اتضاف' : r.declined ? 'الموافقة اتلغت' : 'ما اتضافش: ' + (r.error || '')); if (btn) btn.disabled = false;
  gExc = await act('exceptions').catch(() => gExc); if (openId) drawGuard(); renderExceptions();
}
async function removeException(id) {
  const r = await act('exception-remove', { id }).catch(() => ({}));
  toast(r.ok ? 'الاستثناء اتشال' : r.declined ? 'اتلغت' : 'ما اتشالش');
  gExc = await act('exceptions').catch(() => gExc); if (openId) drawGuard(); renderExceptions();
}
async function removeDefenderAllow(kind, file) {
  if (!confirm('هيتشال من قايمة المسموح لهم:\n' + file)) return;
  const r = await act('defender-allow-remove', { kind, file }).catch(() => ({}));
  toast(r.ok ? 'اتشال. القايمة هتتحدّث خلال دقايق' : r.declined ? 'اتلغت' : 'ما اتشالش');
}
function bindDrawer() {
  const b = $('#dwBody');
  b.querySelectorAll('[data-set]').forEach((i) => i.addEventListener('change', async () => { gSettings = await act('settings-set', { [i.dataset.set]: i.checked }).catch(() => gSettings); toast('اتحفظ'); refresh(); }));
  b.querySelectorAll('[data-mode]').forEach((c) => c.addEventListener('click', async () => { if (c.dataset.mode === status.mode) return; const x = await act('set-mode', { mode: c.dataset.mode }).catch(() => ({})); toast(x.ok ? 'اتغير الوضع' : x.declined ? 'اتلغت' : 'ما اتغيرش'); await refresh(); drawGuard(); }));
  b.querySelectorAll('[data-gm]').forEach((c) => c.addEventListener('click', async () => { await act('game-mode', { minutes: Number(c.dataset.gm) }); toast(Number(c.dataset.gm) ? 'وضع الألعاب اشتغل' : 'وضع الألعاب اتقفل'); await refresh(); drawGuard(); }));
  b.querySelectorAll('[data-excrm]').forEach((c) => c.addEventListener('click', () => removeException(c.dataset.excrm)));
  b.querySelectorAll('[data-defrm]').forEach((c) => c.addEventListener('click', () => removeDefenderAllow(c.dataset.defrm, c.dataset.file)));
  const add = $('#dwExcAdd'); if (add) add.addEventListener('click', async () => { const f = await pickPath('file', 'اختار البرنامج'); if (f) addException(add.dataset.kind, f, add); });
  const wb = $('#gWatchBtn'); if (wb) wb.addEventListener('click', async () => {
    const d = await pickPath('folder', 'اختار فولدر تنزيلات K Guard يراقبه'); if (!d) return;
    try { gSettings = await act('settings-set', { watchDownloads: gSettings.watchDownloads.concat([d]) }); toast('الفولدر بقى متراقب'); drawGuard(); } catch (e) { toast(e.message === 'bad-path' ? 'الفولدر ده مش موجود' : 'ما اتضافش'); }
  });
  const h = $('#gHarden'); if (h) h.addEventListener('click', () => { closeGuard(); harden(); });
  const PERR = { 'bad-path': 'اكتب المسار الكامل زي D:\\Work', missing: 'الفولدر ده مش موجود', system: 'ده فولدر نظام أو درايف كامل: حمايته بتوقف البرامج نفسها' };
  const pb = $('#gProtectBtn'); if (pb) pb.addEventListener('click', async () => {
    const d = await pickPath('folder', 'اختار الفولدر اللي عاوز تحميه من الفدية'); if (!d) return;
    pb.disabled = true; pb.textContent = 'مستني موافقة ويندوز...';
    const r = await act('protect-folder-add', { folder: d }).catch((e) => ({ ok: false, error: e.message }));
    toast(r.ok ? 'الفولدر بقى محمي من الفدية' : r.declined ? 'الموافقة اتلغت' : (PERR[r.error] || 'ما اتحماش: ' + (r.error || '')));
    await refresh(); drawGuard();
  });
  b.querySelectorAll('[data-unprotect]').forEach((c) => c.addEventListener('click', async () => {
    if (!confirm(`هتشيل الحماية من الفدية عن:\n${c.dataset.unprotect}\n\nأي برنامج هيقدر يعدّل ويشفّر الملفات اللي فيه. ويندوز هيطلب موافقة مدير.`)) return;
    c.disabled = true;
    const r = await act('protect-folder-remove', { folder: c.dataset.unprotect }).catch(() => ({}));
    toast(r.ok ? 'الحماية اتشالت عن الفولدر' : r.declined ? 'اتلغت' : 'ما اتشالتش'); await refresh(); drawGuard();
  }));
}
$('#dwClose').addEventListener('click', closeGuard);
$('#scrim').addEventListener('click', closeGuard);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && openId) closeGuard(); });

// ---------- exceptions page ----------
async function renderExceptions() {
  if (!gExc) { try { gExc = await act('exceptions'); } catch { return; } }
  const KIND_NAME = { process: 'حارس العمليات', net: 'الجدار الناري', cam: 'الكاميرا والمايك', file: 'التنزيلات' };
  const groups = Object.keys(KIND_NAME).map((k) => ({ k, items: gExc.list.filter((x) => x.kind === k) }));
  const d = gExc.defender || {};
  const total = gExc.list.length + (d.asr || []).length + (d.cfa || []).length + (gExc.extensions || []).length;
  $('#excCount').textContent = total || '';
  const sec = (title, inner, n) => `<div class="card"><h3>${title} <span class="muted small">(${n})</span></h3>${inner}</div>`;
  $('#excList').innerHTML = groups.map((g) => sec(KIND_NAME[g.k], g.items.length ? g.items.map(excRow).join('') : '<div class="muted small">مفيش.</div>', g.items.length)).join('') +
    sec('Defender: مسموح لهم يعدّلوا الفولدرات المحمية', (d.cfa || []).length ? d.cfa.map((p) => `<div class="exrow"><span class="path">${esc(p)}</span><button class="ghost small" data-defrm="cfa" data-file="${esc(p)}">${ic('trash', 'ic')} شيله</button></div>`).join('') : `<div class="muted small">${d.time ? 'مفيش.' : 'القايمة بتتحدّث من خدمة النظام.'}</div>`, (d.cfa || []).length) +
    sec('Defender: مستثنيين من قواعد ASR', (d.asr || []).length ? d.asr.map((p) => `<div class="exrow"><span class="path">${esc(p)}</span><button class="ghost small" data-defrm="asr" data-file="${esc(p)}">${ic('trash', 'ic')} شيله</button></div>`).join('') : '<div class="muted small">مفيش.</div>', (d.asr || []).length) +
    sec('إضافات متصفح إنت قلت إنها بتاعتك', (gExc.extensions || []).length ? gExc.extensions.map((x) => `<div class="exrow"><span class="path">${esc(x.id || x)}</span><small class="muted">${when(x.time)}</small></div>`).join('') : '<div class="muted small">مفيش.</div>', (gExc.extensions || []).length) +
    ((d.exclusions || []).length ? sec('استثناءات Defender العامة (اتعملت بره K Guard)', d.exclusions.map((p) => `<div class="exrow"><span class="path">${esc(p)}</span></div>`).join('') + '<p class="hint">K Guard بيشيل الاستثناءات المشبوهة لوحده. شيل الباقي من Windows Security لو مش محتاجه.</p>', d.exclusions.length) : '');
  $$('#excList [data-excrm]').forEach((c) => c.addEventListener('click', () => removeException(c.dataset.excrm)));
  $$('#excList [data-defrm]').forEach((c) => c.addEventListener('click', () => removeDefenderAllow(c.dataset.defrm, c.dataset.file)));
}
$$('#protTabs .chip').forEach((c) => c.addEventListener('click', () => {
  $$('#protTabs .chip').forEach((x) => x.classList.toggle('active', x === c));
  $('#ptGuards').hidden = c.dataset.pt !== 'guards'; $('#ptExceptions').hidden = c.dataset.pt !== 'exceptions';
  if (c.dataset.pt === 'exceptions') { gExc = null; renderExceptions(); }
}));
$('#excAdd').addEventListener('click', async () => { const f = await pickPath('file', 'اختار البرنامج أو الملف'); if (f) addException($('#excKind').value, f, $('#excAdd')); });
// Windows' own chooser (the agent opens it); returns the path or null.
async function pickPath(mode, title) {
  try { const r = await act('pick', { mode, title }); if (r.busy) { toast('فيه شباك اختيار مفتوح بالفعل'); return null; } return r.path || null; }
  catch { toast('ما قدرتش أفتح شباك الاختيار'); return null; }
}

// Browser shield state for the ring and the cards.
act('browser-status').then((b) => { gBr = b; if (status) { renderLayers(); renderModules(); } }).catch(() => {});
act('settings-get').then((s) => { gSettings = s; }).catch(() => {});
act('exceptions').then((x) => { gExc = x; const d = x.defender || {}; $('#excCount').textContent = (x.list.length + (d.asr || []).length + (d.cfa || []).length) || ''; }).catch(() => {});
