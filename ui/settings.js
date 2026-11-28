'use strict';
// Settings page. Uses globals from app.js / guards.js (act, toast, go, refresh, status, gSettings, openGuard, pickPath).
$$('#setNav button').forEach((b) => b.addEventListener('click', () => {
  $$('#setNav button').forEach((x) => x.classList.toggle('active', x === b));
  $$('.setsec').forEach((s) => { s.hidden = s.dataset.sec !== b.dataset.sec; });
}));

const HOURS = { 0: '12 بالليل', 2: '2 الفجر', 4: '4 الفجر', 9: '9 الصبح', 12: '12 الضهر', 14: '2 العصر', 18: '6 المغرب', 21: '9 بالليل' };
async function setLoad() {
  try { gSettings = await act('settings-get'); } catch { return; }
  const s = gSettings;
  $$('[data-choice]').forEach((g) => { const v = String(s[g.dataset.choice]); g.querySelectorAll('.chip').forEach((c) => c.classList.toggle('active', c.dataset.v === v)); });
  $$('[data-set2]').forEach((i) => { i.checked = s[i.dataset.set2] !== false; });
  $('#scanHour').value = String(s.scanHour);
  $('#lastSched').textContent = s.scheduledScan === 'off' ? 'الفحص المجدول مقفول' : s.lastScheduledScan ? 'آخر مرة ' + when(s.lastScheduledScan) : `أول مرة: النهارده من ${HOURS[s.scanHour] || s.scanHour}`;
  let lang = 'ar'; try { lang = localStorage.getItem('kg-lang') || 'ar'; } catch { }
  $$('#langPick .chip').forEach((c) => c.classList.toggle('active', c.dataset.lang === lang));
  if (status) $('#aboutVer').textContent = `نسخة ${status.version} • شغال من ${when(status.started)}`;
}
renderSettings = function () {
  $$('input[name=mode]').forEach((r) => { r.checked = r.value === status.mode; });
  const mine = status.protectFolders || [];
  $('#protectList').textContent = 'Documents، Pictures، Videos، Music، Desktop' + (mine.length ? '، ' + mine.join('، ') : '');
  $('#watchList').textContent = (status.watching || []).join('، ');
  if ($('#aboutVer')) $('#aboutVer').textContent = `نسخة ${status.version} • شغال من ${when(status.started)}`;
};
async function saveSetting(k, v) {
  try { gSettings = await act('settings-set', { [k]: v }); toast('اتحفظ'); } catch (e) { toast('ما اتحفظش'); }
  setLoad();
}
$$('[data-choice] .chip').forEach((c) => c.addEventListener('click', () => {
  const k = c.closest('[data-choice]').dataset.choice;
  saveSetting(k, /^\d+$/.test(c.dataset.v) ? Number(c.dataset.v) : c.dataset.v);
}));
$('#scanHour').addEventListener('change', () => saveSetting('scanHour', Number($('#scanHour').value)));
$$('[data-set2]').forEach((i) => i.addEventListener('change', () => saveSetting(i.dataset.set2, i.checked)));
$$('#langPick .chip').forEach((c) => c.addEventListener('click', () => {
  if (typeof window.kgSetLang === 'function') return window.kgSetLang(c.dataset.lang);
  try { localStorage.setItem('kg-lang', c.dataset.lang); } catch { } location.reload();
}));
$('#setOpenExc').addEventListener('click', () => { go('protection'); const t = document.querySelector('#protTabs [data-pt=exceptions]'); if (t) t.click(); });
$('#setHarden').addEventListener('click', () => harden());
$$('[data-guardopen]').forEach((b) => b.addEventListener('click', () => openGuard(b.dataset.guardopen)));
$('#setProtectAdd').addEventListener('click', async () => {
  const d = await pickPath('folder', 'اختار الفولدر اللي عاوز تحميه من الفدية'); if (!d) return;
  const r = await act('protect-folder-add', { folder: d }).catch((e) => ({ ok: false, error: e.message }));
  toast(r.ok ? 'الفولدر بقى محمي من الفدية' : r.declined ? 'الموافقة اتلغت' : r.error === 'system' ? 'ده فولدر نظام أو درايف كامل، حمايته بتوقف البرامج نفسها' : 'ما اتحماش');
  refresh();
});
$('#setWatchAdd').addEventListener('click', async () => {
  const d = await pickPath('folder', 'اختار فولدر تنزيلات K Guard يراقبه'); if (!d) return;
  const cur = (gSettings && gSettings.watchDownloads) || status.watching || [];
  try { gSettings = await act('settings-set', { watchDownloads: cur.concat([d]) }); toast('الفولدر بقى متراقب'); refresh(); } catch { toast('ما اتضافش'); }
});
$('#setExport').addEventListener('click', async () => {
  const r = await act('export-events').catch(() => null); if (!r) { toast('ما اتصدرش'); return; }
  const blob = new Blob([JSON.stringify(r, null, 1)], { type: 'application/json' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `K Guard log ${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  toast(`اتصدّر ${r.events.length} حدث`);
});
document.querySelector('[data-tab=settings]').addEventListener('click', setLoad);
setLoad();
