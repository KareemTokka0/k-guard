'use strict';
// Recognises cracked games and programs on disk by the marks crack groups leave: their names in folder and file
// names, Steam/Epic emulator configs, "disable Defender" helpers, and warez-site tags like "[wifi4games.com]".
// Cracked copies are the main way infostealers reach home PCs; many still work normally while they steal.
const fs = require('fs');
const path = require('path');
const { lower } = require('./core');

// Files that only cracked games carry (emulators and crack configs).
const MARKER_FILES = new Set([
  'steam_emu.ini', 'cream_api.ini', 'smartsteamemu.ini', 'cpy.ini', 'codex.ini', 'rune.ini', 'steam_api.ini', 'onlinefix.ini',
  'onlinefix64.dll', 'steam_settings', 'local_save.txt', 'ds.ini', '3dmgame.ini', '3dmgame.dll', 'skidrow.ini', 'reloaded.ini',
  'valve.ini', 'flt.ini', 'tenoke.ini', 'empress.ini', 'goldberg_steamemu', 'steamclient_loader.exe', 'coldclientloader.ini',
  'eossdk-win64-shipping.ini', 'scream_api.ini', 'unsteam.ini', 'uplay_r1_loader64.ini', 'origin.ini', 'anadius.cfg',
  'ali213.ini', 'rld.dll', 'rld.ini', '3dmgame.dll', 'steamless.txt', 'crack_by.txt', 'how to install.txt', 'read me - install guide.txt'
]);
// Scene and repack groups, matched only the way releases are named ("Game-CODEX", "Crack.1.1-ViTALiTY",
// "[FitGirl Repack]"), so ordinary words never match (DaVinci's "Fairlight" page, the "Rune" game...).
const GROUP = /([-._[(]|^)(vitality|codex|skidrow|reloaded|plaza|empress|tenoke|razor1911|cpy|hoodlum|3dm|dodi|fitgirl|elamigos|xatab|igg-?games|tinyiso|steampunks|i_know|ali213|online-?fix|rune|flt|darksiders|chronos|simplex|doge|kaos|prophet|p2p)(\s*repacks?)?($|[\])\s.])/i;
const GROUP_STRONG = /(vitality|skidrow|empress|tenoke|razor1911|cpy|3dm|dodi|fitgirl|elamigos|xatab|igg-?games|steampunks|ali213|online-?fix)/i;
const WAREZ_TAG = /\[(www\.)?[a-z0-9-]+\.(com|net|org|to|ws|ir|cc|xyz|site|games)\]|wifi4games|www\.[a-z0-9-]+\.(com|net|org)/i;
// "keygen" but not ssh-keygen / gpg keygen tools that ship with Git, OpenSSH and GnuPG.
// "loader" only as the program's own name ("Loader.exe", "Game Loader.exe"): developer files such as
// test-whisper-buffer-loader.exe or bootloader.bin are not cracks (whisper's CUDA build was flagged on 6 Dec).
const CRACK_WORD = /(^|[^a-z])(crack(ed)?|(?<!ssh-|gpg-|ssh_|ssl-)keygen|patch(ed)?[ ._-]?only|activator|kms(pico|auto)|serial|unlocker|nocd|no-?cd|fix(ed)?[ ._-]?only)([^a-z]|$)|(^|[ ])loader(\.exe)?$/i;
const DISABLE_AV = /(disable|turn[ ._-]?off|kill|remove|stop)[ ._-]*(windows[ ._-]*)?(defender|antivirus|anti-virus|security|av\b|smartscreen|firewall)|defender[ ._-]*(control|remover|off|disabler)|dcontrol|dfcontrol/i;

// A Steam game folder outside any Steam library, carrying the file that lets it start without Steam.
const STEAM_OUTSIDE = (n) => ({ code: 'STEAM_OUTSIDE', weight: 3, ar: `فيه ملف "${n}" برّه مكتبة Steam، وده بيخلي اللعبة تشتغل من غير Steam، ودي علامة نسخة مكركة` });

// Why a single file or folder name looks cracked; null if it doesn't.
function nameSignal(name) {
  const n = String(name || '');
  if (DISABLE_AV.test(n)) return { code: 'DISABLE_AV_TOOL', weight: 6, ar: `اسمه "${n}": برنامج بيقفل الحماية. أي لعبة أو برنامج بيطلب منك تقفل Defender قبل التسطيب ده فخ، عشان البرنامج الخبيث يشتغل من غير ما حد يشوفه` };
  if (WAREZ_TAG.test(n)) return { code: 'WAREZ_TAG', weight: 4, ar: `الاسم عليه ختم موقع كراك ("${n}")` };
  const g = GROUP.exec(n);
  // Short or common group names ("Rune", "P2P") count only as a release suffix ("Game-RUNE"), never alone.
  if (g && (g[1] !== '' || GROUP_STRONG.test(g[2]))) return { code: 'CRACK_GROUP', weight: 3, ar: `الاسم فيه اسم فريق كراك معروف ("${n}")` };
  if (CRACK_WORD.test(n)) return { code: 'CRACK_WORD', weight: 3, ar: `الاسم بيقول إنه كراك أو أداة تفعيل ("${n}")` };
  return null;
}

// Looks at a program's own folder and up to `up` parents for crack marks. Cheap: a few directory listings.
function programSignals(exePath, up = 3) {
  const out = [];
  const seen = new Set();
  const add = (s) => { if (s && !seen.has(s.code)) { seen.add(s.code); out.push(s); } };
  add(nameSignal(path.basename(exePath)));
  let dir = path.dirname(exePath);
  for (let i = 0; i <= up && dir && path.dirname(dir) !== dir; i++) {
    const ld = lower(dir);
    if (/^c:\\windows\\|^c:\\program files\\(windowsapps|common files)\\/.test(ld)) break;
    add(nameSignal(path.basename(dir)));
    let entries = []; try { entries = fs.readdirSync(dir); } catch { }
    for (const e of entries.slice(0, 400)) {
      const le = lower(e);
      if (MARKER_FILES.has(le)) add({ code: 'CRACK_EMULATOR', weight: 4, ar: `جنبه ملف "${e}"، ودي ملفات بتيجي مع الألعاب المكركة بس (محاكي Steam أو إعدادات الكراك)` });
      else if (le === 'steam_appid.txt' && !/\\steamapps\\common\\/i.test(dir)) add(STEAM_OUTSIDE(e));
      // Neighbours' names count only outside Program Files: an admin-installed tool folder (Git's usr\bin has
      // ssh-keygen.exe, patch.exe...) is full of names that mean something else there.
      else if (i <= 1 && !/^c:\\program files( \(x86\))?\\/.test(ld)) { const s = nameSignal(e); if (s && (s.code === 'CRACK_GROUP' || s.code === 'CRACK_WORD' || s.code === 'DISABLE_AV_TOOL')) add({ ...s, ar: s.ar.replace('الاسم', 'جنبه ملف أو فولدر اسمه') }); }
    }
    dir = path.dirname(dir);
  }
  return out;
}

// Walks folders (bounded) and returns the folders of cracked games/programs found, outermost first.
function findCracked(roots, { maxDepth = 8, maxDirs = 20000 } = {}) {
  const found = new Map();
  let visited = 0;
  const rootSet = new Set(roots.filter(Boolean).map((r) => lower(path.resolve(r))));
  // Report the game's own folder: climb from where the mark is to the nearest folder holding a program, so
  // "Game\Game_Data\Plugins\x86_64" becomes "Game".
  const gameRoot = (dir) => {
    let best = dir, cur = dir;
    for (let i = 0; i < 6; i++) {
      const parent = path.dirname(cur);
      if (parent === cur || rootSet.has(lower(path.resolve(parent)))) break;
      let hasExe = false; try { hasExe = fs.readdirSync(parent).some((n) => /\.exe$/i.test(n)); } catch { }
      if (hasExe) best = parent;
      cur = parent;
    }
    try { if (fs.readdirSync(best).some((n) => /\.exe$/i.test(n)) || best !== dir) return best; } catch { }
    return dir;
  };
  const hit = (rawKey, why) => {
    const key = gameRoot(rawKey);
    if (!found.has(key)) found.set(key, { folder: key, reasons: [] });
    const f = found.get(key);
    if (f.reasons.length < 4 && !f.reasons.some((r) => r.code === why.code)) f.reasons.push(why);
  };
  const walk = (dir, depth) => {
    if (visited++ > maxDirs || depth > maxDepth) return;
    let entries; try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    if (depth > 0) {
      const s = nameSignal(path.basename(dir));
      // "Crack.1.1-ViTALiTY" inside a game folder: report the game folder, not the crack subfolder.
      if (s) hit(s.code === 'WAREZ_TAG' ? dir : path.dirname(dir), s);
    }
    for (const e of entries) {
      const le = lower(e.name);
      if (e.isFile() && MARKER_FILES.has(le)) hit(dir, { code: 'CRACK_EMULATOR', weight: 4, ar: `فيه ملف "${e.name}" (محاكي Steam أو إعدادات كراك)` });
      else if (e.isFile() && le === 'steam_appid.txt' && !/\\steamapps\\common\\/i.test(dir)) hit(dir, STEAM_OUTSIDE(e.name));
      else if (e.isFile() && /\.(exe|bat|cmd)$/i.test(le)) { const s = nameSignal(e.name); if (s && (s.code === 'DISABLE_AV_TOOL' || s.code === 'WAREZ_TAG')) hit(dir, s); }
      if (e.isDirectory() && !/^(\$recycle\.bin|system volume information|windows|node_modules|\.git)$/i.test(e.name)) walk(path.join(dir, e.name), depth + 1);
    }
  };
  for (const r of roots) if (r && fs.existsSync(r)) { visited = 0; walk(r, 0); }
  // Keep the outermost folder of each nest (a game folder rather than each of its subfolders).
  const list = [...found.values()].filter((f) => !roots.some((r) => lower(path.resolve(f.folder)) === lower(path.resolve(r)))).sort((a, b) => a.folder.length - b.folder.length);
  const kept = [];
  for (const f of list) {
    const parent = kept.find((k) => lower(f.folder).startsWith(lower(k.folder) + '\\'));
    if (parent) { for (const r of f.reasons) if (parent.reasons.length < 4 && !parent.reasons.some((x) => x.code === r.code)) parent.reasons.push(r); }
    else kept.push(f);
  }
  return kept;
}

// programSignals for process starts, remembered per folder for 10 minutes (Chrome alone starts dozens a minute).
const memo = new Map();
function programSignalsCached(exePath) {
  const key = lower(path.dirname(exePath)) + '|' + lower(path.basename(exePath));
  const m = memo.get(key);
  if (m && Date.now() - m.t < 10 * 60000) return m.v;
  const v = programSignals(exePath);
  memo.set(key, { t: Date.now(), v });
  if (memo.size > 3000) memo.delete(memo.keys().next().value);
  return v;
}

module.exports = { nameSignal, programSignals, programSignalsCached, findCracked, DISABLE_AV };
