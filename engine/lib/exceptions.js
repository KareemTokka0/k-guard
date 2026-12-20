'use strict';
// Exceptions: programs and files the user told K Guard to leave alone. They live in
// %ProgramData%\K Guard\exceptions.json, which only an administrator can write (elevate.ps1 AddException /
// RemoveException after a UAC prompt), so malware running as the user cannot add itself. Every guard reads the
// same list: process guard (kind "process"), smart firewall ("net"), camera/mic guard ("cam"), download and
// AppData guard ("file"). A program exception matches its exact path or its SHA-256.
const fs = require('fs');
const path = require('path');

const FILE = process.env.KG_EXCEPTIONS || path.join(process.env.ProgramData || 'C:\\ProgramData', 'K Guard', 'exceptions.json');
const KINDS = {
  process: 'حارس العمليات: يشتغل من غير ما يتسأل عليه',
  net: 'الجدار الناري: يكلم النت من غير ما يتقفل',
  cam: 'الكاميرا والمايك: يستخدمهم من غير ما يتقفل',
  file: 'التنزيلات والفولدرات المخفية: ما يتعزلش'
};
const lower = (s) => String(s || '').toLowerCase();
let cache = { mtime: -1, list: [] };

function list() {
  let st; try { st = fs.statSync(FILE); } catch { cache = { mtime: 0, list: [] }; return []; }
  const key = st.mtimeMs + ":" + st.size + ":" + st.ino;
  if (key === cache.mtime) return cache.list;
  let j = []; try { j = JSON.parse(fs.readFileSync(FILE, 'utf8').replace(/^\uFEFF/, '')); } catch { j = []; }
  if (!Array.isArray(j)) j = j ? [j] : [];
  cache = { mtime: key, list: j.filter((x) => x && KINDS[x.kind] && (x.path || x.sha256)) };
  return cache.list;
}
// Folders only an administrator (or Windows) can write to. Anywhere else, a program could be swapped for another
// file under the same name, so an exception there also needs the same contents (SHA-256).
const ADMIN_ONLY = /^c:\\(program files( \(x86\))?|windows)\\/i;
// Does an exception of this kind cover this program? The same contents, or the same path when that path is in an
// admin-only folder (or the exception was saved without a hash), or the same path and the same contents elsewhere.
// Requires: kind is one of KINDS, the path is the program's full path. Ensures: true exactly when a saved exception of
// that kind covers it by those rules; another kind, another path or swapped contents never get through.
function has(kind, { path: p, sha256 } = {}) {
  const lp = lower(p); const h = lower(sha256);
  return list().some((x) => {
    if (x.kind !== kind) return false;
    if (x.sha256 && h && lower(x.sha256) === h) return true;
    if (!(x.path && lp && lower(x.path) === lp)) return false;
    if (ADMIN_ONLY.test(lp) || !x.sha256) return true;
    return false; // user-writable path: the contents must match too, and no hash was given or it differs
  });
}
// Same as has(), but computes the file's SHA-256 itself when a user-writable path needs it.
async function check(kind, p) {
  if (has(kind, { path: p })) return true;
  const lp = lower(p);
  if (!list().some((x) => x.kind === kind && x.sha256 && (!x.path || lower(x.path) === lp))) return false;
  let sha = null; try { sha = await require('./core').sha256File(p); } catch { return false; }
  return has(kind, { path: p, sha256: sha });
}

module.exports = { FILE, KINDS, list, has, check, ADMIN_ONLY };
