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
  if (st.mtimeMs === cache.mtime) return cache.list;
  let j = []; try { j = JSON.parse(fs.readFileSync(FILE, 'utf8').replace(/^\uFEFF/, '')); } catch { j = []; }
  if (!Array.isArray(j)) j = j ? [j] : [];
  cache = { mtime: st.mtimeMs, list: j.filter((x) => x && KINDS[x.kind] && (x.path || x.sha256)) };
  return cache.list;
}
// Does an exception of this kind cover this program? Either the same path or the same file contents.
function has(kind, { path: p, sha256 } = {}) {
  const lp = lower(p); const h = lower(sha256);
  return list().some((x) => x.kind === kind && ((x.path && lp && lower(x.path) === lp) || (x.sha256 && h && lower(x.sha256) === h)));
}

module.exports = { FILE, KINDS, list, has };
