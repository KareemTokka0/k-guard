'use strict';
// Which Defender exclusions nobody approved. The service removes exactly these (system.js, keepProtections).
const { lower } = require('./core');
// Windows PowerShell writes a list of one as a bare value and an empty one as null.
const arr = (x) => (x == null ? [] : Array.isArray(x) ? x : [x]);
// "C:\Games" and "C:\Games\" are the same folder ("C:\" stays a drive).
const key = (v) => lower(v).replace(/^(.{3,}?)\\+$/, '$1');
const KINDS = [['exPath', 'path', 'exclusionPath', 'ExclusionPath'], ['exProc', 'process', 'exclusionProcess', 'ExclusionProcess'], ['exExt', 'extension', 'exclusionExtension', 'ExclusionExtension']];

// Requires: cur is what Defender has now; approved is the admin-only list of approved ones; before is the profile
// saved before K Guard. Any of them may be missing or hold a bare value instead of a list.
// Ensures: an exclusion that is approved or was there before is never returned; every other one is, as it is written.
function unapproved(cur, approved, before) {
  const ok = approved || {}; const was = before || {}; const now = cur || {};
  return KINDS.flatMap(([inNow, inOk, inWas, kind]) => {
    const fine = new Set([...arr(ok[inOk]), ...arr(was[inWas])].filter(Boolean).map(key));
    // "N/A: Must be an administrator..." is Defender's answer to a reader without rights, not an exclusion.
    return arr(now[inNow]).filter((v) => v && !/^N\/A/.test(v) && !fine.has(key(v))).map((v) => ({ kind, v }));
  });
}

module.exports = { unapproved };
