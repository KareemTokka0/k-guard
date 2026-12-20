'use strict';
// The small kit behind property-test.js: a seeded random generator, the runner that shrinks a failing input, and
// PowerShell's own parser as the judge of generated commands (it only parses: nothing is run, elevated or not).
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

const SEED = Number(process.env.KG_PROP_SEED || 20261220) >>> 0;
const SCALE = Number(process.env.KG_PROP_SCALE || 1);

function rng(seed) { // mulberry32
  let a = seed >>> 0;
  const next = () => { a = (a + 0x6D2B79F5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  const int = (n) => Math.floor(next() * n);
  return { next, int, pick: (l) => l[int(l.length)], bool: (p = 0.5) => next() < p, many: (max, f) => Array.from({ length: int(max + 1) }, f) };
}
const seedFor = (name) => (crypto.createHash('sha256').update(name).digest().readUInt32LE(0) ^ SEED) >>> 0;

// Text made mostly of the pieces that break quoting, with some characters from anywhere in Unicode.
const PIECES = ["'", "''", '\u2018', '\u2019', '\u201a', '\u201b', '\u201c', '\u201d', '"', '""', '\\"', '\\', '\\\\', '`', '$', '$(calc)', "';calc;'", '\u2019;calc;\u2019', ';', '|', '&', '#', '<#', '#>', ',', '@(', ')', '}', '{', '%TEMP%', '--%', '-', '/', '\n', '\r\n', '\t', ' ', '  ', '\u00a0', '\u2028', '\u0001', 'a', 'Z', '0', '.exe', 'C:\\', 'ملف', 'تجربة', '😀', '\ud800', '\udc00', '\ufeff', '\u0130'];
const text = (r, max = 12) => r.many(max, () => (r.bool(0.85) ? r.pick(PIECES) : String.fromCharCode(1 + r.int(65535)))).join('');

// Smaller versions of a failing input, to try next.
const shrinkText = (s) => {
  const out = [];
  for (let n = s.length >> 1 || 1; n >= 1 && s.length; n >>= 1) for (let i = 0; i < s.length; i += n) out.push(s.slice(0, i) + s.slice(i + n));
  return out;
};
const shrinkList = (l, each) => [...l.map((_, i) => l.filter((__, j) => j !== i)), ...(each ? l.flatMap((x, i) => each(x).map((y) => l.map((z, j) => (j === i ? y : z)))) : [])];

const results = [];
// A property takes a list of inputs and answers null (the contract holds) or a message for each of them.
const one = (f) => async (xs) => { const out = []; for (const x of xs) { let m; try { m = await f(x); } catch (e) { m = 'threw: ' + e.message; } out.push(m || null); } return out; };
async function contract(name, count, gen, prop, shrink = () => []) {
  const n = Math.max(1, Math.round(count * SCALE));
  const r = rng(seedFor(name));
  const xs = Array.from({ length: n }, () => gen(r));
  const bad = await prop(xs);
  if (bad.length !== n) throw new Error(`${name}: ${bad.length} answers for ${n} cases`);
  const i = bad.findIndex(Boolean);
  results.push(i < 0);
  if (i < 0) { console.log(`PASS  ${name} - ${n} random cases`); return; }
  let x = xs[i]; let msg = bad[i];
  for (let round = 0; round < 200; round++) {
    const next = shrink(x); if (!next.length) break;
    const res = await prop(next); const k = res.findIndex(Boolean);
    if (k < 0) break;
    x = next[k]; msg = res[k];
  }
  console.log(`FAIL  ${name} - ${bad.filter(Boolean).length} of ${n} cases; smallest: ${JSON.stringify(x)} - ${msg}`);
}
// The smallest cases of bugs found with these tests, kept for good.
async function kept(name, inputs, prop) {
  const bad = await prop(inputs); const i = bad.findIndex(Boolean);
  results.push(i < 0);
  console.log(i < 0 ? `PASS  ${name} - ${inputs.length} kept cases` : `FAIL  ${name} - ${bad.filter(Boolean).length} of ${inputs.length} kept cases, first: ${JSON.stringify(inputs[i])} - ${bad[i]}`);
}

const PS_JUDGE = String.raw`
$ErrorActionPreference = 'Stop'
Add-Type -Namespace KG -Name Argv -MemberDefinition '[DllImport("shell32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] public static extern IntPtr CommandLineToArgvW(string s, out int n); [DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr p);'
function Dec($s) { [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($s)) }
$out = New-Object System.Collections.Generic.List[string]
foreach ($line in [IO.File]::ReadAllLines($args[0])) {
  $p = $line.Split(' '); $mode = $p[0]; $code = Dec $p[1]
  $want = @($p | Select-Object -Skip 2 | ForEach-Object { Dec $_ })
  try {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($code, [ref]$tok, [ref]$err)
    if ($err.Count) { throw "does not parse: $($err[0].Message)" }
    $cmds = @($ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true))
    if ($cmds.Count -ne 1) { throw "$($cmds.Count) commands instead of 1" }
    $el = $cmds[0].CommandElements
    if ($mode -eq 'quote') {
      if ($ast.EndBlock.Statements.Count -ne 1 -or $el.Count -ne 3) { throw 'left its argument' }
      if ($el[2] -isnot [Management.Automation.Language.StringConstantExpressionAst]) { throw 'not a plain string' }
      if (-not [string]::Equals($el[2].Value, $want[0], 'Ordinal')) { throw 'the value changed' }
    } else {
      $i = 0; while ("$($el[$i])" -ne '-ArgumentList') { $i++ }
      $list = @($el[$i + 1].SafeGetValue())
      if (@($list | Where-Object { -not $_.Length }).Count) { throw 'Start-Process refuses an empty argument' }
      $n = 0; $ptr = [KG.Argv]::CommandLineToArgvW('x.exe ' + ($list -join ' '), [ref]$n)
      $got = @(for ($k = 1; $k -lt $n; $k++) { [Runtime.InteropServices.Marshal]::PtrToStringUni([Runtime.InteropServices.Marshal]::ReadIntPtr($ptr, $k * [IntPtr]::Size)) })
      [void][KG.Argv]::LocalFree($ptr)
      if ($got.Count -ne $want.Count) { throw "the script would get $($got.Count) arguments instead of $($want.Count)" }
      for ($k = 0; $k -lt $got.Count; $k++) { if (-not [string]::Equals($got[$k], $want[$k], 'Ordinal')) { throw "argument $k changed" } }
    }
    $out.Add('ok')
  } catch { $out.Add('BAD ' + ($_.Exception.Message -replace '\s+', ' ')) }
}
[IO.File]::WriteAllLines($args[1], $out)
`;
const PS = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
let judged = 0;
// mode 'quote': one command whose only value must be want[0]. mode 'elevate': a Start-Process command whose started
// program must receive exactly `want`. cases: [{ code, want }]
function judge(tmp, mode, cases) {
  const script = path.join(tmp, 'judge.ps1'); const inp = path.join(tmp, `j${++judged}.in`); const out = path.join(tmp, `j${judged}.out`);
  if (judged === 1) fs.writeFileSync(script, PS_JUDGE);
  const enc = (s) => Buffer.from(s, 'utf16le').toString('base64');
  fs.writeFileSync(inp, cases.map((c) => [mode, enc(c.code), ...c.want.map(enc)].join(' ')).join('\r\n'));
  const r = spawnSync(PS, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', script, inp, out], { windowsHide: true, encoding: 'utf8', timeout: 300000 });
  if (r.status !== 0) throw new Error('judge: ' + (r.stderr || r.error));
  return fs.readFileSync(out, 'utf8').trim().split(/\r?\n/).map((l) => (l === 'ok' ? null : l));
}

module.exports = { SEED, text, shrinkText, shrinkList, one, contract, kept, judge, results };
