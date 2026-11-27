# K Guard: one weakening action, run only after the user approved Windows' UAC prompt.
#   -Action AllowFile -Kind asr|cfa -File <exact path>   let one program past an ASR rule or into protected folders
param([string]$Action, [string]$Kind, [string]$File, [string]$Report = '')
$ErrorActionPreference = 'Stop'
$out = [ordered]@{ action = $Action; kind = $Kind; file = $File; steps = New-Object System.Collections.ArrayList }
function Step($n, $s, $d) { [void]$out.steps.Add([ordered]@{ step = $n; status = $s; detail = "$d" }) }
# Never let a script host or anything in Windows past ASR or CFA: the exclusion would cover every attack using it.
$hosts = 'powershell.exe', 'powershell_ise.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe',
  'regsvr32.exe', 'msbuild.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'certutil.exe', 'bitsadmin.exe', 'forfiles.exe',
  'wmic.exe', 'conhost.exe', 'python.exe', 'pythonw.exe', 'node.exe', 'java.exe', 'javaw.exe', 'autoit3.exe'
$code = 1
try {
  if ($Action -ne 'AllowFile') { throw "unknown action $Action" }
  if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { throw 'file not found' }
  $full = (Resolve-Path -LiteralPath $File).ProviderPath
  if (($hosts -contains [IO.Path]::GetFileName($full).ToLower()) -or $full -like ($env:windir + '\*')) { throw 'refused: script host or Windows file' }
  if ($Kind -eq 'asr') { Add-MpPreference -AttackSurfaceReductionOnlyExclusions $full }
  elseif ($Kind -eq 'cfa') { Add-MpPreference -ControlledFolderAccessAllowedApplications $full }
  else { throw "unknown kind $Kind" }
  Step 'allow' 'ok' $full
  $log = Join-Path $env:ProgramData 'K Guard\user-allowed.jsonl'
  ([ordered]@{ time = (Get-Date).ToString('o'); kind = $Kind; file = $full; user = $env:USERNAME } | ConvertTo-Json -Compress) | Add-Content -LiteralPath $log -Encoding UTF8
  $code = 0
} catch { Step 'allow' 'failed' $_.Exception.Message }
if ($Report) { $out | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $Report -Encoding UTF8 }
exit $code
