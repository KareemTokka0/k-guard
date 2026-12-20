# K Guard: one weakening action, run only after the user approved Windows' UAC prompt.
#   -Action AllowFile -Kind asr|cfa -File <exact path>   let one program past an ASR rule or into protected folders
#   -Action SetMode -Mode strict|audit                     protection mode, kept in admin-only %ProgramData%\K Guard\policy.json
#   -Action BrowserLockdown                               turn off password saving in Chrome and Edge (HKLM policy)
#   -Action BrowserShield | BrowserShieldOff              force-install (or remove) uBlock Origin Lite in Chrome (HKLM policy)
#   -Action Unblock -File <exact path>                   remove K Guard's outbound firewall block for one program
#   -Action AddException -Kind process|net|cam|file -File <path> [-Hash] [-Note]   admin-only exceptions list
#   -Action RemoveException -File <exception id>
#   -Action RemoveDefenderAllow -Kind asr|cfa -File <path>
# -By: who asked, for the audit log (the system service runs strengthening actions for the user: 'K Guard service').
param([string]$Action, [string]$Kind, [string]$File, [string]$Mode, [string]$Hash = '', [string]$Note = '', [string]$Report = '', [string]$DataDir = '', [string]$By = '')
if (-not $DataDir) { $DataDir = Join-Path $env:ProgramData 'K Guard' }  # tests pass a temp folder
# PowerShell 5.1 hands a parsed JSON array down the pipeline as ONE object: @(... | ConvertFrom-Json) would nest the
# whole old list inside the new one. Read-List enumerates it properly.
function Read-List($f) { if (-not (Test-Path -LiteralPath $f)) { return @() }; try { return @((Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json) | ForEach-Object { $_ } | Where-Object { $_ -ne $null }) } catch { return @() } }
$ErrorActionPreference = 'Stop'
$out = [ordered]@{ action = $Action; kind = $Kind; file = $File; mode = $Mode; steps = New-Object System.Collections.ArrayList }
function Step($n, $s, $d) { [void]$out.steps.Add([ordered]@{ step = $n; status = $s; detail = "$d" }) }
# Never let a script host or anything in Windows past ASR or CFA: the exclusion would cover every attack using it.
$hosts = 'powershell.exe', 'powershell_ise.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe',
  'regsvr32.exe', 'msbuild.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'certutil.exe', 'bitsadmin.exe', 'forfiles.exe',
  'wmic.exe', 'conhost.exe', 'python.exe', 'pythonw.exe', 'node.exe', 'java.exe', 'javaw.exe', 'autoit3.exe'
$log = Join-Path $DataDir 'user-allowed.jsonl'
if (-not $By) { $By = $env:USERNAME }
function Write-Audit($o) { $o['time'] = (Get-Date).ToString('o'); $o['user'] = $By; ($o | ConvertTo-Json -Compress) | Add-Content -LiteralPath $log -Encoding UTF8 }
$code = 1
try {
  if ($Action -eq 'SetMode') {
    if ('strict', 'audit' -notcontains $Mode) { throw "unknown mode $Mode" }
    $pol = Join-Path $DataDir 'policy.json'
    ([ordered]@{ mode = $Mode; changed = (Get-Date).ToString('o'); by = $By } | ConvertTo-Json -Compress) | Set-Content -LiteralPath $pol -Encoding UTF8
    Step 'mode' 'ok' $Mode
    Write-Audit ([ordered]@{ kind = 'mode'; mode = $Mode })
  } elseif ($Action -eq 'BrowserLockdown') {
    # Machine policy: Chrome and Edge stop offering to save passwords, and malware running as the user cannot undo it.
    foreach ($k in 'HKLM:\SOFTWARE\Policies\Google\Chrome', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge') {
      if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }
      New-ItemProperty -Path $k -Name 'PasswordManagerEnabled' -PropertyType DWord -Value 0 -Force | Out-Null
      Step 'policy' 'ok' "$k PasswordManagerEnabled=0"
    }
    Write-Audit ([ordered]@{ kind = 'browser-lockdown' })
  } elseif ($Action -eq 'BrowserShield' -or $Action -eq 'BrowserShieldOff') {
    # Ad and tracker blocker: uBlock Origin Lite, force-installed from the Chrome Web Store by machine policy (Chrome
    # keeps it updated; the user and malware cannot remove it, only another admin-approved K Guard action can).
    $id = 'ddkjiahejlhfcafbddmgiahcphecmpfh'; $val = "$id;https://clients2.google.com/service/update2/crx"
    $k = 'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist'
    if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }
    $props = (Get-ItemProperty -Path $k).PSObject.Properties | Where-Object { $_.Name -match '^\d+$' }
    $mine = @($props | Where-Object { "$($_.Value)" -like "$id;*" })
    if ($Action -eq 'BrowserShield') {
      if (-not $mine.Count) {
        $n = 1; while ($props.Name -contains "$n") { $n++ }
        New-ItemProperty -Path $k -Name "$n" -PropertyType String -Value $val -Force | Out-Null
      }
      Step 'chrome' 'ok' "uBlock Origin Lite forced ($k)"
      Write-Audit ([ordered]@{ kind = 'browser-shield'; on = $true })
    } else {
      foreach ($p in $mine) { Remove-ItemProperty -Path $k -Name $p.Name -Force }
      Step 'chrome' 'ok' 'uBlock Origin Lite policy removed'
      Write-Audit ([ordered]@{ kind = 'browser-shield'; on = $false })
    }
  } elseif ($Action -eq 'AddException' -or $Action -eq 'RemoveException') {
    # Admin-only exceptions list (engine\lib\exceptions.js). -Kind process|net|cam|file, -File exact path, -Hash optional.
    $ef = Join-Path $DataDir 'exceptions.json'
    $list = @(Read-List $ef)
    if ($Action -eq 'AddException') {
      if ('process', 'net', 'cam', 'file' -notcontains $Kind) { throw "unknown kind $Kind" }
      if (-not $File) { throw 'no file' }
      $name = [IO.Path]::GetFileName($File).ToLower()
      if ($Kind -ne 'file' -and (($hosts -contains $name) -or $File -like ($env:windir + '\*'))) { throw 'refused: script host or Windows file' }
      $hash = $Hash
      if (-not $hash -and (Test-Path -LiteralPath $File -PathType Leaf)) { $hash = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLower() }
      $list = @($list | Where-Object { -not ($_.kind -eq $Kind -and $_.path -eq $File) })
      $list += [ordered]@{ id = [guid]::NewGuid().ToString('N').Substring(0, 12); kind = $Kind; path = $File; sha256 = $hash; note = $Note; time = (Get-Date).ToString('o'); by = $By }
      Step 'exception' 'ok' "$Kind $File"
      Write-Audit ([ordered]@{ kind = 'exception-add'; what = $Kind; file = $File; sha256 = $hash })
    } else {
      $before = $list.Count; $list = @($list | Where-Object { $_.id -ne $File })
      if ($list.Count -eq $before) { throw 'no such exception' }
      Step 'exception' 'ok' "removed $File"
      Write-Audit ([ordered]@{ kind = 'exception-remove'; id = $File })
    }
    ConvertTo-Json @($list) -Depth 3 | Set-Content -LiteralPath $ef -Encoding UTF8
  } elseif ($Action -eq 'AddProtectedFolder' -or $Action -eq 'RemoveProtectedFolder') {
    # Ransomware protection for one more folder: Controlled Folder Access + K Guard's decoy files there.
    # The list K Guard keeps (and re-applies) is install.json in the admin-only data folder.
    $dir = [IO.Path]::GetFullPath($File).TrimEnd('\')
    $inst = Join-Path $DataDir 'install.json'
    $cfg = if (Test-Path -LiteralPath $inst) { Get-Content -LiteralPath $inst -Raw -Encoding UTF8 | ConvertFrom-Json } else { [pscustomobject]@{} }
    $cur = @($cfg.protectFolders | ForEach-Object { $_ } | Where-Object { $_ })
    if ($Action -eq 'AddProtectedFolder') {
      if (-not (Test-Path -LiteralPath $dir -PathType Container)) { throw 'folder not found' }
      if ($dir -match '^[A-Za-z]:$') { throw 'refused: a whole drive' }
      if ($dir -like ($env:windir + '*') -or $dir -like ($env:ProgramFiles + '*') -or $dir -like (${env:ProgramFiles(x86)} + '*') -or $dir -like ($env:ProgramData + '*')) { throw 'refused: system folder' }
      if ($dir -match '\\AppData(\\|$)' -or $dir -match '^[A-Za-z]:\\Users(\\[^\\]+)?$') { throw 'refused: programs keep their data there' }
      Add-MpPreference -ControlledFolderAccessProtectedFolders $dir
      if (-not ($cur | Where-Object { $_ -eq $dir })) { $cur += $dir }
      Step 'protect' 'ok' $dir
      Write-Audit ([ordered]@{ kind = 'protect-folder-add'; folder = $dir })
    } else {
      # Every spelling of it ("D:\Work" and "D:\Work\"), in Defender and in install.json; the entry left in either one
      # would bring the folder back.
      foreach ($f in @($dir) + @((Get-MpPreference).ControlledFolderAccessProtectedFolders | Where-Object { $_ -and $_.TrimEnd('\') -eq $dir })) { Remove-MpPreference -ControlledFolderAccessProtectedFolders $f -ErrorAction SilentlyContinue }
      if (@((Get-MpPreference).ControlledFolderAccessProtectedFolders | Where-Object { $_ -and $_.TrimEnd('\') -eq $dir }).Count) { throw 'Windows did not remove the folder' }
      $cur = @($cur | Where-Object { $_.TrimEnd('\') -ne $dir })
      Step 'protect' 'ok' "removed $dir"
      Write-Audit ([ordered]@{ kind = 'protect-folder-remove'; folder = $dir })
    }
    $cfg | Add-Member -NotePropertyName protectFolders -NotePropertyValue @($cur) -Force
    $cfg | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $inst -Encoding UTF8
  } elseif ($Action -eq 'RemoveDefenderAllow') {
    # Taking a program back out of ASR / Controlled Folder Access allow lists (strengthening, but Defender needs admin).
    if ($Kind -eq 'asr') { Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $File }
    elseif ($Kind -eq 'cfa') { Remove-MpPreference -ControlledFolderAccessAllowedApplications $File }
    else { throw "unknown kind $Kind" }
    Step 'defender' 'ok' "$Kind removed $File"
    Write-Audit ([ordered]@{ kind = 'defender-allow-remove'; what = $Kind; file = $File })
  } elseif ($Action -eq 'TrustExtension') {
    # $File carries the 32-letter extension ID the user said is theirs.
    if ($File -notmatch '^[a-p]{32}$') { throw 'bad extension id' }
    $tf = Join-Path $DataDir 'trusted-extensions.json'
    $list = @(Read-List $tf)
    if (-not ($list | Where-Object { $_.id -eq $File })) { $list += [ordered]@{ id = $File; time = (Get-Date).ToString('o'); by = $By } }
    ConvertTo-Json @($list) -Compress | Set-Content -LiteralPath $tf -Encoding UTF8
    Step 'trust' 'ok' $File
    Write-Audit ([ordered]@{ kind = 'trust-extension'; id = $File })
  } elseif ($Action -eq 'Unblock') {
    if (-not $File) { throw 'no file' }
    $rules = @(Get-NetFirewallRule -Group 'K Guard' -Direction Outbound -ErrorAction SilentlyContinue | Where-Object { ($_ | Get-NetFirewallApplicationFilter).Program -eq $File })
    if (-not $rules.Count) { throw 'no K Guard rule for this program' }
    $rules | Remove-NetFirewallRule
    Step 'unblock' 'ok' "$($rules.Count) rule(s) $File"
    # Remember it, or the firewall guard would block it again on its next connection.
    $ef = Join-Path $DataDir 'exceptions.json'
    $list = @(Read-List $ef)
    $list = @($list | Where-Object { -not ($_.kind -eq 'net' -and $_.path -eq $File) })
    $list += [ordered]@{ id = [guid]::NewGuid().ToString('N').Substring(0, 12); kind = 'net'; path = $File; sha256 = $(if (Test-Path -LiteralPath $File -PathType Leaf) { (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLower() } else { '' }); note = 'unblock'; time = (Get-Date).ToString('o'); by = $By }
    ConvertTo-Json @($list) -Depth 3 | Set-Content -LiteralPath $ef -Encoding UTF8
    Write-Audit ([ordered]@{ kind = 'unblock'; file = $File })
  } elseif ($Action -eq 'AllowFile') {
    if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { throw 'file not found' }
    $full = (Resolve-Path -LiteralPath $File).ProviderPath
    if (($hosts -contains [IO.Path]::GetFileName($full).ToLower()) -or $full -like ($env:windir + '\*')) { throw 'refused: script host or Windows file' }
    if ($Kind -eq 'asr') { Add-MpPreference -AttackSurfaceReductionOnlyExclusions $full }
    elseif ($Kind -eq 'cfa') { Add-MpPreference -ControlledFolderAccessAllowedApplications $full }
    else { throw "unknown kind $Kind" }
    Step 'allow' 'ok' $full
    Write-Audit ([ordered]@{ kind = $Kind; file = $full })
  } else { throw "unknown action $Action" }
  $code = 0
} catch { Step $Action 'failed' $_.Exception.Message }
if ($Report) { $out | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $Report -Encoding UTF8 }
exit $code
