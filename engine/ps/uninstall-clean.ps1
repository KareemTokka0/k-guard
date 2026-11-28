# K Guard uninstaller, elevated part (runs only after the user approved Windows' UAC prompt).
#   -Plan <json> -PlanHash <SHA256> -Backup <ProgramData\K Guard\uninstall-backup\<stamp>> [-Report <json>]
#       removes the leftovers listed in the plan: services, tasks, Run values, firewall rules, shortcuts, registry
#       keys, files and folders. Folders and files are MOVED into the backup, registry is exported first, so the
#       whole thing can be undone. Every item is checked again here: the plan file sits in a user-writable folder.
#   -Restore <backup folder> [-Report <json>]
#       puts a backup back: folders and files moved back, .reg files imported, tasks, values and rules re-created.
# Exit code: 0 all done, 2 some items failed or were refused, 1 nothing done (bad plan, not admin...).
param([string]$Plan = '', [string]$PlanHash = '', [string]$Backup = '', [string]$Restore = '', [string]$Report = '')
$ErrorActionPreference = 'Stop'
$out = [ordered]@{ action = $(if ($Restore) { 'restore' } else { 'clean' }); backup = $(if ($Restore) { $Restore } else { $Backup }); app = $null
  steps = New-Object System.Collections.ArrayList; counts = [ordered]@{ ok = 0; failed = 0; refused = 0; locked = 0; skipped = 0 }; reboot = $false }
function Step($kind, $path, $status, $detail) {
  [void]$out.steps.Add([ordered]@{ kind = $kind; path = "$path"; status = $status; detail = "$detail" })
  if ($out.counts.Contains($status)) { $out.counts[$status]++ }
}
function Norm([string]$s) { if (-not $s) { return '' }; [regex]::Replace($s.ToLowerInvariant(), '[^\p{L}\p{N}+#]', '') }
$Generic = @('commonfiles', 'microsoft', 'microsoftshared', 'microsoftnet', 'windows', 'windowsapps', 'windowsnt', 'windowsdefender',
  'windowspowershell', 'internetexplorer', 'referenceassemblies', 'msbuild', 'dotnet', 'packagecache', 'packages', 'installer',
  'temp', 'tmp', 'cache', 'caches', 'logs', 'log', 'data', 'app', 'apps', 'application', 'applications', 'bin', 'lib', 'tools',
  'tool', 'update', 'updater', 'updates', 'common', 'shared', 'software', 'classes', 'policies', 'wow6432node', 'clients',
  'uninstall', 'run', 'runonce', 'startup', 'programs', 'programfiles', 'programfilesx86', 'programdata', 'users', 'user',
  'public', 'default', 'allusers', 'desktop', 'documents', 'downloads', 'pictures', 'music', 'videos', 'favorites', 'links',
  'savedgames', 'onedrive', 'appdata', 'local', 'roaming', 'locallow', 'startmenu', 'system', 'system32', 'syswow64', 'drivers',
  'driverstore', 'fonts', 'config', 'settings', 'setup', 'install', 'crashdumps', 'google', 'mozilla', 'apple', 'adobe', 'intel',
  'amd', 'nvidia', 'nvidiacorporation', 'realtek', 'oracle', 'java', 'kguard', 'registeredapplications', 'npm', 'node', 'python',
  'nuget', 'games', 'game', 'steam', 'steamapps', 'sdk', 'runtime', 'redist', 'x64', 'x86', 'client', 'service', 'services',
  'helper', 'launcher', 'plugins', 'extensions', 'profiles', 'profile', 'backup', 'backups', 'recovery', 'perflogs', 'boot')
$BackupRoot = (Join-Path $env:ProgramData 'K Guard\uninstall-backup')
$code = 1

function Test-Admin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function Test-Inside([string]$p, [string]$root) { if (-not $p -or -not $root) { return $false }; $a = $p.TrimEnd('\').ToLowerInvariant(); $b = $root.TrimEnd('\').ToLowerInvariant(); ($a -eq $b) -or $a.StartsWith("$b\") }

# Admin-only backup root: Administrators and SYSTEM full control, users read only, no inherited rights.
function Initialize-BackupRoot {
  if (-not (Test-Path -LiteralPath $BackupRoot)) { New-Item -ItemType Directory -Path $BackupRoot -Force | Out-Null }
  $acl = New-Object System.Security.AccessControl.DirectorySecurity
  $acl.SetAccessRuleProtection($true, $false)
  $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'; $none = [System.Security.AccessControl.PropagationFlags]::None
  foreach ($r in @(@('S-1-5-32-544', 'FullControl'), @('S-1-5-18', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) {
    $id = New-Object System.Security.Principal.SecurityIdentifier $r[0]
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule $id, $r[1], $inh, $none, 'Allow'))
  }
  $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
  Set-Acl -LiteralPath $BackupRoot -AclObject $acl
}
function Test-BackupDir([string]$d) {
  if (-not $d -or $d -match '[\x00-\x1f"<>|*?`$]') { return $false }
  $parent = Split-Path -Parent $d.TrimEnd('\'); $leaf = Split-Path -Leaf $d.TrimEnd('\')
  ($parent.TrimEnd('\') -ieq $BackupRoot) -and ($leaf -match '^[\w\-]{6,80}$')
}

# ---------- the same safety rules as engine\lib\uninstall.js ----------
$script:UserHome = ''; $script:Sid = ''; $script:InstallDir = ''; $script:KeyPath = ''; $script:Others = @(); $script:IsGoogle = $false
function Get-ProtectedRoots {
  $h = $script:UserHome; $pf = $env:ProgramFiles; $pf86 = ${env:ProgramFiles(x86)}; $pd = $env:ProgramData
  @($h, "$h\Desktop", "$h\Documents", "$h\Downloads", "$h\Pictures", "$h\Music", "$h\Videos", "$h\OneDrive", "$h\Favorites", "$h\Saved Games",
    "$h\AppData", "$h\AppData\Local", "$h\AppData\Roaming", "$h\AppData\LocalLow", "$h\AppData\Local\Programs", "$h\AppData\Local\Temp",
    "$h\AppData\Local\Packages", "$h\AppData\Roaming\Microsoft\Windows\Start Menu", "$h\AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
    "$h\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup", $pf, $pf86, $pd, "$pf\Common Files", "$pf86\Common Files", "$pf\WindowsApps",
    "$pd\Microsoft\Windows\Start Menu", "$pd\Microsoft\Windows\Start Menu\Programs", "$pd\Microsoft\Windows\Start Menu\Programs\Startup",
    $env:USERPROFILE, 'C:\Users', 'C:\Users\Public', 'C:\Users\Public\Desktop', 'C:\Users\Default') |
    Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\').ToLowerInvariant() } | Select-Object -Unique
}
function Get-PathRefusal([string]$p, [string]$kind) {
  if (-not $p) { return 'empty' }
  if ($p -notmatch '^[A-Za-z]:\\' -or $p -match '[\x00-\x1f"<>|*?`$\u2018-\u201b]') { return 'not-a-plain-path' }
  $p = $p.TrimEnd('\'); $l = $p.ToLowerInvariant()
  if ($l -match '\\\.\.?(\\|$)') { return 'relative-parts' }
  $parts = $l.Split('\')
  if ($parts.Count -lt 2 -or -not $parts[1]) { return 'drive-root' }
  $win = $env:windir.TrimEnd('\').ToLowerInvariant()
  if ($l -eq $win -or $l.StartsWith("$win\") -or $l -match '^[a-z]:\\windows(\\|$)') { return 'windows' }
  if ($l -match '^[a-z]:\\(\$recycle\.bin|system volume information|recovery|boot|perflogs|documents and settings|users|program files|program files \(x86\)|programdata|onedrivetemp)$') { return 'system-folder' }
  if ($l -match '\\k guard(\\|$)') { return 'k-guard' }
  foreach ($r in $script:Roots) { if ($l -eq $r) { return 'protected-folder' }; if ($r.StartsWith("$l\")) { return 'contains-protected-folder' } }
  $fromInstall = $script:InstallDir -and ($l -eq $script:InstallDir.TrimEnd('\').ToLowerInvariant())
  if (($parts.Count - 1) -lt 2 -and -not $fromInstall) { return 'too-short' }
  if ($kind -eq 'folder') {
    if (($Generic -contains (Norm $parts[-1])) -and -not ($fromInstall -and ($parts.Count - 1) -ge 2)) { return 'generic-name' }
    foreach ($o in $script:Others) { if ($o -and (($o -eq $l -and -not $fromInstall) -or $o.StartsWith("$l\"))) { return 'contains-other-program' } }
  }
  if ($kind -eq 'shortcut' -and $l -notmatch '\.(lnk|url)$' -and -not (Test-Inside $l "$($script:UserHome)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs") -and -not (Test-Inside $l "$env:ProgramData\Microsoft\Windows\Start Menu\Programs")) { return 'not-a-shortcut' }
  # No junction or symlink anywhere on the way: a user-made link must not steer an admin move into Windows.
  $acc = $parts[0]
  for ($i = 1; $i -lt $parts.Count; $i++) {
    $acc = "$acc\$($p.Split('\')[$i])"
    $it = Get-Item -LiteralPath $acc -Force -ErrorAction SilentlyContinue
    if ($it -and ($it.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return 'link-in-path' }
  }
  return $null
}
function Get-RegRefusal([string]$k) {
  if (-not $k -or $k -match '[\x00-\x1f"`$]') { return 'not-a-plain-key' }
  $l = $k.TrimEnd('\').ToLowerInvariant()
  if ($l -match '^hk(cu|lm)\\software\\(wow6432node\\)?microsoft\\windows\\currentversion\\uninstall\\[^\\]+$') {
    if ($script:KeyPath -and $l -eq $script:KeyPath.TrimEnd('\').ToLowerInvariant()) { return $null }; return 'other-uninstall-key'
  }
  if ($l -notmatch '^hk(cu|lm)\\software\\(wow6432node\\)?(.+)$') { return 'outside-software' }
  $segs = $Matches[3].Split('\')
  if ($segs | Where-Object { -not $_ }) { return 'bad-key' }
  if ('microsoft', 'classes', 'policies', 'wow6432node', 'clients', 'registeredapplications' -contains $segs[0]) { return 'system-key' }
  if ($segs.Count -eq 1 -and $Generic -contains (Norm $segs[0]) -and -not ($segs[0] -eq 'google' -and $script:IsGoogle)) { return 'generic-name' }
  if ($Generic -contains (Norm $segs[-1]) -and -not ($segs[-1] -eq 'google' -and $script:IsGoogle)) { return 'generic-name' }
  return $null
}
# HKCU in this elevated process could be another admin's hive: use the planning user's hive by SID.
function ConvertTo-RegPaths([string]$k) {
  if ($k -match '^HKCU\\(.+)$') { $rest = $Matches[1]; return @{ ps = "Registry::HKEY_USERS\$($script:Sid)\$rest"; reg = "HKU\$($script:Sid)\$rest" } }
  if ($k -match '^HKLM\\(.+)$') { $rest = $Matches[1]; return @{ ps = "Registry::HKEY_LOCAL_MACHINE\$rest"; reg = "HKLM\$rest" } }
  throw 'bad hive'
}
function Get-OtherInstallDirs([string]$mine) {
  $dirs = New-Object System.Collections.ArrayList
  $bases = @('Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
  if ($script:Sid) { $bases += "Registry::HKEY_USERS\$($script:Sid)\Software\Microsoft\Windows\CurrentVersion\Uninstall" }
  foreach ($b in $bases) {
    foreach ($k in @(Get-ChildItem -LiteralPath $b -ErrorAction SilentlyContinue)) {
      if ($mine -and $k.PSChildName -ieq (Split-Path -Leaf $mine)) { continue }
      $d = "$($k.GetValue('InstallLocation'))".Trim().Trim('"').TrimEnd('\')
      if ($d -match '^[A-Za-z]:\\.+\\') { [void]$dirs.Add($d.ToLowerInvariant()) }
    }
  }
  @($dirs | Select-Object -Unique)
}
function Test-SameVolume([string]$a, [string]$b) { [IO.Path]::GetPathRoot($a) -ieq [IO.Path]::GetPathRoot($b) }
function Test-HasLinks([string]$p) {
  $stack = New-Object System.Collections.Stack; $stack.Push($p)
  while ($stack.Count -gt 0) {
    foreach ($e in (New-Object IO.DirectoryInfo $stack.Pop()).GetFileSystemInfos()) {
      if ($e.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $true }
      if ($e -is [IO.DirectoryInfo]) { $stack.Push($e.FullName) }
    }
  }
  $false
}
# Moves a file or folder; across drives it copies then deletes (refused if the folder holds links).
function Move-Safely([string]$src, [string]$dst) {
  $isDir = Test-Path -LiteralPath $src -PathType Container
  $parent = Split-Path -Parent $dst; if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
  if (Test-SameVolume $src $dst) {
    if ($isDir) { [IO.Directory]::Move($src, $dst) } else { [IO.File]::Move($src, $dst) }
    return
  }
  if ($isDir) {
    if (Test-HasLinks $src) { throw 'folder holds links on another drive' }
    Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force
    Remove-Item -LiteralPath $src -Recurse -Force
  } else { Copy-Item -LiteralPath $src -Destination $dst -Force; Remove-Item -LiteralPath $src -Force }
}
function Test-Locked($e) { "$($e.Exception.Message)" -match 'being used|access to the path|denied|sharing violation|used by another' }

try {
  if (-not (Test-Admin)) { throw 'not running as administrator' }
  $utf8 = New-Object Text.UTF8Encoding $false

  if (-not $Restore) {
    # ---------- clean ----------
    if (-not $Plan -or -not (Test-Path -LiteralPath $Plan -PathType Leaf)) { throw 'plan not found' }
    if (-not $PlanHash -or (Get-FileHash -LiteralPath $Plan -Algorithm SHA256).Hash -ne $PlanHash.ToUpperInvariant()) { throw 'plan changed after it was made (hash mismatch)' }
    if (-not (Test-BackupDir $Backup)) { throw 'bad backup folder' }
    $planText = [IO.File]::ReadAllText($Plan, $utf8)
    $p = $planText | ConvertFrom-Json
    $out.app = $p.app
    $script:Sid = "$($p.userSid)"; $script:UserHome = "$($p.userHome)".TrimEnd('\')
    if ($script:Sid -notmatch '^S-1-5-21-[\d-]+$') { throw 'bad user SID' }
    $prof = Get-CimInstance Win32_UserProfile -Filter "SID='$($script:Sid)'" -ErrorAction SilentlyContinue
    if (-not $prof -or ($prof.LocalPath.TrimEnd('\') -ine $script:UserHome)) { throw 'user profile does not match the plan' }
    $script:KeyPath = "$($p.app.keyPath)"; $script:IsGoogle = "$($p.app.publisher)" -match 'google'
    $script:InstallDir = "$($p.installDir)".TrimEnd('\')
    $script:Roots = Get-ProtectedRoots
    if ($script:InstallDir -and (Get-PathRefusal $script:InstallDir 'path')) { $script:InstallDir = '' }
    $script:Others = Get-OtherInstallDirs $script:KeyPath

    Initialize-BackupRoot
    if (Test-Path -LiteralPath $Backup) { throw 'backup folder already exists' }
    New-Item -ItemType Directory -Path $Backup -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $Backup 'plan.json'), $planText, $utf8)
    $done = New-Object System.Collections.ArrayList
    $manifest = [ordered]@{ version = 1; created = (Get-Date).ToString('o'); app = $p.app; userSid = $script:Sid; userHome = $script:UserHome; installDir = $script:InstallDir; done = $done; restored = $null }
    $saveManifest = { ($manifest | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath (Join-Path $Backup 'manifest.json') -Encoding UTF8 }
    $order = @{ service = 0; task = 1; regvalue = 2; firewall = 3; shortcut = 4; regkey = 5; file = 6; folder = 7 }
    $items = @($p.items | Where-Object { $_ -and $order.ContainsKey("$($_.kind)") } | Sort-Object { $order["$($_.kind)"] })
    if ($items.Count -gt 2000) { throw 'plan too large' }
    $n = 0
    foreach ($it in $items) {
      $n++; $kind = "$($it.kind)"; $path = "$($it.path)".TrimEnd('\')
      try {
        if ($kind -eq 'service') {
          if ($path -notmatch '^[\w.\- ]{2,80}$') { Step $kind $path 'refused' 'bad name'; continue }
          $svc = Get-CimInstance Win32_Service -Filter "Name='$($path -replace "'", "''")'" -ErrorAction SilentlyContinue
          if (-not $svc) { Step $kind $path 'skipped' 'already gone'; continue }
          $img = "$($svc.PathName)".Trim(); $exe = $(if ($img.StartsWith('"')) { $img.Substring(1, $img.IndexOf('"', 1) - 1) } elseif ($img -match '^(.+?\.exe)') { $Matches[1] } else { $img })
          if (-not $script:InstallDir -or -not (Test-Inside $exe $script:InstallDir) -or $exe -match '^[A-Za-z]:\\windows\\') { Step $kind $path 'refused' "service runs $exe, not from the install folder"; continue }
          $regFile = Join-Path $Backup "svc-$n.reg"
          & reg.exe export "HKLM\SYSTEM\CurrentControlSet\Services\$path" $regFile /y | Out-Null
          if ($LASTEXITCODE -ne 0) { throw 'reg export failed' }
          if ($svc.State -ne 'Stopped') { Stop-Service -Name $path -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 800 }
          & sc.exe delete "$path" | Out-Null
          if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1072) { throw "sc delete $LASTEXITCODE" }
          [void]$done.Add([ordered]@{ kind = $kind; path = $path; regFile = $regFile }); Step $kind $path 'ok' $exe
        } elseif ($kind -eq 'task') {
          if ($path -notmatch '^\\' -or $path -match '^\\microsoft\\' -or $path -match '[\x00-\x1f`$"]') { Step $kind $path 'refused' 'system task'; continue }
          $tp = $path.Substring(0, $path.LastIndexOf('\') + 1); $tn = $path.Substring($path.LastIndexOf('\') + 1)
          $task = Get-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction SilentlyContinue
          if (-not $task) { Step $kind $path 'skipped' 'already gone'; continue }
          $acts = @($task.Actions | ForEach-Object { [Environment]::ExpandEnvironmentVariables("$($_.Execute)".Trim('"')) })
          if (-not $script:InstallDir -or -not ($acts | Where-Object { Test-Inside $_ $script:InstallDir })) { Step $kind $path 'refused' 'task does not run from the install folder'; continue }
          $xml = Join-Path $Backup "task-$n.xml"
          Export-ScheduledTask -TaskPath $tp -TaskName $tn | Set-Content -LiteralPath $xml -Encoding Unicode
          Unregister-ScheduledTask -TaskPath $tp -TaskName $tn -Confirm:$false
          [void]$done.Add([ordered]@{ kind = $kind; path = $path; xml = $xml; taskPath = $tp; taskName = $tn }); Step $kind $path 'ok' ''
        } elseif ($kind -eq 'regvalue') {
          if ($path -notmatch '^HK(CU|LM)\\Software\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\(Run|RunOnce)$') { Step $kind $path 'refused' 'not a Run key'; continue }
          $name = "$($it.name)"; if (-not $name) { Step $kind $path 'refused' 'no value name'; continue }
          $rp = ConvertTo-RegPaths $path
          $key = Get-Item -LiteralPath $rp.ps -ErrorAction SilentlyContinue
          if (-not $key -or ($key.GetValueNames() -notcontains $name)) { Step $kind "$path\$name" 'skipped' 'already gone'; continue }
          $val = $key.GetValue($name, $null, 'DoNotExpandEnvironmentNames'); $vk = "$($key.GetValueKind($name))"
          $c = [Environment]::ExpandEnvironmentVariables("$val").Trim(); $exe = $(if ($c.StartsWith('"')) { $c.Substring(1, [Math]::Max(0, $c.IndexOf('"', 1) - 1)) } elseif ($c -match '^(.+?\.exe)') { $Matches[1] } else { $c })
          if (-not $script:InstallDir -or -not (Test-Inside $exe $script:InstallDir)) { Step $kind "$path\$name" 'refused' 'value does not start the program'; continue }
          Remove-ItemProperty -LiteralPath $rp.ps -Name $name
          [void]$done.Add([ordered]@{ kind = $kind; path = $path; name = $name; value = "$val"; valueKind = $vk }); Step $kind "$path\$name" 'ok' "$val"
        } elseif ($kind -eq 'firewall') {
          if (-not $path -or $path -match '[\x00-\x1f`$"]') { Step $kind $path 'refused' 'bad rule'; continue }
          $rule = Get-NetFirewallRule -Name $path -ErrorAction SilentlyContinue
          if (-not $rule) { Step $kind $path 'skipped' 'already gone'; continue }
          $prog = [Environment]::ExpandEnvironmentVariables("$(($rule | Get-NetFirewallApplicationFilter).Program)")
          if (-not $script:InstallDir -or -not (Test-Inside $prog $script:InstallDir)) { Step $kind $path 'refused' "rule is for $prog"; continue }
          $saved = [ordered]@{ DisplayName = $rule.DisplayName; Direction = "$($rule.Direction)"; Action = "$($rule.Action)"; Profile = "$($rule.Profile)"; Enabled = "$($rule.Enabled)"; Program = $prog; Description = "$($rule.Description)" }
          Remove-NetFirewallRule -Name $path
          [void]$done.Add([ordered]@{ kind = $kind; path = $path; rule = $saved }); Step $kind $path 'ok' $rule.DisplayName
        } elseif ($kind -eq 'regkey') {
          $why = Get-RegRefusal $path; if ($why) { Step $kind $path 'refused' $why; continue }
          $rp = ConvertTo-RegPaths $path
          if (-not (Test-Path -LiteralPath $rp.ps)) { Step $kind $path 'skipped' 'already gone'; continue }
          $regFile = Join-Path $Backup "reg-$n.reg"
          & reg.exe export $rp.reg $regFile /y | Out-Null
          if ($LASTEXITCODE -ne 0) { throw 'reg export failed' }
          Remove-Item -LiteralPath $rp.ps -Recurse -Force
          [void]$done.Add([ordered]@{ kind = $kind; path = $path; regFile = $regFile }); Step $kind $path 'ok' ''
        } else {
          # folder, file, shortcut: moved into the backup
          $why = Get-PathRefusal $path $kind; if ($why) { Step $kind $path 'refused' $why; continue }
          if (-not (Test-Path -LiteralPath $path)) { Step $kind $path 'skipped' 'already gone'; continue }
          $dst = Join-Path $Backup ("files\$n\" + (Split-Path -Leaf $path))
          try { Move-Safely $path $dst }
          catch { if (Test-Locked $_) { Step $kind $path 'locked' $_.Exception.Message; $out.reboot = $true; continue }; throw }
          [void]$done.Add([ordered]@{ kind = $kind; path = $path; backupPath = $dst }); Step $kind $path 'ok' ''
        }
      } catch { Step $kind $path 'failed' $_.Exception.Message }
      & $saveManifest
    }
    & $saveManifest
  } else {
    # ---------- restore ----------
    if (-not (Test-BackupDir $Restore) -or -not (Test-Path -LiteralPath $Restore -PathType Container)) { throw 'not a K Guard uninstall backup' }
    $mf = Join-Path $Restore 'manifest.json'
    if (-not (Test-Path -LiteralPath $mf)) { throw 'manifest missing' }
    $m = [IO.File]::ReadAllText($mf, $utf8).TrimStart([char]0xFEFF) | ConvertFrom-Json
    if ($m.restored) { throw 'this backup was already restored' }
    $out.app = $m.app
    $script:Sid = "$($m.userSid)"; $script:UserHome = "$($m.userHome)".TrimEnd('\'); $script:InstallDir = "$($m.installDir)".TrimEnd('\')
    $script:KeyPath = "$($m.app.keyPath)"; $script:Roots = Get-ProtectedRoots; $script:Others = @()
    $entries = @($m.done); [array]::Reverse($entries)
    foreach ($e in $entries) {
      $kind = "$($e.kind)"; $path = "$($e.path)"
      try {
        if ($kind -eq 'folder' -or $kind -eq 'file' -or $kind -eq 'shortcut') {
          $why = Get-PathRefusal $path $kind; if ($why) { Step $kind $path 'refused' $why; continue }
          if (-not (Test-Inside "$($e.backupPath)" $Restore)) { Step $kind $path 'refused' 'backup path outside the backup'; continue }
          if (Test-Path -LiteralPath $path) { Step $kind $path 'skipped' 'something is already there'; continue }
          Move-Safely "$($e.backupPath)" $path; Step $kind $path 'ok' ''
        } elseif ($kind -eq 'regkey' -or $kind -eq 'service') {
          if (-not (Test-Inside "$($e.regFile)" $Restore)) { Step $kind $path 'refused' 'reg file outside the backup'; continue }
          & reg.exe import "$($e.regFile)" 2>$null | Out-Null
          if ($LASTEXITCODE -ne 0) { throw 'reg import failed' }
          if ($kind -eq 'service') { $out.reboot = $true; Step $kind $path 'ok' 'service comes back after a restart' } else { Step $kind $path 'ok' '' }
        } elseif ($kind -eq 'regvalue') {
          if ($path -notmatch '^HK(CU|LM)\\Software\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\(Run|RunOnce)$') { Step $kind $path 'refused' 'not a Run key'; continue }
          $rp = ConvertTo-RegPaths $path
          if (-not (Test-Path -LiteralPath $rp.ps)) { New-Item -Path $rp.ps -Force | Out-Null }
          $vk = $(if ("$($e.valueKind)" -eq 'ExpandString') { 'ExpandString' } else { 'String' })
          New-ItemProperty -LiteralPath $rp.ps -Name "$($e.name)" -Value "$($e.value)" -PropertyType $vk -Force | Out-Null
          Step $kind "$path\$($e.name)" 'ok' ''
        } elseif ($kind -eq 'task') {
          if (-not (Test-Inside "$($e.xml)" $Restore)) { Step $kind $path 'refused' 'xml outside the backup'; continue }
          Register-ScheduledTask -Xml (Get-Content -LiteralPath "$($e.xml)" -Raw) -TaskPath "$($e.taskPath)" -TaskName "$($e.taskName)" -Force | Out-Null
          Step $kind $path 'ok' ''
        } elseif ($kind -eq 'firewall') {
          $r = $e.rule
          $a = @{ Name = $path; DisplayName = "$($r.DisplayName)"; Direction = "$($r.Direction)"; Action = "$($r.Action)"; Program = "$($r.Program)" }
          if ("$($r.Description)") { $a.Description = "$($r.Description)" }
          New-NetFirewallRule @a -Enabled $(if ("$($r.Enabled)" -eq 'True') { 'True' } else { 'False' }) | Out-Null
          Step $kind $path 'ok' 'ports and addresses of the old rule are not restored'
        } else { Step $kind $path 'refused' 'unknown kind' }
      } catch { Step $kind $path 'failed' $_.Exception.Message }
    }
    $m.restored = (Get-Date).ToString('o')
    ($m | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath $mf -Encoding UTF8
  }
  $code = $(if ($out.counts.failed -or $out.counts.refused -or $out.counts.locked) { 2 } else { 0 })
} catch { Step 'plan' $(if ($Restore) { $Restore } else { $Plan }) 'failed' $_.Exception.Message; $code = 1 }
if ($Report) { $out | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Report -Encoding UTF8 }
exit $code
