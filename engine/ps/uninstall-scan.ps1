# K Guard uninstaller, read-only part (runs as the user). Prints one JSON object on stdout.
#   -List                                   installed programs from the three Uninstall keys
#   -Name -Publisher -InstallLocation -KeyPath [-Names a|b] [-WeakNames c|d] [-PublisherName p] [-OtherDirs x|y]
#                                           leftovers of one program: folders, registry, shortcuts, Run values,
#                                           scheduled tasks, services, firewall rules. Nothing is changed.
# Matching is conservative: generic names, Windows, the user's own folders and folders holding other programs
# are never reported. engine\lib\uninstall.js judges every item again before it is shown.
param([switch]$List, [string]$Name = '', [string]$Publisher = '', [string]$InstallLocation = '', [string]$KeyPath = '',
  [string]$Names = '', [string]$WeakNames = '', [string]$PublisherName = '', [string]$OtherDirs = '')
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false

function Norm([string]$s) { if (-not $s) { return '' }; [regex]::Replace($s.ToLowerInvariant(), '[^\p{L}\p{N}+#]', '') }
$Generic = @('commonfiles', 'microsoft', 'microsoftshared', 'microsoftnet', 'windows', 'windowsapps', 'windowsnt', 'windowsdefender',
  'windowsmail', 'windowsmediaplayer', 'windowsphotoviewer', 'windowsportabledevices', 'windowssecurity', 'windowssidebar',
  'windowspowershell', 'internetexplorer', 'referenceassemblies', 'msbuild', 'dotnet', 'packagecache', 'packages', 'installer',
  'temp', 'tmp', 'cache', 'caches', 'logs', 'log', 'data', 'app', 'apps', 'application', 'applications', 'bin', 'lib', 'tools',
  'tool', 'update', 'updater', 'updates', 'common', 'shared', 'software', 'classes', 'policies', 'wow6432node', 'clients',
  'uninstall', 'run', 'runonce', 'startup', 'programs', 'programfiles', 'programfilesx86', 'programdata', 'users', 'user',
  'public', 'default', 'allusers', 'desktop', 'documents', 'downloads', 'pictures', 'music', 'videos', 'favorites', 'links',
  'savedgames', 'onedrive', 'appdata', 'local', 'roaming', 'locallow', 'startmenu', 'system', 'system32', 'syswow64', 'drivers',
  'driverstore', 'fonts', 'config', 'settings', 'setup', 'install', 'crashdumps', 'crashpad', 'crashreports', 'google', 'mozilla',
  'apple', 'adobe', 'intel', 'amd', 'nvidia', 'nvidiacorporation', 'realtek', 'oracle', 'java', 'kguard', 'registeredapplications',
  'npm', 'node', 'python', 'nuget', 'd3dscache', 'connecteddevicesplatform', 'comms', 'history', 'inetcache', 'publishers',
  'vendor', 'vendors', 'games', 'game', 'steam', 'steamapps', 'common7', 'sdk', 'sdks', 'runtime', 'runtimes', 'redist', 'x64',
  'x86', 'win32', 'win64', 'client', 'service', 'services', 'helper', 'launcher', 'plugins', 'extensions', 'addons', 'profiles',
  'profile', 'backup', 'backups', 'documentsandsettings', 'recovery', 'perflogs', 'boot', 'recyclebin', 'systemvolumeinformation')

function Get-RegValues($key) {
  $o = [ordered]@{}
  foreach ($n in 'DisplayName', 'Publisher', 'DisplayVersion', 'InstallLocation', 'UninstallString', 'QuietUninstallString', 'EstimatedSize',
    'InstallDate', 'SystemComponent', 'ParentKeyName', 'WindowsInstaller', 'ReleaseType', 'DisplayIcon', 'NoRemove') { $o[$n] = $key.GetValue($n) }
  $o
}

if ($List) {
  $roots = @(
    @{ hive = 'HKLM'; full = 'HKEY_LOCAL_MACHINE'; path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; arch = 'x64' },
    @{ hive = 'HKLM'; full = 'HKEY_LOCAL_MACHINE'; path = 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; arch = 'x86' },
    @{ hive = 'HKCU'; full = 'HKEY_CURRENT_USER'; path = 'Software\Microsoft\Windows\CurrentVersion\Uninstall'; arch = 'user' })
  $programs = New-Object System.Collections.ArrayList
  foreach ($r in $roots) {
    foreach ($k in @(Get-ChildItem -LiteralPath "Registry::$($r.full)\$($r.path)" -ErrorAction SilentlyContinue)) {
      try {
        $v = Get-RegValues $k
        [void]$programs.Add([ordered]@{
            name = "$($v.DisplayName)".Trim(); publisher = "$($v.Publisher)".Trim(); version = "$($v.DisplayVersion)"
            installLocation = "$($v.InstallLocation)".Trim().Trim('"'); uninstallString = "$($v.UninstallString)"; quietUninstallString = "$($v.QuietUninstallString)"
            sizeKB = $(if ($v.EstimatedSize -is [int]) { $v.EstimatedSize } else { 0 }); installDate = "$($v.InstallDate)"
            systemComponent = $(if ($v.SystemComponent -eq 1) { 1 } else { 0 }); parentKeyName = "$($v.ParentKeyName)"
            windowsInstaller = $(if ($v.WindowsInstaller -eq 1) { 1 } else { 0 }); releaseType = "$($v.ReleaseType)"; displayIcon = "$($v.DisplayIcon)"
            noRemove = $(if ($v.NoRemove -eq 1) { 1 } else { 0 }); keyName = $k.PSChildName; keyPath = "$($r.hive)\$($r.path)\$($k.PSChildName)"; arch = $r.arch
          })
      } catch { }
    }
  }
  [ordered]@{ programs = @($programs) } | ConvertTo-Json -Depth 4 -Compress
  exit 0
}

# ---------- leftovers of one program ----------
$userHome = $env:USERPROFILE.TrimEnd('\')
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$items = New-Object System.Collections.ArrayList
$errors = New-Object System.Collections.ArrayList
$seen = @{}

if (-not $Names) {
  $c = [regex]::Replace($Name, '\([^)]*\)|\b(x64|x86|64-bit|32-bit)\b|\s+v?\d+(\.\d+)+\S*', ' ').Trim()
  $Names = $c; if ($InstallLocation) { $Names += '|' + (Split-Path -Leaf $InstallLocation.TrimEnd('\')) }
}
if (-not $PublisherName -and $Publisher) { $PublisherName = [regex]::Replace($Publisher, '[,\s]+(inc\.?|llc|ltd\.?|corp\.?|corporation|gmbh|co\.?|limited)\.?$', '', 'IgnoreCase').Trim() }
function Clean-Set([string]$list) { @($list -split '\|' | ForEach-Object { Norm $_ } | Where-Object { $_.Length -ge 3 -and $Generic -notcontains $_ -and $_ -notmatch '^\d+$' } | Select-Object -Unique) }
$strong = Clean-Set $Names
$weak = @(Clean-Set $WeakNames | Where-Object { $strong -notcontains $_ })
$pubN = Norm $PublisherName; if ($pubN.Length -lt 3 -or $Generic -contains $pubN -or $strong -contains $pubN) { $pubN = '' }
$isGoogle = $Publisher -match 'google'
$others = @($OtherDirs -split '\|' | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\').ToLowerInvariant() })
$ownWords = @(("$Name $PublisherName" -split '[^\p{L}\p{N}]+') | Where-Object { $_.Length -ge 4 } | ForEach-Object { $_.ToLowerInvariant() })

$pf = $env:ProgramFiles; $pf86 = ${env:ProgramFiles(x86)}; $pd = $env:ProgramData
$ProtectedRoots = @($userHome, "$userHome\Desktop", "$userHome\Documents", "$userHome\Downloads", "$userHome\Pictures", "$userHome\Music",
  "$userHome\Videos", "$userHome\OneDrive", "$userHome\Favorites", "$userHome\Saved Games", "$userHome\AppData", "$userHome\AppData\Local",
  "$userHome\AppData\Roaming", "$userHome\AppData\LocalLow", "$userHome\AppData\Local\Programs", "$userHome\AppData\Local\Temp",
  "$userHome\AppData\Local\Packages", "$userHome\AppData\Roaming\Microsoft\Windows\Start Menu", "$userHome\AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
  "$userHome\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup", $pf, $pf86, $pd, "$pf\Common Files", "$pf86\Common Files",
  "$pf\WindowsApps", "$pd\Microsoft\Windows\Start Menu", "$pd\Microsoft\Windows\Start Menu\Programs", "$pd\Microsoft\Windows\Start Menu\Programs\Startup",
  [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('MyDocuments'), 'C:\Users', 'C:\Users\Public', 'C:\Users\Public\Desktop', 'C:\Users\Default') |
  Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\').ToLowerInvariant() } | Select-Object -Unique

# Reason a path must never be reported, or $null (the same rules as uninstall.js protectedRoot).
function Get-PathRefusal([string]$p) {
  if (-not $p) { return 'empty' }
  $p = $p.TrimEnd('\')
  if ($p -notmatch '^[A-Za-z]:\\' -or $p -match '[\x00-\x1f"<>|*?`$\u2018-\u201b]') { return 'not-a-plain-path' }
  $l = $p.ToLowerInvariant()
  if ($l -match '\\\.\.?(\\|$)') { return 'relative-parts' }
  $parts = $l.Split('\')
  if ($parts.Count -lt 2 -or -not $parts[1]) { return 'drive-root' }
  $win = $env:windir.TrimEnd('\').ToLowerInvariant()
  if ($l -eq $win -or $l.StartsWith("$win\") -or $l -match '^[a-z]:\\windows(\\|$)') { return 'windows' }
  if ($l -match '^[a-z]:\\(\$recycle\.bin|system volume information|recovery|boot|perflogs|documents and settings|users|program files|program files \(x86\)|programdata|onedrivetemp)$') { return 'system-folder' }
  if ($l -match '\\k guard(\\|$)') { return 'k-guard' }
  foreach ($r in $ProtectedRoots) { if ($l -eq $r) { return 'protected-folder' }; if ($r.StartsWith("$l\")) { return 'contains-protected-folder' } }
  return $null
}
function Test-Inside([string]$p, [string]$root) { if (-not $p -or -not $root) { return $false }; $a = $p.TrimEnd('\').ToLowerInvariant(); $b = $root.TrimEnd('\').ToLowerInvariant(); ($a -eq $b) -or $a.StartsWith("$b\") }
function Get-ExePath([string]$cmd) {
  if (-not $cmd) { return '' }
  $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
  if ($c.StartsWith('"')) { $e = $c.IndexOf('"', 1); if ($e -gt 1) { return $c.Substring(1, $e - 1) } }
  if ($c -match '^(.+?\.(exe|dll|cmd|bat|vbs|js|ps1))(\s|,|$)') { return $Matches[1] }
  ($c -split '\s')[0]
}

function Add-Item([string]$kind, [string]$path, [string]$conf, [string]$why, $extra) {
  $key = "$kind|$($path.ToLowerInvariant())|$(if ($extra -and $extra.name) { $extra.name })"
  if ($seen.ContainsKey($key)) { return }
  $seen[$key] = 1
  $o = [ordered]@{ kind = $kind; path = $path; confidence = $conf; why = $why }
  if ($extra) { foreach ($k in $extra.Keys) { $o[$k] = $extra[$k] } }
  [void]$items.Add($o)
}

function Measure-Folder([string]$p) {
  $size = [int64]0; $n = 0; $exes = New-Object System.Collections.ArrayList; $reparse = $false
  $stack = New-Object System.Collections.Stack; $stack.Push($p)
  while ($stack.Count -gt 0 -and $n -lt 20000) {
    $d = $stack.Pop()
    try { $entries = (New-Object IO.DirectoryInfo $d).GetFileSystemInfos() } catch { continue }
    foreach ($e in $entries) {
      $n++
      if ($e.Attributes -band [IO.FileAttributes]::ReparsePoint) { $reparse = $true; continue }
      if ($e -is [IO.DirectoryInfo]) { $stack.Push($e.FullName) }
      else { $size += $e.Length; if ($e.Extension -eq '.exe' -and $exes.Count -lt 40) { [void]$exes.Add($e.FullName) } }
    }
  }
  @{ size = $size; exes = $exes; reparse = $reparse; truncated = ($n -ge 20000) }
}
$bundled = 'microsoft|google|chromium|electron|github|openjs|node\.js|python|oracle|intel|nvidia|qt company|ffmpeg|videolan|mozilla|igor pavlov|nullsoft|jrsoftware|inno setup|squirrel|advanced installer|caphyon|flexera|installshield|wix'
# Adds a folder after the safety checks; returns $true when it was added.
function Add-Folder([string]$p, [string]$conf, [string]$why) {
  if (Get-PathRefusal $p) { return $false }
  if (-not (Test-Path -LiteralPath $p -PathType Container)) { return $false }
  $l = $p.TrimEnd('\').ToLowerInvariant()
  foreach ($o in $others) { if ($o -and (($o -eq $l) -or $o.StartsWith("$l\"))) { return $false } }   # another program lives here
  $m = Measure-Folder $p
  $foreign = 0
  foreach ($x in $m.exes) {
    try { $co = [Diagnostics.FileVersionInfo]::GetVersionInfo($x).CompanyName } catch { $co = '' }
    if (-not $co) { continue }
    $cl = $co.ToLowerInvariant()
    if ($cl -match $bundled) { continue }
    if (-not ($ownWords | Where-Object { $cl.Contains($_) })) { $foreign++ }
  }
  if ($foreign -gt 0 -and $conf -eq 'high') { $conf = 'medium' }
  $extra = @{ size = $m.size }
  if ($foreign) { $extra.foreignExes = $foreign }
  if ($m.reparse) { $extra.hasLinks = $true; $conf = 'low' }
  if ($m.truncated) { $extra.truncated = $true }
  Add-Item 'folder' $p.TrimEnd('\') $conf $why $extra
  return $true
}

# Path roots: the install folder (even if the vendor uninstaller already deleted it) and every high folder found.
$roots = New-Object System.Collections.ArrayList
$il = $InstallLocation.Trim().Trim('"').TrimEnd('\')
if ($il -and -not (Get-PathRefusal $il) -and ($il.Split('\').Count -ge 3)) {
  [void]$roots.Add($il)
  [void](Add-Folder $il 'high' 'ده فولدر تثبيت البرنامج نفسه')
}

# 1. Folders named after the program (or Publisher\Program) in the usual places.
$bases = @(
  @($pf, 'Program Files'), @($pf86, 'Program Files (x86)'), @($pd, 'ProgramData'), @($env:APPDATA, 'AppData\Roaming'),
  @($env:LOCALAPPDATA, 'AppData\Local'), @("$env:LOCALAPPDATA\Programs", 'AppData\Local\Programs'), @("$userHome\AppData\LocalLow", 'AppData\LocalLow'))
foreach ($b in $bases) {
  $base = $b[0]; if (-not $base -or -not (Test-Path -LiteralPath $base)) { continue }
  foreach ($d in @(Get-ChildItem -LiteralPath $base -Directory -Force -ErrorAction SilentlyContinue)) {
    $n = Norm $d.Name
    if ($strong -contains $n) { if (Add-Folder $d.FullName 'high' "فولدر باسم البرنامج في $($b[1])") { if ($d.FullName -match '^(.+\\(Program Files|Program Files \(x86\)|Programs))\\') { [void]$roots.Add($d.FullName) } } }
    elseif ($weak -contains $n) { [void](Add-Folder $d.FullName 'medium' "فولدر اسمه شبه اسم البرنامج في $($b[1])") }
    elseif ($pubN -and $n -eq $pubN) {
      $kids = @(Get-ChildItem -LiteralPath $d.FullName -Force -ErrorAction SilentlyContinue)
      $mine = @($kids | Where-Object { $_.PSIsContainer -and (($strong -contains (Norm $_.Name)) -or ($weak -contains (Norm $_.Name))) })
      foreach ($k in $mine) {
        $c = $(if ($strong -contains (Norm $k.Name)) { 'high' } else { 'medium' })
        if ((Add-Folder $k.FullName $c "فولدر البرنامج جوه فولدر الشركة في $($b[1])") -and $c -eq 'high') { [void]$roots.Add($k.FullName) }
      }
      if ($mine.Count -gt 0 -and $kids.Count -eq $mine.Count) { [void](Add-Folder $d.FullName 'medium' 'فولدر الشركة، ومفيهوش غير البرنامج ده') }
    }
  }
}
$roots = @($roots | Select-Object -Unique)

# 2. Start Menu (user + all users) and Desktop shortcuts.
$shell = $null; try { $shell = New-Object -ComObject WScript.Shell } catch { }
function Get-LnkTarget([string]$f) { if (-not $shell) { return '' }; try { [Environment]::ExpandEnvironmentVariables($shell.CreateShortcut($f).TargetPath) } catch { '' } }
$menus = @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs", "$pd\Microsoft\Windows\Start Menu\Programs")
foreach ($m in $menus) {
  if (-not (Test-Path -LiteralPath $m)) { continue }
  foreach ($d in @(Get-ChildItem -LiteralPath $m -Directory -Force -ErrorAction SilentlyContinue)) {
    $n = Norm $d.Name
    $c = $(if ($strong -contains $n) { 'high' } elseif ($weak -contains $n -or ($pubN -and $n -eq $pubN)) { 'medium' } else { '' })
    if (-not $c) { continue }
    $lnks = @(Get-ChildItem -LiteralPath $d.FullName -Recurse -Force -Include *.lnk -ErrorAction SilentlyContinue)
    $foreign = @($lnks | Where-Object { $t = Get-LnkTarget $_.FullName; $t -and (Test-Path -LiteralPath $t) -and -not ($roots | Where-Object { Test-Inside $t $_ }) -and $t -notmatch '\\(unins|uninst)' })
    if ($foreign.Count) { $c = 'low' }
    Add-Item 'shortcut' $d.FullName $c 'فولدر البرنامج في قايمة ابدأ' @{ isFolder = $true }
  }
  foreach ($f in @(Get-ChildItem -LiteralPath $m -Recurse -Force -Include *.lnk -ErrorAction SilentlyContinue)) {
    $t = Get-LnkTarget $f.FullName
    if ($t -and ($roots | Where-Object { Test-Inside $t $_ })) { Add-Item 'shortcut' $f.FullName 'high' 'اختصار في قايمة ابدأ بيشاور على فولدر البرنامج' @{ target = $t } }
  }
}
foreach ($desk in @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('CommonDesktopDirectory')) | Select-Object -Unique) {
  if (-not $desk -or -not (Test-Path -LiteralPath $desk)) { continue }
  foreach ($f in @(Get-ChildItem -LiteralPath $desk -Force -Filter *.lnk -ErrorAction SilentlyContinue)) {
    $t = Get-LnkTarget $f.FullName
    if ($t -and ($roots | Where-Object { Test-Inside $t $_ })) { Add-Item 'shortcut' $f.FullName 'high' 'اختصار على سطح المكتب بيشاور على فولدر البرنامج' @{ target = $t } }
  }
}

# 3. Registry: Software\<Publisher>\<Program>, Software\<Program>, and the Uninstall key itself.
$regBases = @(@('HKCU', 'HKEY_CURRENT_USER', 'Software'), @('HKLM', 'HKEY_LOCAL_MACHINE', 'SOFTWARE'), @('HKLM', 'HKEY_LOCAL_MACHINE', 'SOFTWARE\WOW6432Node'))
foreach ($rb in $regBases) {
  $root = "Registry::$($rb[1])\$($rb[2])"
  foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
    $n = Norm $k.PSChildName
    if ($Generic -contains $n -and -not ($n -eq 'google' -and $isGoogle)) {
      if (-not ($n -eq 'google' -and $isGoogle)) { continue }
    }
    $short = "$($rb[0])\$($rb[2])\$($k.PSChildName)"
    if ($strong -contains $n) { Add-Item 'regkey' $short 'medium' 'مفتاح ريجستري باسم البرنامج' $null; continue }
    if ($pubN -and $n -eq $pubN) {
      $kids = @(Get-ChildItem -LiteralPath $k.PSPath -ErrorAction SilentlyContinue)
      $mine = @($kids | Where-Object { ($strong -contains (Norm $_.PSChildName)) -or ($weak -contains (Norm $_.PSChildName)) })
      foreach ($c in $mine) {
        $conf = $(if ($strong -contains (Norm $c.PSChildName)) { 'high' } else { 'medium' })
        Add-Item 'regkey' "$short\$($c.PSChildName)" $conf 'إعدادات البرنامج في الريجستري تحت اسم الشركة' $null
      }
      if ($mine.Count -gt 0 -and $kids.Count -eq $mine.Count -and $k.ValueCount -eq 0) { Add-Item 'regkey' $short 'medium' 'مفتاح الشركة في الريجستري، ومفيهوش غير البرنامج ده' $null }
    } elseif ($weak -contains $n) { Add-Item 'regkey' $short 'low' 'مفتاح ريجستري اسمه شبه اسم البرنامج' $null }
  }
}
if ($KeyPath -and $KeyPath -match '^(HKCU|HKLM)\\') {
  $full = 'Registry::' + ($KeyPath -replace '^HKCU\\', 'HKEY_CURRENT_USER\' -replace '^HKLM\\', 'HKEY_LOCAL_MACHINE\')
  if (Test-Path -LiteralPath $full) { Add-Item 'regkey' $KeyPath 'high' 'تسجيل البرنامج في "إضافة أو إزالة البرامج" لسه موجود' $null }
}

if ($roots.Count) {
  # 4. Run / RunOnce values that start something from the program's folder.
  foreach ($rk in 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce') {
    $full = 'Registry::' + ($rk -replace '^HKCU\\', 'HKEY_CURRENT_USER\' -replace '^HKLM\\', 'HKEY_LOCAL_MACHINE\')
    $key = Get-Item -LiteralPath $full -ErrorAction SilentlyContinue; if (-not $key) { continue }
    foreach ($vn in $key.GetValueNames()) {
      $t = Get-ExePath "$($key.GetValue($vn))"
      if ($t -and ($roots | Where-Object { Test-Inside $t $_ })) { Add-Item 'regvalue' $rk 'high' 'تشغيل تلقائي مع الويندوز لبرنامج من فولدر البرنامج' @{ name = $vn; target = $t } }
    }
  }
  # 5. Scheduled tasks.
  try {
    foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
      if ($t.TaskPath -like '\Microsoft\*') { continue }
      foreach ($a in @($t.Actions)) {
        $x = Get-ExePath "$($a.Execute)"
        if ($x -and ($roots | Where-Object { Test-Inside $x $_ })) { Add-Item 'task' ($t.TaskPath + $t.TaskName) 'high' 'مهمة مجدولة بتشغل حاجة من فولدر البرنامج' @{ target = $x }; break }
      }
    }
  } catch { [void]$errors.Add("tasks: $($_.Exception.Message)") }
  # 6. Services.
  try {
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction Stop)) {
      $x = Get-ExePath "$($s.PathName)"
      if ($x -and ($roots | Where-Object { Test-Inside $x $_ })) { Add-Item 'service' $s.Name 'high' "خدمة ويندوز تبع البرنامج ($($s.DisplayName))" @{ target = $x; display = $s.DisplayName; state = $s.State } }
    }
  } catch { [void]$errors.Add("services: $($_.Exception.Message)") }
  # 7. Firewall rules for the program's exes.
  try {
    foreach ($f in @(Get-NetFirewallApplicationFilter -All -ErrorAction Stop)) {
      $p = "$($f.Program)"; if (-not $p -or $p -eq 'Any' -or $p -eq 'System') { continue }
      $x = [Environment]::ExpandEnvironmentVariables($p)
      if ($roots | Where-Object { Test-Inside $x $_ }) {
        $rule = $f | Get-NetFirewallRule -ErrorAction SilentlyContinue
        foreach ($r in @($rule)) { if ($r) { Add-Item 'firewall' $r.Name 'high' "قاعدة جدار حماية لبرنامج من فولدر البرنامج ($($r.DisplayName))" @{ target = $x; display = $r.DisplayName; direction = "$($r.Direction)" } } }
      }
    }
  } catch { [void]$errors.Add("firewall: $($_.Exception.Message)") }
}

[ordered]@{ app = [ordered]@{ name = $Name; publisher = $Publisher; keyPath = $KeyPath }; installDir = $il; roots = @($roots); userSid = $sid; userHome = $userHome
  items = @($items); errors = @($errors) } | ConvertTo-Json -Depth 5 -Compress
exit 0
