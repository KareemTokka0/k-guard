# K Guard worker: a long-lived PowerShell that answers JSON requests on stdin, one per line:
#   {"id":1,"cmd":"sig","args":{"path":"C:\\x.exe"}}  ->  {"id":1,"ok":true,"result":{...}}
# It does the things Node cannot do natively: Authenticode checks, suspending and killing process trees,
# Windows inventory (run keys, tasks, services, devices, installed apps) and toast notifications.
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.Encoding]::UTF8
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class KgNative {
  [DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h);
  [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr h);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
  public const uint PROCESS_SUSPEND_RESUME = 0x0800;
  public static int Suspend(int pid) { IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid); if (h == IntPtr.Zero) return -1; try { return NtSuspendProcess(h); } finally { CloseHandle(h); } }
  public static int Resume(int pid) { IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid); if (h == IntPtr.Zero) return -1; try { return NtResumeProcess(h); } finally { CloseHandle(h); } }
  // Game mode: Windows' own "is a full-screen app or game running" answer, and who owns the foreground window.
  [DllImport("shell32.dll")] public static extern int SHQueryUserNotificationState(out int state);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
  public static int Quns() { int s; return SHQueryUserNotificationState(out s) == 0 ? s : 0; }
  public static uint ForegroundPid() { uint p = 0; IntPtr w = GetForegroundWindow(); if (w != IntPtr.Zero) GetWindowThreadProcessId(w, out p); return p; }
}
'@

function Get-Tree([int]$root) {
  # The root and every descendant.
  $all = @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, CreationDate)
  $byParent = @{}
  foreach ($p in $all) { $k = [int]$p.ParentProcessId; if (-not $byParent.ContainsKey($k)) { $byParent[$k] = New-Object System.Collections.ArrayList }; [void]$byParent[$k].Add($p) }
  $rootProc = $all | Where-Object { $_.ProcessId -eq $root } | Select-Object -First 1
  $out = New-Object System.Collections.ArrayList
  $stack = New-Object System.Collections.Stack
  if ($rootProc) { $stack.Push($rootProc) }
  $seen = @{}
  while ($stack.Count) {
    $p = $stack.Pop(); if ($seen[[int]$p.ProcessId]) { continue }; $seen[[int]$p.ProcessId] = $true
    [void]$out.Add([int]$p.ProcessId)
    if ($byParent.ContainsKey([int]$p.ProcessId)) {
      foreach ($c in $byParent[[int]$p.ProcessId]) {
        # A child must be younger than its parent; otherwise the parent id was reused.
        if (-not $p.CreationDate -or -not $c.CreationDate -or $c.CreationDate -ge $p.CreationDate) { $stack.Push($c) }
      }
    }
  }
  # Root first: suspending or killing the parent first stops it from starting new children meanwhile.
  return $out.ToArray()
}

function Get-ProcInfo([int]$procId) {
  $p = Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue
  if (-not $p) { return $null }
  [ordered]@{ pid = [int]$p.ProcessId; ppid = [int]$p.ParentProcessId; name = $p.Name; path = $p.ExecutablePath; cmdline = $p.CommandLine; created = if ($p.CreationDate) { $p.CreationDate.ToString('o') } else { $null } }
}

function Get-Sig([string]$path) {
  if (-not (Test-Path -LiteralPath $path)) { return @{ status = 'Missing' } }
  $s = Get-AuthenticodeSignature -LiteralPath $path
  $subject = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { $null }
  $cn = if ($subject -match 'CN="?([^",]+)') { $Matches[1] } else { $null }
  @{ status = [string]$s.Status; signer = $cn; subject = $subject; issuer = if ($s.SignerCertificate) { $s.SignerCertificate.Issuer } else { $null }; isOS = [bool]$s.IsOSBinary }
}

function Get-RunKeys {
  $keys = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows', 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon',
    'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
  )
  $out = New-Object System.Collections.ArrayList
  foreach ($k in $keys) {
    if (-not (Test-Path $k)) { continue }
    $item = Get-Item $k
    foreach ($n in $item.GetValueNames()) {
      if ($k -like '*Winlogon' -and $n -notin @('Shell', 'Userinit')) { continue }
      if ($k -like '*NT\CurrentVersion\Windows' -and $n -notin @('Load', 'Run')) { continue }
      [void]$out.Add(@{ key = $k; name = $n; value = [string]$item.GetValue($n) })
    }
  }
  $out
}

function Get-Tasks {
  Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
    $acts = @($_.Actions | ForEach-Object { if ($_.Execute) { ($_.Execute + ' ' + $_.Arguments).Trim() } })
    @{ path = $_.TaskPath + $_.TaskName; author = $_.Author; state = [string]$_.State; actions = $acts; date = $_.Date }
  }
}

function Get-Services {
  Get-CimInstance Win32_Service -Property Name, DisplayName, PathName, StartMode, State | ForEach-Object {
    @{ name = $_.Name; display = $_.DisplayName; path = $_.PathName; start = $_.StartMode; state = $_.State }
  }
}

function Get-Apps {
  $roots = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
  Get-ItemProperty $roots -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
    @{ name = $_.DisplayName; version = $_.DisplayVersion; publisher = $_.Publisher; location = $_.InstallLocation; date = $_.InstallDate; source = $_.InstallSource; key = $_.PSChildName; scope = if ($_.PSPath -like '*HKEY_CURRENT_USER*') { 'user' } else { 'machine' } }
  }
}

function Get-Devices {
  Get-CimInstance Win32_PnPEntity -Property Name, Manufacturer -ErrorAction SilentlyContinue | ForEach-Object { ($_.Name + ' | ' + $_.Manufacturer) }
}

function Get-Posture {
  $o = [ordered]@{}
  try { $s = Get-MpComputerStatus; $o.defender = @{ mode = [string]$s.AMRunningMode; realtime = $s.RealTimeProtectionEnabled; behavior = $s.BehaviorMonitorEnabled; ioav = $s.IoavProtectionEnabled; tamper = $s.IsTamperProtected; sigAgeDays = $s.AntivirusSignatureAge; sigUpdated = if ($s.AntivirusSignatureLastUpdated) { $s.AntivirusSignatureLastUpdated.ToString('o') } else { $null }; engine = $s.AMEngineVersion; lastQuick = if ($s.QuickScanEndTime) { $s.QuickScanEndTime.ToString('o') } else { $null }; lastFull = if ($s.FullScanEndTime) { $s.FullScanEndTime.ToString('o') } else { $null } } } catch { $o.defender = @{ error = $_.Exception.Message } }
  try { $p = Get-MpPreference; $o.prefs = @{ asrIds = @($p.AttackSurfaceReductionRules_Ids); asrActions = @($p.AttackSurfaceReductionRules_Actions | ForEach-Object { [int]$_ }); cfa = [int]$p.EnableControlledFolderAccess; network = [int]$p.EnableNetworkProtection; pua = [int]$p.PUAProtection; cloudBlock = [int]$p.CloudBlockLevel; cloudTimeout = [int]$p.CloudExtendedTimeout; maps = [int]$p.MAPSReporting; samples = [int]$p.SubmitSamplesConsent; scriptScan = -not $p.DisableScriptScanning; archiveScan = -not $p.DisableArchiveScanning } } catch { $o.prefs = @{ error = $_.Exception.Message } }
  $o.avProducts = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | ForEach-Object { @{ name = $_.displayName; state = [int]$_.productState } })
  $ci = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy'
  $o.smartAppControl = (Get-ItemProperty $ci -Name VerifiedAndReputablePolicyState -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState
  $o.memoryIntegrity = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -Name Enabled -ErrorAction SilentlyContinue).Enabled
  $o.lsaPpl = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL -ErrorAction SilentlyContinue).RunAsPPL
  $o.vulnDriverBlock = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -Name VulnerableDriverBlocklistEnable -ErrorAction SilentlyContinue).VulnerableDriverBlocklistEnable
  $o.rdpDenied = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections
  $u = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
  $o.uac = @{ lua = $u.EnableLUA; admin = $u.ConsentPromptBehaviorAdmin; secureDesktop = $u.PromptOnSecureDesktop }
  $o.firewall = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object { @{ name = $_.Name; enabled = [string]$_.Enabled; inbound = [string]$_.DefaultInboundAction; outbound = [string]$_.DefaultOutboundAction } })
  $o.smartScreen = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -Name SmartScreenEnabled -ErrorAction SilentlyContinue).SmartScreenEnabled
  $o.wsh = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows Script Host\Settings' -Name Enabled -ErrorAction SilentlyContinue).Enabled
  $o.wshMachine = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows Script Host\Settings' -Name Enabled -ErrorAction SilentlyContinue).Enabled
  $o.crd = [bool](Get-Service chromoting -ErrorAction SilentlyContinue)
  $o.sandbox = Test-Path "$env:windir\System32\WindowsSandbox.exe"
  $o.edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
  $o.build = [Environment]::OSVersion.Version.Build
  $o.isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  $o
}

# K Guard's own identity for notifications: Windows shows "K Guard" and its shield instead of "Windows PowerShell".
# An unpackaged app registers an AppUserModelID under HKCU (no admin needed) with a display name and an icon.
$KgAppId = 'KGuard.Shield'
function Get-KgIcon {
  $dir = Join-Path $env:LOCALAPPDATA 'K Guard'
  $png = Join-Path $dir 'kguard-icon.png'
  if (Test-Path -LiteralPath $png) { return $png }
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Add-Type -AssemblyName System.Drawing
  $s = 256
  $bmp = New-Object Drawing.Bitmap $s, $s
  $g = [Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = 'AntiAlias'; $g.TextRenderingHint = 'AntiAliasGridFit'
  $f = $s / 32.0
  $pts = [Drawing.PointF[]]@(@(16, 2), @(29, 7), @(27, 19), @(16, 30), @(5, 19), @(3, 7) | ForEach-Object { New-Object Drawing.PointF ($_[0] * $f), ($_[1] * $f) })
  $g.FillPolygon((New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(255, 21, 101, 192))), $pts)
  $font = New-Object Drawing.Font 'Segoe UI', (13 * $f), ([Drawing.FontStyle]::Bold), ([Drawing.GraphicsUnit]::Pixel)
  $sf = New-Object Drawing.StringFormat; $sf.Alignment = 'Center'; $sf.LineAlignment = 'Center'
  $g.DrawString('K', $font, [Drawing.Brushes]::White, (New-Object Drawing.RectangleF (3 * $f), (2 * $f), (26 * $f), (26 * $f)), $sf)
  $g.Dispose(); $bmp.Save($png, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
  $png
}
function Register-KgAppId {
  $key = "HKCU:\Software\Classes\AppUserModelId\$KgAppId"
  $icon = Get-KgIcon
  if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
  Set-ItemProperty -Path $key -Name DisplayName -Value 'K Guard'
  Set-ItemProperty -Path $key -Name IconUri -Value $icon
  Set-ItemProperty -Path $key -Name IconBackgroundColor -Value 'FF1565C0'
  Set-ItemProperty -Path $key -Name ShowInSettings -Value 1 -Type DWord
}
function Show-Toast([string]$title, [string]$body) {
  try { Register-KgAppId; $app = $KgAppId } catch { $app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe' }
  [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
  [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
  $esc = { param($s) [Security.SecurityElement]::Escape($s) }
  $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
  $xml.LoadXml("<toast><visual><binding template='ToastGeneric'><text>$(& $esc $title)</text><text>$(& $esc $body)</text></binding></visual></toast>")
  [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($xml))
  $true
}

function Invoke-Cmd($req) {
  $a = $req.args
  switch ($req.cmd) {
    'ping' { 'pong' }
    'sig' { Get-Sig $a.path }
    'sigs' { $r = @{}; foreach ($p in $a.paths) { $r[$p] = Get-Sig $p }; $r }
    'proc' { Get-ProcInfo $a.pid }
    'tree' { Get-Tree $a.pid }
    'suspend' { $ids = if ($a.tree) { Get-Tree $a.pid } else { @($a.pid) }; $done = @(); foreach ($i in $ids) { if ([KgNative]::Suspend($i) -eq 0) { $done += $i } }; $done }
    'resume' { $ids = if ($a.pids) { $a.pids } elseif ($a.tree) { Get-Tree $a.pid } else { @($a.pid) }; $done = @(); foreach ($i in $ids) { if ([KgNative]::Resume($i) -eq 0) { $done += $i } }; $done }
    'kill' {
      $ids = if ($a.tree) { Get-Tree $a.pid } else { @($a.pid) }
      $killed = @(); foreach ($i in $ids) { try { Stop-Process -Id $i -Force -ErrorAction Stop; $killed += $i } catch { } }
      $killed
    }
    'version' { $v = (Get-Item -LiteralPath $a.path).VersionInfo; @{ product = $v.ProductVersion; file = $v.FileVersion; original = $v.OriginalFilename; internal = $v.InternalName } }
    'disableWsh' { New-Item -Path 'HKCU:\Software\Microsoft\Windows Script Host\Settings' -Force | Out-Null; Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows Script Host\Settings' -Name Enabled -Value 0 -Type DWord; $true }
    'updateSigs' { & "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -SignatureUpdate | Out-Null; $LASTEXITCODE }
    'lnk' { $s = (New-Object -ComObject WScript.Shell).CreateShortcut($a.path); @{ target = $s.TargetPath; args = $s.Arguments; workdir = $s.WorkingDirectory } }
    'runkeys' { @(Get-RunKeys) }
    'removeRunValue' { Remove-ItemProperty -Path $a.key -Name $a.name -Force; $true }
    'setRunValue' { Set-ItemProperty -Path $a.key -Name $a.name -Value $a.value; $true }
    'tasks' { @(Get-Tasks) }
    'disableTask' { $tp = $a.path; $i = $tp.LastIndexOf('\'); Disable-ScheduledTask -TaskPath $tp.Substring(0, $i + 1) -TaskName $tp.Substring($i + 1) | Out-Null; $true }
    'services' { @(Get-Services) }
    'apps' { @(Get-Apps) }
    'devices' { @(Get-Devices) }
    'posture' { Get-Posture }
    'toast' { Show-Toast $a.title $a.body }
    'netconns' { @(Get-NetTCPConnection -State Established, SynSent -ErrorAction SilentlyContinue | ForEach-Object { @{ pid = $_.OwningProcess; remote = $_.RemoteAddress; port = $_.RemotePort } }) }
    'dnscache' { @(Get-DnsClientCache -ErrorAction SilentlyContinue | ForEach-Object { @{ name = $_.Entry; data = $_.Data } }) }
    'capuse' {
      # Who used the camera / microphone (Windows' own privacy record). Times are FILETIME strings (too big for JSON numbers).
      $out = @()
      foreach ($cap in 'webcam', 'microphone') {
        $base = "HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$cap\NonPackaged"
        foreach ($k in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
          $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
          if (-not $p) { continue }
          $out += @{ cap = $cap; path = ($k.PSChildName -replace '#', '\'); start = [string]$p.LastUsedTimeStart; stop = [string]$p.LastUsedTimeStop }
        }
      }
      $out
    }
    'focus' {
      $fp = [int][KgNative]::ForegroundPid(); $fpath = $null
      if ($fp -gt 4) { try { $fpath = (Get-Process -Id $fp -ErrorAction Stop).Path } catch { } }
      @{ quns = [KgNative]::Quns(); pid = $fp; path = $fpath }
    }
    'removables' { @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' -ErrorAction SilentlyContinue | Where-Object { $_.Size } | ForEach-Object { @{ drive = $_.DeviceID; label = $_.VolumeName; size = [string]$_.Size; free = [string]$_.FreeSpace; fs = $_.FileSystem; serial = $_.VolumeSerialNumber } }) }
    'mpscan' {
      # Blocks until Defender finishes (minutes for a quick scan, hours for a full one): run it on its own worker.
      if ($a.type -eq 'custom') { Start-MpScan -ScanType CustomScan -ScanPath $a.path } elseif ($a.type -eq 'full') { Start-MpScan -ScanType FullScan } else { Start-MpScan -ScanType QuickScan }
      $true
    }
    'mpthreats' {
      $since = [datetime]::Parse($a.since).ToUniversalTime()
      $names = @{}; foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $names[[string]$t.ThreatID] = $t.ThreatName }
      @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime.ToUniversalTime() -ge $since } | ForEach-Object { @{ threat = $names[[string]$_.ThreatID]; resources = @($_.Resources | ForEach-Object { [string]$_ }); done = [bool]$_.ActionSuccess; time = $_.InitialDetectionTime.ToUniversalTime().ToString('o') } })
    }
    'mpstatus' { $s = Get-MpComputerStatus; @{ quickAge = $s.QuickScanAge; fullAge = $s.FullScanAge; quickEnd = [string]$s.QuickScanEndTime; fullEnd = [string]$s.FullScanEndTime; sigAge = $s.AntivirusSignatureAge; sigVersion = $s.AntivirusSignatureVersion; rtp = $s.RealTimeProtectionEnabled } }
    'dirattrs' { @(Get-ChildItem -LiteralPath $a.path -Force -ErrorAction SilentlyContinue | Select-Object -First 400 | ForEach-Object { @{ name = $_.Name; dir = $_.PSIsContainer; hidden = [bool]($_.Attributes -band [IO.FileAttributes]::Hidden); system = [bool]($_.Attributes -band [IO.FileAttributes]::System); size = $(if ($_.PSIsContainer) { 0 } else { $_.Length }) } }) }
    'unhide' {
      $done = @()
      foreach ($p in @($a.paths)) { try { $i = Get-Item -LiteralPath $p -Force; $i.Attributes = $i.Attributes -band (-bnot ([IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System)); $done += $p } catch { } }
      $done
    }
    'pidsByPath' { @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $a.path } | ForEach-Object { $_.Id }) }
    default { throw "unknown command $($req.cmd)" }
  }
}

while ($true) {
  $line = [Console]::In.ReadLine()
  if ($null -eq $line) { break }
  if (-not $line.Trim()) { continue }
  $id = $null
  try {
    $req = $line | ConvertFrom-Json
    $id = $req.id
    $res = Invoke-Cmd $req
    $out = @{ id = $id; ok = $true; result = $res } | ConvertTo-Json -Depth 8 -Compress
  } catch {
    $out = @{ id = $id; ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
  }
  [Console]::Out.WriteLine($out)
  [Console]::Out.Flush()
}
