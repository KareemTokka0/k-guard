# K Guard hardening (run elevated). Turns on Windows' strongest built-in protections and records what was there
# before, so everything can be put back with -Mode Restore.
#   -Mode Plan     : show what would change (no admin needed, changes nothing)
#   -Mode Apply    : back up current settings, then apply the K Guard profile
#   -Mode Restore  : put back the settings from the last backup
#   -Mode Status   : print the current state as JSON
# -UserHome / -LocalAppData point at the protected user's folders (elevation may run under another account).
param(
  [ValidateSet('Plan', 'Apply', 'Restore', 'Status')][string]$Mode = 'Plan',
  [string]$UserHome = $env:USERPROFILE,
  [string]$LocalAppData = $env:LOCALAPPDATA,
  [string[]]$ProtectFolders = @(),
  [string]$Report = ''
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$KG = Join-Path $env:ProgramData 'K Guard'
$log = New-Object System.Collections.ArrayList
function Step($what, $status, $detail) { [void]$log.Add([ordered]@{ step = $what; status = $status; detail = "$detail" }) }

# ---------- the profile ----------
# Attack Surface Reduction rules (Microsoft Learn, ASR rules reference). 1 = block, 2 = audit.
$ASR = [ordered]@{
  '56a863a9-875e-4185-98a7-b882c64b5ce5' = 1  # vulnerable signed drivers
  '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = 1  # Adobe Reader child processes
  'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 1  # Office child processes
  '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 1  # credential stealing from LSASS
  'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 1  # executable content from email and webmail
  '01443614-cd74-433a-b99e-2ecdc07bfc25' = 1  # executables unless prevalence, age or trusted list
  '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 1  # potentially obfuscated scripts
  'd3e037e1-3eb8-44c8-a917-57927947596d' = 1  # JS/VBScript launching downloaded executables
  '3b576869-a4ec-4529-8536-b80a7769e899' = 1  # Office creating executable content
  '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 1  # Office injecting into other processes
  '26190899-1602-49e8-8b27-eb1d0a1ce869' = 1  # Office communication apps child processes
  'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 1  # persistence through WMI event subscription
  'd1e49aac-8f56-4280-b9ba-993a6d77406c' = 2  # process creation from PsExec and WMI (audit: dev tools use WMI)
  '33ddedf1-c6e0-47cb-833e-de6133960387' = 1  # rebooting into Safe Mode
  'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 1  # untrusted unsigned processes from USB
  'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb' = 1  # copied or impersonated system tools
  '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 1  # Win32 API calls from Office macros
  'c1db55ab-c21a-4637-bb3f-a12568109d35' = 1  # advanced ransomware protection
}
# Programs K Guard's family needs that the prevalence rule would block (unsigned, updated often).
$asrExclusions = @(
  (Join-Path $LocalAppData 'Programs\K Downloader\'),
  (Join-Path $LocalAppData 'K Downloader\'),
  (Join-Path $LocalAppData 'Claude-Data\')
) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) }  # the folder itself must exist (Split-Path of 'x\' returns the grandparent)
# Apps allowed to write into protected folders (signed, well-known ones are allowed by Windows automatically).
$cfaApps = @(
  (Join-Path $LocalAppData 'Programs\K Downloader\K Downloader.exe')
) + @(Get-ChildItem -Path (Join-Path $LocalAppData 'Programs\K Downloader\resources\payload\bin'), (Join-Path $LocalAppData 'K Downloader\bin') -Filter *.exe -Recurse -ErrorAction SilentlyContinue | ForEach-Object FullName) +
  @(Get-ChildItem -Path (Join-Path $LocalAppData 'Claude-Data') -Filter claude.exe -Recurse -ErrorAction SilentlyContinue | ForEach-Object FullName) +
  # K Guard's own engine (Program Files, admin-only): it must be able to quarantine a file out of a protected folder.
  @((Join-Path $env:ProgramFiles 'K Guard\bin\node.exe')) +
  # Developer tools used to work inside the protected folders (Git, Node). They are interpreters, so the system
  # service never trusts them automatically; they are allowed here by exact install path (admin-only folders) only.
  @('Git\cmd\git.exe', 'Git\mingw64\bin\git.exe', 'Git\bin\bash.exe', 'Git\bin\sh.exe', 'Git\usr\bin\bash.exe', 'Git\usr\bin\sh.exe',
    'Git\usr\bin\cp.exe', 'Git\usr\bin\mv.exe', 'Git\usr\bin\rm.exe', 'Git\usr\bin\mkdir.exe', 'Git\usr\bin\touch.exe', 'Git\usr\bin\tee.exe',
    'Git\usr\bin\sed.exe', 'Git\usr\bin\cat.exe', 'Git\usr\bin\ln.exe', 'Git\usr\bin\tar.exe', 'Git\usr\bin\unzip.exe', 'Git\usr\bin\gzip.exe',
    'Git\usr\bin\patch.exe', 'Git\usr\bin\rmdir.exe', 'Git\usr\bin\chmod.exe', 'Git\usr\bin\dos2unix.exe', 'Git\mingw64\libexec\git-core\git.exe',
    'nodejs\node.exe' | ForEach-Object { Join-Path $env:ProgramFiles $_ }) |
  Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
# Folders arrive as one '|'-separated string when the script is started with -File.
$protect = @($ProtectFolders | ForEach-Object { $_ -split '\|' } | Where-Object { $_ -and (Test-Path $_) })

$prefs = [ordered]@{
  MAPSReporting = 2; SubmitSamplesConsent = 1; CloudBlockLevel = 2; CloudExtendedTimeout = 50; PUAProtection = 1
  EnableNetworkProtection = 1; EnableControlledFolderAccess = 1; SignatureUpdateInterval = 4
  DisableRealtimeMonitoring = $false; DisableBehaviorMonitoring = $false; DisableIOAVProtection = $false
  DisableScriptScanning = $false; DisableArchiveScanning = $false; DisableBlockAtFirstSeen = $false
  DisableRemovableDriveScanning = $false; DisableEmailScanning = $false; EnableFileHashComputation = $true
}

# Browser files that hold passwords, cookies' keys and cards. Reads are audited (event 4663) so the K Guard
# system service sees any non-browser program touching them.
function Get-CredentialFiles {
  $roots = @('Google\Chrome\User Data', 'Microsoft\Edge\User Data', 'BraveSoftware\Brave-Browser\User Data') | ForEach-Object { Join-Path $LocalAppData $_ } | Where-Object { Test-Path $_ }
  foreach ($r in $roots) {
    Join-Path $r 'Local State'
    Get-ChildItem $r -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Default|Profile \d+)$' } | ForEach-Object {
      Join-Path $_.FullName 'Login Data'; Join-Path $_.FullName 'Web Data'; Join-Path $_.FullName 'Login Data For Account'
    }
  }
}

# DNS filter: Quad9 (free, non-profit) refuses to resolve known malware, phishing and stealer-C2 domains, for
# every program on the PC, not only the browser. Windows 11 upgrades it to encrypted DNS-over-HTTPS by itself.
$Quad9 = @{ v4 = @('9.9.9.9', '149.112.112.112'); v6 = @('2620:fe::fe', '2620:fe::9'); doh = 'https://dns.quad9.net/dns-query' }
# Network adapters in use: up, physical or Wi-Fi, with a default gateway (VPN and virtual adapters are left alone).
function Get-KgDnsInterfaces {
  $gw = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object InterfaceIndex)
  @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $gw -contains $_.ifIndex } | ForEach-Object {
    [pscustomobject]@{ InterfaceAlias = $_.Name; InterfaceIndex = $_.ifIndex; InterfaceGuid = $_.InterfaceGuid } })
}
function Get-State {
  $s = [ordered]@{}
  $p = Get-MpPreference
  $s.prefs = [ordered]@{}; foreach ($k in $prefs.Keys) { $s.prefs[$k] = $p.$k }
  $s.asrIds = @($p.AttackSurfaceReductionRules_Ids); $s.asrActions = @($p.AttackSurfaceReductionRules_Actions | ForEach-Object { [int]$_ })
  $s.asrExclusions = @($p.AttackSurfaceReductionOnlyExclusions)
  $s.cfaFolders = @($p.ControlledFolderAccessProtectedFolders); $s.cfaApps = @($p.ControlledFolderAccessAllowedApplications)
  $s.exclusionPath = @($p.ExclusionPath); $s.exclusionProcess = @($p.ExclusionProcess); $s.exclusionExtension = @($p.ExclusionExtension)
  $s.wshMachine = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows Script Host\Settings' -Name Enabled -ErrorAction SilentlyContinue).Enabled
  $s.firewall = @(Get-NetFirewallProfile | ForEach-Object { @{ name = $_.Name; enabled = [string]$_.Enabled } })
  $s.dns = @(Get-KgDnsInterfaces | ForEach-Object {
    $ifc = $_
    $reg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($ifc.InterfaceGuid)" -ErrorAction SilentlyContinue
    [ordered]@{ alias = $ifc.InterfaceAlias; index = $ifc.InterfaceIndex; static = [bool]($reg -and $reg.NameServer)
      v4 = @((Get-DnsClientServerAddress -InterfaceIndex $ifc.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
      v6 = @((Get-DnsClientServerAddress -InterfaceIndex $ifc.InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses) }
  })
  $s.auditFileSystem = ((auditpol /get /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}" /r | ConvertFrom-Csv) | Select-Object -First 1).'Inclusion Setting'
  $s
}

if ($Mode -eq 'Plan') {
  $plan = [ordered]@{ isAdmin = $isAdmin; asr = $ASR; asrExclusions = $asrExclusions; cfaApps = $cfaApps; protectFolders = $protect; prefs = $prefs; credentialFiles = @(Get-CredentialFiles | Where-Object { Test-Path -LiteralPath $_ }) }
  $plan | ConvertTo-Json -Depth 5
  exit 0
}
if (-not $isAdmin) { Write-Error 'K Guard hardening needs to run as administrator.'; exit 5 }
New-Item -ItemType Directory -Force -Path $KG, (Join-Path $KG 'backup') | Out-Null

if ($Mode -eq 'Status') { Get-State | ConvertTo-Json -Depth 5; exit 0 }

if ($Mode -eq 'Apply') {
  $backup = Join-Path $KG ("backup\settings-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
  Get-State | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $backup -Encoding UTF8
  # settings-latest.json is the pre-K Guard baseline used by Restore and by the system service's exclusion check.
  # Re-applying (re-install, or the system service putting weakened protections back) must not overwrite it.
  $baseline = Join-Path $KG 'backup\settings-latest.json'
  if (-not (Test-Path -LiteralPath $baseline)) { Copy-Item $backup $baseline -Force }
  Step 'backup' 'ok' $backup

  # Only write what differs: Tamper Protection logs event 5013 for every write to a protected setting, even when
  # the value is already right, and the system service would show each one as a "tamper" warning.
  $curPrefs = Get-MpPreference
  foreach ($k in $prefs.Keys) {
    $now = $curPrefs.$k
    if ($null -ne $now -and "$now" -eq "$($prefs[$k])") { Step "defender:$k" 'ok' "$($prefs[$k]) (already)"; continue }
    try { $arg = @{ $k = $prefs[$k] }; Set-MpPreference @arg; Step "defender:$k" 'ok' $prefs[$k] } catch { Step "defender:$k" 'failed' $_.Exception.Message }
  }
  try {
    Set-MpPreference -AttackSurfaceReductionRules_Ids ([string[]]$ASR.Keys) -AttackSurfaceReductionRules_Actions ([string[]]($ASR.Values | ForEach-Object { if ($_ -eq 1) { 'Enabled' } else { 'AuditMode' } }))
    Step 'asr' 'ok' "$($ASR.Count) rules"
  } catch { Step 'asr' 'failed' $_.Exception.Message }
  foreach ($e in $asrExclusions) { try { Add-MpPreference -AttackSurfaceReductionOnlyExclusions $e; Step 'asr-exclusion' 'ok' $e } catch { Step 'asr-exclusion' 'failed' "$e $($_.Exception.Message)" } }
  foreach ($f in $protect) { try { Add-MpPreference -ControlledFolderAccessProtectedFolders $f; Step 'cfa-folder' 'ok' $f } catch { Step 'cfa-folder' 'failed' "$f $($_.Exception.Message)" } }
  foreach ($a in $cfaApps) { try { Add-MpPreference -ControlledFolderAccessAllowedApplications $a; Step 'cfa-app' 'ok' $a } catch { Step 'cfa-app' 'failed' "$a $($_.Exception.Message)" } }

  # Windows Script Host off for the whole machine: .vbs/.vbe/.js no longer run on a double-click or from Run keys.
  try { New-Item 'HKLM:\Software\Microsoft\Windows Script Host\Settings' -Force | Out-Null; Set-ItemProperty 'HKLM:\Software\Microsoft\Windows Script Host\Settings' -Name Enabled -Value 0 -Type DWord; Step 'wsh' 'ok' 'disabled' } catch { Step 'wsh' 'failed' $_.Exception.Message }
  try { Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True; Step 'firewall' 'ok' 'all profiles on' } catch { Step 'firewall' 'failed' $_.Exception.Message }
  # DNS filter (Quad9, encrypted when Windows can). Falls back to plain DNS rather than cutting the internet.
  foreach ($srv in $Quad9.v4 + $Quad9.v6) {
    try {
      if (Get-DnsClientDohServerAddress -ServerAddress $srv -ErrorAction SilentlyContinue) { Set-DnsClientDohServerAddress -ServerAddress $srv -DohTemplate $Quad9.doh -AllowFallbackToUdp $true -AutoUpgrade $true -ErrorAction Stop | Out-Null }
      else { Add-DnsClientDohServerAddress -ServerAddress $srv -DohTemplate $Quad9.doh -AllowFallbackToUdp $true -AutoUpgrade $true -ErrorAction Stop | Out-Null }
    } catch { Step 'dns-doh' 'skipped' "$srv $($_.Exception.Message)" }
  }
  foreach ($ifc in (Get-KgDnsInterfaces)) {
    try {
      Set-DnsClientServerAddress -InterfaceIndex $ifc.InterfaceIndex -ServerAddresses ($Quad9.v4 + $Quad9.v6) -ErrorAction Stop
      Step 'dns' 'ok' "$($ifc.InterfaceAlias): Quad9"
    } catch { Step 'dns' 'failed' "$($ifc.InterfaceAlias) $($_.Exception.Message)" }
  }
  Clear-DnsClientCache -ErrorAction SilentlyContinue

  # Windows Sandbox (Pro/Enterprise) for "try it in Sandbox". Needs CPU virtualisation; takes effect after a restart.
  # A failure here is reported as 'skipped', never as a failed hardening step.
  try {
    $f = Get-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -ErrorAction Stop
    if ($f.State -eq 'Enabled') { Step 'sandbox' 'ok' 'already enabled' }
    else { $r = Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All -NoRestart -ErrorAction Stop; Step 'sandbox' 'ok' ("enabled, restart needed: " + $r.RestartNeeded) }
  } catch { Step 'sandbox' 'skipped' $_.Exception.Message }

  # Credential-file auditing for the system service.
  try { auditpol /set /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null; if ($LASTEXITCODE -ne 0) { throw "auditpol exit $LASTEXITCODE" }; Step 'audit-filesystem' 'ok' 'success auditing on' } catch { Step 'audit-filesystem' 'failed' $_.Exception.Message }
  foreach ($f in (Get-CredentialFiles)) {
    if (-not (Test-Path -LiteralPath $f)) { continue }
    try {
      $acl = Get-Acl -LiteralPath $f -Audit
      $rule = New-Object Security.AccessControl.FileSystemAuditRule((New-Object Security.Principal.SecurityIdentifier('S-1-1-0')), 'ReadData', 'None', 'None', 'Success')
      $acl.AddAuditRule($rule); Set-Acl -LiteralPath $f -AclObject $acl
      Step 'audit-file' 'ok' $f
    } catch { Step 'audit-file' 'failed' "$f $($_.Exception.Message)" }
  }
  Set-Content -LiteralPath (Join-Path $KG 'profile-applied.txt') -Value (Get-Date).ToString('o')
}

if ($Mode -eq 'Restore') {
  $file = Join-Path $KG 'backup\settings-latest.json'
  if (-not (Test-Path $file)) { Write-Error 'No backup found.'; exit 3 }
  $b = Get-Content $file -Raw | ConvertFrom-Json
  foreach ($k in $prefs.Keys) { $v = $b.prefs.$k; if ($null -ne $v) { try { $arg = @{ $k = $v }; Set-MpPreference @arg; Step "restore:$k" 'ok' $v } catch { Step "restore:$k" 'failed' $_.Exception.Message } } }
  try {
    $cur = Get-MpPreference
    if ($cur.AttackSurfaceReductionRules_Ids) { Remove-MpPreference -AttackSurfaceReductionRules_Ids $cur.AttackSurfaceReductionRules_Ids }
    $ids = @($b.asrIds | Where-Object { $_ }); if ($ids.Count) { Set-MpPreference -AttackSurfaceReductionRules_Ids $ids -AttackSurfaceReductionRules_Actions @($b.asrActions) }
    Step 'restore:asr' 'ok' "$($ids.Count) rules"
  } catch { Step 'restore:asr' 'failed' $_.Exception.Message }
  foreach ($e in $asrExclusions) { if (@($b.asrExclusions) -notcontains $e) { try { Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $e } catch { } } }
  foreach ($f in $protect) { if (@($b.cfaFolders) -notcontains $f) { try { Remove-MpPreference -ControlledFolderAccessProtectedFolders $f } catch { } } }
  # DNS back to what it was: the router's (DHCP) or the servers that were set by hand.
  foreach ($d in @($b.dns)) {
    if (-not $d) { continue }
    try {
      if ($d.static) { Set-DnsClientServerAddress -InterfaceIndex $d.index -ServerAddresses (@($d.v4) + @($d.v6) | Where-Object { $_ }) -ErrorAction Stop }
      else { Set-DnsClientServerAddress -InterfaceIndex $d.index -ResetServerAddresses -ErrorAction Stop }
      Step 'restore:dns' 'ok' $d.alias
    } catch { Step 'restore:dns' 'failed' "$($d.alias) $($_.Exception.Message)" }
  }
  if ($b -and -not $b.dns) {
    # Backup taken before K Guard managed DNS: undo only our own Quad9 setting.
    foreach ($ifc in (Get-KgDnsInterfaces)) { $cur = @((Get-DnsClientServerAddress -InterfaceIndex $ifc.InterfaceIndex -AddressFamily IPv4).ServerAddresses); if ($cur -contains '9.9.9.9') { Set-DnsClientServerAddress -InterfaceIndex $ifc.InterfaceIndex -ResetServerAddresses; Step 'restore:dns' 'ok' "$($ifc.InterfaceAlias) reset to router" } }
  }
  if ($null -eq $b.wshMachine) { Remove-ItemProperty 'HKLM:\Software\Microsoft\Windows Script Host\Settings' -Name Enabled -ErrorAction SilentlyContinue } else { Set-ItemProperty 'HKLM:\Software\Microsoft\Windows Script Host\Settings' -Name Enabled -Value $b.wshMachine }
  Step 'restore' 'ok' $file
}

$out = [ordered]@{ mode = $Mode; time = (Get-Date).ToString('o'); steps = $log; state = (Get-State) }
$json = $out | ConvertTo-Json -Depth 6
if ($Report) { Set-Content -LiteralPath $Report -Value $json -Encoding UTF8 }
Set-Content -LiteralPath (Join-Path $KG "harden-$($Mode.ToLower()).json") -Value $json -Encoding UTF8
$json
$failed = @($log | Where-Object { $_.status -eq 'failed' }).Count
exit ([int]($failed -gt 0))
