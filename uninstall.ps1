# K Guard uninstaller (run elevated: through the K Guard setup window, "Uninstall K Guard.cmd" or Apps & features).
# Puts Windows' settings back as they were before K Guard (from the hardening backup), removes the tasks, the
# program, its Start menu entry, its Apps & features entry and the Defender entries K Guard added for K Downloader.
# Quarantined files stay in C:\ProgramData\K Guard\Quarantine unless -RemoveData is given.
param([switch]$KeepHardening, [switch]$RemoveData, [string]$StatusFile = '', [string]$LogFile = '')
$ErrorActionPreference = 'Continue'
$dest = Join-Path $env:ProgramFiles 'K Guard'
$data = Join-Path $env:ProgramData 'K Guard'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Error 'Run "Uninstall K Guard.cmd": it asks for administrator rights.'; exit 5 }
if ($LogFile) { try { Start-Transcript -LiteralPath $LogFile -Force | Out-Null } catch { } }
$failed = 0
function Status($n, $ok, $d) {
  if (-not $ok) { $script:failed++ }
  Write-Host ("[{0}] {1} {2}" -f $(if ($ok) { 'OK' } else { '!!' }), $n, $d)
  if ($StatusFile) { try { ([ordered]@{ step = $n; ok = [bool]$ok; detail = "$d"; time = (Get-Date).ToString('o') } | ConvertTo-Json -Compress) | Add-Content -LiteralPath $StatusFile -Encoding UTF8 } catch { } }
}
function Read-J($f) { if (Test-Path -LiteralPath $f) { try { return Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json } catch { } }; $null }

# ---------- stop ----------
foreach ($t in 'Update', 'Agent', 'System') { schtasks /End /TN "K Guard\$t" 2>$null | Out-Null; schtasks /Delete /TN "K Guard\$t" /F 2>$null | Out-Null }
schtasks /Delete /TN 'K Guard' /F 2>$null | Out-Null  # the empty task folder
Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.ExecutablePath -like "$dest\*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like "*$dest\engine\ps\*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Milliseconds 800
Status 'stop' $true ''

# ---------- Windows settings ----------
if (-not $KeepHardening -and (Test-Path (Join-Path $data 'backup\settings-latest.json'))) {
  $inst = Read-J (Join-Path $data 'install.json')
  # ($args is an automatic variable; an empty -ProtectFolders value would be dropped and break harden.ps1's parameters.)
  $hArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $dest 'engine\ps\harden.ps1'), '-Mode', 'Restore')
  if ($inst) {
    if ($inst.userHome) { $hArgs += '-UserHome', $inst.userHome }
    if ($inst.localAppData) { $hArgs += '-LocalAppData', $inst.localAppData }
    $pf = (@($inst.protectFolders) | Where-Object { $_ }) -join '|'
    if ($pf) { $hArgs += '-ProtectFolders', $pf }
  }
  & powershell.exe @hArgs | Out-Null
  if ($LASTEXITCODE -eq 0) {
    # A later install must take a fresh baseline, so retire this one.
    Move-Item (Join-Path $data 'backup\settings-latest.json') (Join-Path $data ("backup\settings-restored-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))) -Force -ErrorAction SilentlyContinue
    Status 'restore' $true 'Windows settings restored from the backup'
  } else { Status 'restore' $false "some settings could not be restored (harden.ps1 exit $LASTEXITCODE): $data\harden-restore.json" }
} else { Status 'restore' $true 'kept' }
# Defender entries K Guard added for K Downloader (checksum-verified install and installers).
$kf = Read-J (Join-Path $data 'kfamily-install.json')
if ($kf) {
  foreach ($x in @($kf.asr | Where-Object { $_ })) { try { Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $x -ErrorAction Stop } catch { } }
  foreach ($x in @($kf.cfa | Where-Object { $_ })) { try { Remove-MpPreference -ControlledFolderAccessAllowedApplications $x -ErrorAction Stop } catch { } }
}
foreach ($x in @(Read-J (Join-Path $data 'kfamily-trusted.json') | ForEach-Object { $_ } | Where-Object { $_ -and $_.file })) { try { Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $x.file -ErrorAction Stop } catch { } }

# ---------- files ----------
# Ransomware decoys (after the restore above, so Controlled Folder Access no longer blocks this if it was off before).
foreach ($f in @(Read-J (Join-Path $data 'canaries.json') | ForEach-Object { $_ } | Where-Object { $_ })) { if ($f -match 'K Guard - do not touch') { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue } }
foreach ($d in (Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)) { $s = Join-Path $d.Root '.kguard-staging'; if (Test-Path -LiteralPath $s) { Remove-Item -LiteralPath $s -Recurse -Force -ErrorAction SilentlyContinue } }
Remove-Item (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\K Guard.lnk') -Force -ErrorAction SilentlyContinue
Remove-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\K Guard' -Recurse -Force -ErrorAction SilentlyContinue
# Explorer's "افحص بـ K Guard": for all users (HKLM), and the per-user copies older versions wrote (loaded profiles).
foreach ($cls in @('*', 'Directory', 'Drive')) {
  try { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree("SOFTWARE\Classes\$cls\shell\KGuardScan", $false) } catch { }
  foreach ($sid in [Microsoft.Win32.Registry]::Users.GetSubKeyNames()) {
    try { [Microsoft.Win32.Registry]::Users.DeleteSubKeyTree("$sid\Software\Classes\$cls\shell\KGuardScan", $false) } catch { }
  }
}
Remove-Item (Join-Path $data 'profile-applied.txt') -Force -ErrorAction SilentlyContinue
Set-Location $env:SystemRoot
Remove-Item $dest -Recurse -Force -ErrorAction SilentlyContinue
if ($RemoveData) { Remove-Item $data -Recurse -Force -ErrorAction SilentlyContinue }
Status 'remove' (-not (Test-Path -LiteralPath (Join-Path $dest 'engine'))) $dest
Status 'finish' $true ''
Write-Host 'K Guard removed.'
if ($LogFile) { try { Stop-Transcript | Out-Null } catch { } }
exit ([int]($failed -gt 0))
