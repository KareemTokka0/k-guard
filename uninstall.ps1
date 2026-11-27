# K Guard uninstaller (run elevated through "Uninstall K Guard.cmd").
# Puts Windows' settings back as they were before K Guard (from the hardening backup), removes the tasks,
# the program and its Start menu entry. Quarantined files stay in C:\ProgramData\K Guard\Quarantine unless
# -RemoveData is given.
param([switch]$KeepHardening, [switch]$RemoveData)
$ErrorActionPreference = 'Continue'
$dest = Join-Path $env:ProgramFiles 'K Guard'
$data = Join-Path $env:ProgramData 'K Guard'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Error 'Run "Uninstall K Guard.cmd": it asks for administrator rights.'; exit 5 }

foreach ($t in 'Agent', 'System') { schtasks /End /TN "K Guard\$t" 2>$null | Out-Null; schtasks /Delete /TN "K Guard\$t" /F 2>$null | Out-Null }
Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.ExecutablePath -like "$dest\*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Milliseconds 800

if (-not $KeepHardening -and (Test-Path (Join-Path $data 'backup\settings-latest.json'))) {
  $inst = Get-Content (Join-Path $data 'install.json') -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json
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
    Write-Host 'Windows settings restored from the backup.'
  } else { Write-Host "Some settings could not be restored (harden.ps1 exit $LASTEXITCODE). Details: $data\harden-restore.json" }
}
Remove-Item (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\K Guard.lnk') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $data 'profile-applied.txt') -Force -ErrorAction SilentlyContinue
Remove-Item $dest -Recurse -Force -ErrorAction SilentlyContinue
if ($RemoveData) { Remove-Item $data -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host 'K Guard removed.'
