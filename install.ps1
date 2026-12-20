# K Guard installer. Run through "Install K Guard.cmd" (it asks Windows for administrator rights once).
#  1. copies K Guard to C:\Program Files\K Guard (only administrators can change it there)
#  2. creates C:\ProgramData\K Guard (system service data, readable by users, writable by admins and SYSTEM)
#  3. applies the hardening profile (engine\ps\harden.ps1 -Mode Apply), with a backup of the old settings
#  4. registers two scheduled tasks: "K Guard\System" (SYSTEM, at start-up) and "K Guard\Agent" (every user, at sign-in)
#  5. starts both and runs a self-test, then shows the result
param(
  [string]$UserHome = $env:USERPROFILE,
  [string]$LocalAppData = $env:LOCALAPPDATA,
  [string]$UserName = $env:USERNAME,
  [string]$ProtectFolders = '',
  [switch]$NoHarden,
  [string]$LogFile = '',
  # Progress for the setup window (setup\setup.ps1): one JSON line per step.
  [string]$StatusFile = '',
  # Inno Setup registers K Guard in Apps & features itself.
  [switch]$NoUninstallEntry
)
$ErrorActionPreference = 'Stop'
$src = $PSScriptRoot
$dest = Join-Path $env:ProgramFiles 'K Guard'
$data = Join-Path $env:ProgramData 'K Guard'
$report = [ordered]@{ time = (Get-Date).ToString('o'); steps = New-Object System.Collections.ArrayList; selfTest = [ordered]@{} }
function Write-Status($n, $ok, $d) {
  if (-not $StatusFile) { return }
  try { ([ordered]@{ step = $n; ok = [bool]$ok; detail = "$d"; time = (Get-Date).ToString('o') } | ConvertTo-Json -Compress) | Add-Content -LiteralPath $StatusFile -Encoding UTF8 } catch { }
}
function Step($n, $ok, $d) {
  [void]$report.steps.Add([ordered]@{ step = $n; ok = [bool]$ok; detail = "$d" }); Write-Host ("[{0}] {1} {2}" -f $(if ($ok) { 'OK' } else { '!!' }), $n, $d)
  Write-Status $n $ok $d
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  # Started by the user: remember this user's folders, then run again as administrator (Windows asks once).
  $log = Join-Path $env:TEMP 'kguard-install.log'
  Remove-Item $log -ErrorAction SilentlyContinue
  $q = { param($s) '"' + ($s -replace '"', '\"') + '"' }
  $argLine = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (& $q $PSCommandPath),
    '-UserHome', (& $q $UserHome), '-LocalAppData', (& $q $LocalAppData), '-UserName', (& $q $UserName), '-LogFile', (& $q $log)) -join ' '
  if ($ProtectFolders) { $argLine += ' -ProtectFolders ' + (& $q $ProtectFolders) }
  if ($NoHarden) { $argLine += ' -NoHarden' }
  Write-Host 'Installing K Guard. Windows will ask for permission...'
  try { $p = Start-Process powershell.exe -Verb RunAs -ArgumentList $argLine -Wait -PassThru -ErrorAction Stop } catch { Write-Host 'Permission was not given. Nothing was changed.'; exit 99 }
  if (Test-Path $log) { Get-Content $log }
  exit $p.ExitCode
}
if ($LogFile) { Start-Transcript -LiteralPath $LogFile -Force | Out-Null }

# ---------- source check (before anything is stopped or copied) ----------
# robocopy /MIR makes Program Files match the source, so a missing source file would delete the installed one and
# leave K Guard dead. Refuse to start unless the engine and its signed runtime are all there.
$srcNode = Join-Path $src 'bin\node.exe'
$need = @($srcNode, (Join-Path $src 'engine\agent.js'), (Join-Path $src 'engine\system.js'), (Join-Path $src 'engine\ps\worker.ps1'), (Join-Path $src 'ui\index.html'))
$missing = @($need | Where-Object { -not (Test-Path -LiteralPath $_) })
$nodeSig = if (Test-Path -LiteralPath $srcNode) { Get-AuthenticodeSignature -LiteralPath $srcNode } else { $null }
if ($missing.Count -or -not $nodeSig -or $nodeSig.Status -ne 'Valid' -or $nodeSig.SignerCertificate.Subject -notmatch 'OpenJS Foundation') {
  Write-Host "[!!] source K Guard folder is incomplete or bin\node.exe is not the signed Node.js: $($missing -join ', ') $($nodeSig.Status)"
  Write-Host 'Nothing was changed. The installed K Guard keeps running.'
  if ($LogFile) { Stop-Transcript | Out-Null }
  exit 1
}

Write-Status 'start' $true $src
# ---------- stop a running copy ----------
# (Windows PowerShell 5.1 turns a native command's redirected stderr into a terminating error under 'Stop', and
# schtasks writes to stderr when the task does not exist yet, so run it with 'Continue'.)
# Disable first: the System task restarts on failure, so a killed service came straight back up running the OLD files
# before the copy below (seen 28 Nov: 0.4.0 installed, service still 0.3.0). Registration later re-enables both.
& { $ErrorActionPreference = 'Continue'; foreach ($t in 'Agent', 'System') { schtasks /Change /TN "K Guard\$t" /DISABLE 2>$null | Out-Null; schtasks /End /TN "K Guard\$t" 2>$null | Out-Null } }
Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.ExecutablePath -like "$dest\*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
# Tray icons and PowerShell workers of the old agent (they close by themselves, but not always at once).
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like "*$dest\engine\ps\*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Milliseconds 800

# ---------- 1. files ----------
try {
  New-Item -ItemType Directory -Force -Path $dest | Out-Null
  foreach ($d in 'bin', 'engine', 'ui', 'setup') { if (-not (Test-Path -LiteralPath (Join-Path $src $d))) { continue }; robocopy (Join-Path $src $d) (Join-Path $dest $d) /MIR /NFL /NDL /NJH /NJS /NP | Out-Null; if ($LASTEXITCODE -ge 8) { throw "robocopy $d failed ($LASTEXITCODE)" } }
  foreach ($f in 'install.ps1', 'uninstall.ps1', 'CLAUDE.md') { if (Test-Path (Join-Path $src $f)) { Copy-Item (Join-Path $src $f) $dest -Force } }
  # Program Files inherits admin-only write; make sure nothing below grants users more.
  icacls $dest /reset /T /Q | Out-Null
  Step 'files' $true $dest
} catch { Step 'files' $false $_.Exception.Message; throw }

# ---------- 2. data folder ----------
try {
  New-Item -ItemType Directory -Force -Path $data, (Join-Path $data 'Quarantine'), (Join-Path $data 'backup') | Out-Null
  icacls $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /Q | Out-Null
  # Quarantine: users may not even read it.
  icacls (Join-Path $data 'Quarantine') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
  # Request channel to the system service (engine\lib\requests.js): users may drop a request file in "requests" (they
  # cannot list or read anyone else's), and read the answers in "responses". The service only ever carries out
  # actions that strengthen protection; anything that weakens it still needs Windows' administrator prompt.
  $rq = Join-Path $data 'requests'; $rs = Join-Path $data 'responses'
  New-Item -ItemType Directory -Force -Path $rq, $rs | Out-Null
  icacls $rq /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(WD)' '*S-1-3-0:(OI)(IO)(R,W,D)' /Q | Out-Null
  icacls $rs /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /Q | Out-Null
  # An update keeps exactly the folders the user has now: one they took out of protection stays out. Only a first
  # install starts with D:\P R O.
  if (-not $ProtectFolders) {
    $old = @('D:\P R O'); $oldFile = Join-Path $data 'install.json'
    if (Test-Path -LiteralPath $oldFile) { try { $old = @((Get-Content -LiteralPath $oldFile -Raw -Encoding UTF8 | ConvertFrom-Json).protectFolders | ForEach-Object { $_ } | Where-Object { $_ -and (Test-Path -LiteralPath $_) }) } catch { } }
    $ProtectFolders = ($old | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -Unique) -join '|'
  }
  $inst = [ordered]@{ version = (Get-Content (Join-Path $dest 'engine\lib\core.js') -Raw | Select-String "VERSION = '([^']+)'").Matches[0].Groups[1].Value; installed = (Get-Date).ToString('o'); userName = $UserName; userHome = $UserHome; localAppData = $LocalAppData; protectFolders = @($ProtectFolders -split '\|' | Where-Object { $_ }) }
  $inst | ConvertTo-Json | Set-Content (Join-Path $data 'install.json') -Encoding UTF8
  Step 'data' $true $data
} catch { Step 'data' $false $_.Exception.Message }

# ---------- 3. hardening ----------
if (-not $NoHarden) {
  $hr = Join-Path $data 'harden-install.json'
  # An empty string is dropped when passed to a native program, so -ProtectFolders is only added when it has a value
  # (otherwise harden.ps1 fails with "Missing an argument for parameter 'ProtectFolders'").
  $hArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $dest 'engine\ps\harden.ps1'), '-Mode', 'Apply', '-UserHome', $UserHome, '-LocalAppData', $LocalAppData, '-Report', $hr)
  if ($ProtectFolders) { $hArgs += '-ProtectFolders', $ProtectFolders }
  Remove-Item $hr -Force -ErrorAction SilentlyContinue
  & powershell.exe @hArgs | Out-Null
  try {
    $h = Get-Content $hr -Raw -ErrorAction Stop | ConvertFrom-Json
    $failed = @($h.steps | Where-Object { $_.status -eq 'failed' })
    Step 'hardening' ($failed.Count -eq 0) ("{0} steps, {1} failed {2}" -f @($h.steps).Count, $failed.Count, (($failed | ForEach-Object { $_.step + ': ' + $_.detail }) -join '; '))
  } catch { Step 'hardening' $false "harden.ps1 wrote no report (exit $LASTEXITCODE)" }
}

# ---------- 4. scheduled tasks ----------
$node = Join-Path $dest 'bin\node.exe'
function Register-KgTask($name, $xml) {
  $file = Join-Path $env:TEMP "kguard-$name.xml"
  [IO.File]::WriteAllText($file, $xml, [Text.Encoding]::Unicode)
  schtasks /Create /TN "K Guard\$name" /XML $file /F | Out-Null
  $ok = $LASTEXITCODE -eq 0
  Remove-Item $file -Force
  Step "task:$name" $ok ''
}
$esc = { param($s) [Security.SecurityElement]::Escape($s) }
$common = @"
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure><Interval>PT1M</Interval><Count>255</Count></RestartOnFailure>
    <StartWhenAvailable>true</StartWhenAvailable>
    <Enabled>true</Enabled>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <AllowHardTerminate>true</AllowHardTerminate>
"@
Register-KgTask 'System' @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>K Guard system service: credential guard, protection keeper, watchdog.</Description><Author>K Guard</Author></RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
    <!-- Every 5 minutes: if the service ever stopped, this starts it again (IgnoreNew keeps a single copy). -->
    <TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled><Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition></TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>$common
    <Priority>4</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>$(& $esc $node)</Command><Arguments>"$(& $esc (Join-Path $dest 'engine\system.js'))"</Arguments><WorkingDirectory>$(& $esc $dest)</WorkingDirectory></Exec></Actions>
</Task>
"@
# The agent runs in each user's session without a console window: conhost --headless hosts node invisibly.
# (K Guard's own process rule allows this one command line: it points into Program Files\K Guard.)
Register-KgTask 'Agent' @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>K Guard agent: process, download, start-up and file guards, alerts and dashboard.</Description><Author>K Guard</Author></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition></LogonTrigger>
  </Triggers>
  <Principals><Principal id="Author"><GroupId>S-1-5-32-545</GroupId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>$common
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>%SystemRoot%\System32\conhost.exe</Command><Arguments>--headless "$(& $esc $node)" "$(& $esc (Join-Path $dest 'engine\agent.js'))"</Arguments><WorkingDirectory>$(& $esc $dest)</WorkingDirectory></Exec></Actions>
</Task>
"@

# Start menu shortcut that opens the dashboard.
try {
  $lnk = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\K Guard.lnk'
  $s = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
  $s.TargetPath = Join-Path $env:SystemRoot 'System32\conhost.exe'
  $s.Arguments = "--headless `"$node`" `"$(Join-Path $dest 'engine\agent.js')`" --open"
  $s.WorkingDirectory = $dest; $s.Description = 'K Guard'
  $ico = Join-Path $dest 'ui\kguard.ico'
  $s.IconLocation = if (Test-Path -LiteralPath $ico) { "$ico,0" } else { Join-Path $env:SystemRoot 'System32\shell32.dll,77' }
  $s.Save()
  Step 'shortcut' $true $lnk
} catch { Step 'shortcut' $false $_.Exception.Message }

# Explorer's right-click "افحص بـ K Guard" for files, folders and drives, for every user. HKLM is admin-only, so a
# user-level program cannot point it elsewhere. conhost --headless: no console window. On Windows 11 it is under
# "Show more options" (the new top menu only takes signed packaged extensions).
try {
  $verb = 'افحص بـ K Guard'
  $cmd = "`"$env:SystemRoot\System32\conhost.exe`" --headless `"$node`" `"$(Join-Path $dest 'engine\scan-path.js')`" `"%1`""
  foreach ($cls in @('*', 'Directory', 'Drive')) {
    $k = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey("SOFTWARE\Classes\$cls\shell\KGuardScan")
    $k.SetValue('', $verb); $k.SetValue('Icon', (Join-Path $dest 'ui\kguard.ico'))
    $c = $k.CreateSubKey('command'); $c.SetValue('', $cmd); $c.Close(); $k.Close()
  }
  Step 'explorer-menu' $true $verb
} catch { Step 'explorer-menu' $false $_.Exception.Message }

# Apps & features entry: name, icon, version, publisher, and "Uninstall" opens K Guard's own uninstall window.
if (-not $NoUninstallEntry) {
  try {
    $u = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\K Guard'
    New-Item -Path $u -Force | Out-Null
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $setupPs = Join-Path $dest 'setup\setup.ps1'
    $ver = (Get-Content (Join-Path $dest 'engine\lib\core.js') -Raw | Select-String "VERSION = '([^']+)'").Matches[0].Groups[1].Value
    $kb = [int]((Get-ChildItem -LiteralPath $dest -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum / 1KB)
    $vals = [ordered]@{
      DisplayName = 'K Guard'; DisplayVersion = $ver; Publisher = 'Kareem Waheed'; InstallLocation = $dest
      DisplayIcon = (Join-Path $dest 'ui\kguard.ico'); URLInfoAbout = 'https://github.com/KareemTokka0/k-guard'
      UninstallString = "`"$psExe`" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$setupPs`" -Uninstall"
      Comments = 'حارس أمان فوق Microsoft Defender'
    }
    foreach ($k in $vals.Keys) { New-ItemProperty -Path $u -Name $k -Value $vals[$k] -PropertyType String -Force | Out-Null }
    foreach ($k in 'NoModify', 'NoRepair') { New-ItemProperty -Path $u -Name $k -Value 1 -PropertyType DWord -Force | Out-Null }
    New-ItemProperty -Path $u -Name 'EstimatedSize' -Value $kb -PropertyType DWord -Force | Out-Null
    Step 'apps-and-features' $true $ver
  } catch { Step 'apps-and-features' $false $_.Exception.Message }
}

# ---------- 5. start and self-test ----------
# Stop a development copy of the agent so the installed one owns the dashboard port.
Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.CommandLine -match 'engine[\\/]agent\.js' -and $_.ExecutablePath -notlike "$dest\*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
schtasks /Run /TN 'K Guard\System' | Out-Null
schtasks /Run /TN 'K Guard\Agent' | Out-Null
$agentUp = { [bool](Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.CommandLine -match 'agent\.js' -and $_.ExecutablePath -like "$dest\*" }) }
for ($i = 0; $i -lt 10 -and -not (& $agentUp); $i++) { Start-Sleep -Milliseconds 700 }
if (-not (& $agentUp)) {
  # An on-demand run of a group task may not reach the desktop; Explorer starts the shortcut as the signed-in
  # user, without administrator rights, and opens the dashboard.
  Start-Process explorer.exe -ArgumentList "`"$lnk`""
}
Start-Sleep -Seconds 8

$st = $report.selfTest
$st.systemService = [bool](Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.CommandLine -match 'system\.js' -and $_.ExecutablePath -like "$dest\*" })
$st.agent = [bool](Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.CommandLine -match 'agent\.js' -and $_.ExecutablePath -like "$dest\*" })
$p = Get-MpPreference
$st.asrRules = @($p.AttackSurfaceReductionRules_Ids).Count
$st.controlledFolders = [int]$p.EnableControlledFolderAccess
$st.networkProtection = [int]$p.EnableNetworkProtection
$st.auditFileSystem = ((auditpol /get /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}" /r | ConvertFrom-Csv) | Select-Object -First 1).'Inclusion Setting'

# Credential guard: a harmless non-browser program opens Chrome's password file for reading. The system service
# must end it within seconds.
$profileDir = Join-Path $LocalAppData 'Google\Chrome\User Data\Default'
$targets = @('Login Data', 'Web Data') | ForEach-Object { Join-Path $profileDir $_ } | Where-Object { Test-Path -LiteralPath $_ }
if ($targets) {
  $tdir = Join-Path $env:TEMP 'KGuardSelfTest'; New-Item -ItemType Directory -Force $tdir | Out-Null
  $tnode = Join-Path $tdir 'kg-selftest.exe'; Copy-Item $node $tnode -Force
  # Tell the system service this exact file is our test (admin-only folder, 2 minutes): it still kills it, but
  # logs it quietly instead of showing a "passwords stolen" alert.
  try { ([ordered]@{ path = $tnode; until = (Get-Date).ToUniversalTime().AddMinutes(2).ToString('o') } | ConvertTo-Json -Compress) | Set-Content -LiteralPath (Join-Path $data 'selftest.json') -Encoding UTF8 } catch { }
  # Opens the first file it can and reads 16 bytes, then waits. Exit code 3 = every file was locked (no read happened).
  $js = "const fs=require('fs');let ok=false;for(const f of process.argv.slice(1)){try{const fd=fs.openSync(f,'r');fs.readSync(fd,Buffer.alloc(16),0,16,0);ok=true;break}catch(e){}}if(!ok)process.exit(3);setTimeout(()=>{},20000)"
  $tp = Start-Process -FilePath $tnode -ArgumentList (@('-e', "`"$js`"") + @($targets | ForEach-Object { "`"$_`"" })) -PassThru -WindowStyle Hidden
  for ($i = 0; $i -lt 30; $i++) { Start-Sleep -Milliseconds 500; if ($tp.HasExited) { break } }
  if (-not $tp.HasExited) { Stop-Process -Id $tp.Id -Force -ErrorAction SilentlyContinue; $st.credentialGuard = 'did NOT stop the test program' }
  elseif ($tp.ExitCode -eq 3) { $st.credentialGuard = 'skipped (the browser had the files locked)' }
  else { $st.credentialGuard = 'killed the test program' }
  Start-Sleep -Milliseconds 500
  Remove-Item $tdir -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item (Join-Path $data 'selftest.json') -Force -ErrorAction SilentlyContinue
} else { $st.credentialGuard = 'skipped (no Chrome profile)' }

$ok = $st.systemService -and $st.agent -and $st.asrRules -ge 15 -and $st.controlledFolders -eq 1 -and $st.networkProtection -eq 1 -and ($st.credentialGuard -notmatch 'NOT')
Step 'self-test' $ok ($st | ConvertTo-Json -Compress)
$report.ok = $ok
$report | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $data 'install-report.json') -Encoding UTF8
# A copy the user (and Claude) can read without admin rights.
try { $report | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $LocalAppData 'K Guard\install-report.json') -Encoding UTF8 } catch { }
if ($LogFile) { try { Stop-Transcript | Out-Null } catch { } }
if ($ok) { exit 0 } else { exit 1 }
