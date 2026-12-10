# Builds dist\v<version>\K-Guard-Setup-<version>.exe with Inno Setup 6 from a release folder (the contents of
# K-Guard-Setup-<version>.zip made by tools\release.ps1). For later: see the note at the top of tools\installer\K Guard.iss.
#   powershell -ExecutionPolicy Bypass -File tools\build-setup.ps1 -Stage <folder> [-SignCommand '"C:\...\signtool.exe" sign /fd sha256 /tr http://time.certum.pl /td sha256 /n "Open Source Developer, Kareem Waheed" $f']
param([Parameter(Mandatory)][string]$Stage, [string]$SignCommand = '')
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$iscc = @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe", "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 is not installed (https://jrsoftware.org/isdl.php)' }
$version = (Get-Content -LiteralPath (Join-Path $Stage 'engine\lib\core.js') -Raw | Select-String "VERSION = '([^']+)'").Matches[0].Groups[1].Value
$a = @("/DAppVersion=$version", "/DStage=$((Resolve-Path -LiteralPath $Stage).ProviderPath)")
if ($SignCommand) { $a += '/DSignCommand=1', "/Skguard=$SignCommand" }
& $iscc @a (Join-Path $repo 'tools\installer\K Guard.iss')
if ($LASTEXITCODE -ne 0) { throw "ISCC failed ($LASTEXITCODE)" }
