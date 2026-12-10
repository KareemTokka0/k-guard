# Builds a signed K Guard release into dist\v<version> (see tools\release.js), then zips the setup folder.
#   powershell -ExecutionPolicy Bypass -File tools\release.ps1 [-AllowDirty] [-Out <folder>]
# -Out: build outside folders Controlled Folder Access protects (node.exe may not write there). Default: dist.
# Upload afterwards (only after Karim tested the version on his PC):
#   gh release create v<version> dist\v<version>\kguard-* dist\v<version>\K-Guard-Setup-<version>.zip --repo KareemTokka0/k-guard
param([switch]$AllowDirty, [string]$Out)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$node = Join-Path $repo 'bin\node.exe'
$sig = Get-AuthenticodeSignature -LiteralPath $node
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'OpenJS Foundation') { throw "bin\node.exe is not the signed Node.js ($($sig.Status))" }
$a = @((Join-Path $repo 'tools\release.js'))
if ($AllowDirty) { $a += '--allow-dirty' }
if ($Out) { $a += @('--out', $Out) }
$out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'release-key.ps1') -Action Export | & $node @a
if ($LASTEXITCODE -ne 0) { throw 'release.js failed' }
$r = $out | ConvertFrom-Json
$tree = Join-Path $r.dir "K-Guard-$($r.version)"
$zip = Join-Path $r.dir "K-Guard-Setup-$($r.version).zip"
Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
Compress-Archive -Path (Join-Path $tree '*') -DestinationPath $zip -CompressionLevel Optimal
Remove-Item -LiteralPath $tree -Recurse -Force
Get-ChildItem -LiteralPath $r.dir | Select-Object Name, @{ n = 'MB'; e = { [math]::Round($_.Length / 1MB, 2) } } | Format-Table -AutoSize | Out-String
