# Lists the running K Guard processes of one install (for the self-updater, which must stop them before it swaps the
# files): its node.exe (service and agents), and the PowerShell helpers and headless console hosts started for them.
# A copy of node.exe elsewhere (the updater itself runs from versions\<new>) is not listed. Prints JSON: process ids.
param([Parameter(Mandatory)][string]$Root)
$node = (Join-Path $Root 'bin\node.exe')
$ps = (Join-Path $Root 'engine\ps\')
$ids = @(Get-CimInstance Win32_Process | Where-Object {
  ($_.Name -eq 'node.exe' -and $_.ExecutablePath -and $_.ExecutablePath -eq $node) -or
  ($_.Name -eq 'powershell.exe' -and $_.CommandLine -and $_.CommandLine.IndexOf($ps, [StringComparison]::OrdinalIgnoreCase) -ge 0) -or
  ($_.Name -eq 'conhost.exe' -and $_.CommandLine -and $_.CommandLine -match '--headless' -and $_.CommandLine.IndexOf($node, [StringComparison]::OrdinalIgnoreCase) -ge 0)
} | ForEach-Object { [int]$_.ProcessId })
ConvertTo-Json @($ids) -Compress
