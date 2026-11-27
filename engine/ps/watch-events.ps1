# K Guard system event watcher (runs as SYSTEM). Prints one JSON line per event of interest:
#  - Security 4663: a process read a browser credential file (needs the audit rules harden.ps1 sets)
#  - Defender: 1116/1117 detection and action, 1121/1122 ASR block/audit, 1123/1124 Controlled Folder Access
#    block/audit, 5001 real-time protection off, 5007 configuration changed, 5013 tamper protection blocked a change
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
function Emit($o) { [Console]::Out.WriteLine(($o | ConvertTo-Json -Compress -Depth 4)); [Console]::Out.Flush() }

function Get-EventFields($rec) {
  $h = @{}
  try { $x = [xml]$rec.ToXml(); foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $h[$d.Name] = $d.'#text' } } } catch { }
  $h
}

$watchers = @()
$queries = @(
  @{ log = 'Security'; xpath = "*[System[(EventID=4663)]]" },
  @{ log = 'Microsoft-Windows-Windows Defender/Operational'; xpath = "*[System[(EventID=1116 or EventID=1117 or EventID=1121 or EventID=1122 or EventID=1123 or EventID=1124 or EventID=5001 or EventID=5007 or EventID=5013)]]" }
)
foreach ($q in $queries) {
  try {
    $eq = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($q.log, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $q.xpath)
    $w = New-Object System.Diagnostics.Eventing.Reader.EventLogWatcher($eq)
    Register-ObjectEvent -InputObject $w -EventName EventRecordWritten -SourceIdentifier ("kge-" + $q.log) | Out-Null
    $w.Enabled = $true
    $watchers += $w
    Emit @{ type = 'watching'; log = $q.log }
  } catch { Emit @{ type = 'error'; log = $q.log; message = $_.Exception.Message } }
}
Emit @{ type = 'ready'; count = $watchers.Count }

while ($true) {
  $e = Wait-Event -Timeout 30
  if (-not $e) { Emit @{ type = 'heartbeat' }; continue }
  try {
    $rec = $e.SourceEventArgs.EventRecord
    if ($rec) {
      $d = Get-EventFields $rec
      Emit @{ type = 'event'; log = $rec.LogName; id = $rec.Id; time = $rec.TimeCreated.ToString('o'); data = $d }
    }
  } catch { Emit @{ type = 'error'; message = $_.Exception.Message } }
  finally { Remove-Event -EventIdentifier $e.EventIdentifier -ErrorAction SilentlyContinue }
}
