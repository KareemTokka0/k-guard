# K Guard process watcher: prints one JSON line for every new process.
# Elevated (SYSTEM task) it uses the instant Win32_ProcessStartTrace event; as a normal user it falls back to a
# half-second WMI poll, which sees every process of this user (the ones an infostealer runs as).
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function Emit($o) { [Console]::Out.WriteLine(($o | ConvertTo-Json -Compress)); [Console]::Out.Flush() }

if ($isAdmin) {
  Register-CimIndicationEvent -ClassName Win32_ProcessStartTrace -SourceIdentifier kgp | Out-Null
  $mode = 'trace'
} else {
  Register-CimIndicationEvent -Query "SELECT * FROM __InstanceCreationEvent WITHIN 0.5 WHERE TargetInstance ISA 'Win32_Process'" -SourceIdentifier kgp | Out-Null
  $mode = 'poll'
}
Emit @{ type = 'ready'; mode = $mode }

while ($true) {
  $e = Wait-Event -SourceIdentifier kgp -Timeout 30
  if (-not $e) { Emit @{ type = 'heartbeat' }; continue }
  try {
    $ne = $e.SourceEventArgs.NewEvent
    if ($mode -eq 'trace') {
      $procId = [int]$ne.ProcessID
      $p = Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue
      $o = @{ type = 'proc'; pid = $procId; ppid = [int]$ne.ParentProcessID; name = $ne.ProcessName }
    } else {
      $p = $ne.TargetInstance
      $o = @{ type = 'proc'; pid = [int]$p.ProcessId; ppid = [int]$p.ParentProcessId; name = $p.Name }
    }
    if ($p) { $o.path = $p.ExecutablePath; $o.cmdline = $p.CommandLine; if ($p.CreationDate) { $o.created = $p.CreationDate.ToString('o') } }
    Emit $o
  } catch { Emit @{ type = 'error'; message = $_.Exception.Message } }
  finally { Remove-Event -EventIdentifier $e.EventIdentifier -ErrorAction SilentlyContinue }
}
