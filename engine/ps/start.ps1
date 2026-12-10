# Starts one program and waits for it (the complete uninstaller runs a vendor's uninstaller this way, so one that needs
# administrator rights gets its own Windows prompt). Exit code: the program's, 1223 when the user said no at the
# prompt, 9009 when it could not start.
param([Parameter(Mandatory)][string]$FilePath, [string]$Arguments = '')
try {
  $a = @{ FilePath = $FilePath; Wait = $true; PassThru = $true; ErrorAction = 'Stop' }
  if ($Arguments) { $a.ArgumentList = $Arguments }
  $p = Start-Process @a
  exit $p.ExitCode
} catch {
  if ($_.Exception.Message -match 'canceled|cancelled|1223') { exit 1223 }
  exit 9009
}
