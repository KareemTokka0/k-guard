# K Guard outbound firewall rules (runs in the SYSTEM service, or elevated). Called by engine\lib\firewall.js with
# -File and plain arguments: no command text is ever built from a file name, so quotes in a path cannot become code.
#   -Action Block   -Program <exe> -Name <display name> -Description <why>   prints added | exists
#   -Action Unblock -Program <exe>                                            prints the number of rules removed
#   -Action List                                                              prints JSON
param([ValidateSet('Block', 'Unblock', 'List')][string]$Action, [string]$Program = '', [string]$Name = '', [string]$Description = '', [string]$Group = 'K Guard')
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
function Get-Rules { @(Get-NetFirewallRule -Group $Group -Direction Outbound -ErrorAction SilentlyContinue | Where-Object { ($_ | Get-NetFirewallApplicationFilter).Program -eq $Program }) }
if ($Action -eq 'Block') {
  if (-not $Program) { throw 'no program' }
  if ((Get-Rules).Count) { 'exists'; exit 0 }
  New-NetFirewallRule -Direction Outbound -Action Block -Program $Program -DisplayName $Name -Group $Group -Description $Description -Profile Any -Enabled True | Out-Null
  'added'
} elseif ($Action -eq 'Unblock') {
  if (-not $Program) { throw 'no program' }
  $r = Get-Rules; $r | Remove-NetFirewallRule; $r.Count
} else {
  @(Get-NetFirewallRule -Group $Group -Direction Outbound -ErrorAction SilentlyContinue | ForEach-Object { $f = $_ | Get-NetFirewallApplicationFilter; @{ name = $_.DisplayName; program = $f.Program; description = $_.Description; enabled = [string]$_.Enabled } }) | ConvertTo-Json -Compress -Depth 3
}
