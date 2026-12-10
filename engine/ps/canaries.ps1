# K Guard ransomware bait, audit part (runs as SYSTEM). The system service writes each new decoy into an admin-only
# staging folder on the same drive (never a protected folder), this script gives it an audit rule so Windows logs
# event 4663 when any program writes to, renames or deletes it, and the service then moves it into place (a move on
# the same drive keeps the rule). Prints JSON: the staged files that carry the rule.
# -Targets (same order) are the final paths: a moved file keeps the staging folder's admin-only permissions, so each
# staged decoy gets the permissions it would have inherited in its target folder, written as its own.
param([Parameter(Mandatory)][string]$Files, [string]$Targets = '')
$ErrorActionPreference = 'Continue'
$everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
# Not WriteAttributes: sync clients (OneDrive, Google Drive) touch attributes of every file in a synced folder.
$rights = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, Delete'
$out = New-Object System.Collections.ArrayList
$list = @($Files -split '\|' | Where-Object { $_ })
$dest = @($Targets -split '\|')
for ($i = 0; $i -lt $list.Count; $i++) {
  $f = $list[$i]
  if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
  try {
    $acl = Get-Acl -LiteralPath $f -Audit
    if ($i -lt $dest.Count -and $dest[$i]) {
      # Reading the target folder's permissions is not a change, so Controlled Folder Access does not mind.
      $folder = Get-Acl -LiteralPath (Split-Path -LiteralPath $dest[$i] -Parent)
      $acl.SetAccessRuleProtection($true, $false)
      foreach ($r in @($acl.Access)) { [void]$acl.RemoveAccessRuleSpecific($r) }
      foreach ($r in $folder.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ((($r.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ObjectInherit) -eq 0) -or $r.IdentityReference.Value -eq 'S-1-3-0') { continue }
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($r.IdentityReference, $r.FileSystemRights, 'None', 'None', $r.AccessControlType)))
      }
    }
    $has = @($acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $everyone -and (($_.FileSystemRights -band $rights) -eq $rights) })
    if (-not $has.Count) { $acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule($everyone, $rights, 'None', 'None', 'Success'))) }
    Set-Acl -LiteralPath $f -AclObject $acl
    [void]$out.Add($f)
  } catch { }
}
ConvertTo-Json @($out) -Compress
