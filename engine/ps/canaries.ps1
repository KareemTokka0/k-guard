# K Guard ransomware bait, audit part (runs as SYSTEM). The system service writes the decoy files itself (its
# node.exe is allowed into protected folders); this script gives each decoy an audit rule so Windows
# logs event 4663 when any program writes to, renames or deletes it. Prints JSON: the decoys that carry the rule.
param([Parameter(Mandatory)][string]$Files)
$ErrorActionPreference = 'Continue'
$everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
# Not WriteAttributes: sync clients (OneDrive, Google Drive) touch attributes of every file in a synced folder.
$rights = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, Delete'
$out = New-Object System.Collections.ArrayList
foreach ($f in @($Files -split '\|' | Where-Object { $_ })) {
  if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
  # No Hidden attribute: Controlled Folder Access blocks powershell.exe from changing files in protected folders
  # (Documents, Pictures, D:\P R O), and every try raised a Defender "unauthorized change blocked" toast.
  try {
    $acl = Get-Acl -LiteralPath $f -Audit
    $has = @($acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $everyone -and (($_.FileSystemRights -band $rights) -eq $rights) })
    if (-not $has.Count) {
      $acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule($everyone, $rights, 'None', 'None', 'Success')))
      Set-Acl -LiteralPath $f -AclObject $acl
    }
    [void]$out.Add($f)
  } catch { }
}
ConvertTo-Json @($out) -Compress
