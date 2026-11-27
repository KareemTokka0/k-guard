# Makes sure every browser credential file of one user carries K Guard's read-audit rule (run as SYSTEM).
# Chrome rewrites "Local State" by saving a new file and renaming it, which drops the rule; new profiles have
# none yet. Only files missing the rule are touched. Prints how many were fixed.
param([Parameter(Mandatory)][string]$LocalAppData)
$ErrorActionPreference = 'Continue'
$everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
$fixed = 0
$roots = @('Google\Chrome\User Data', 'Microsoft\Edge\User Data', 'BraveSoftware\Brave-Browser\User Data') | ForEach-Object { Join-Path $LocalAppData $_ } | Where-Object { Test-Path -LiteralPath $_ }
$files = foreach ($r in $roots) {
  Join-Path $r 'Local State'
  Get-ChildItem -LiteralPath $r -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Default|Profile \d+)$' } | ForEach-Object {
    Join-Path $_.FullName 'Login Data'; Join-Path $_.FullName 'Web Data'; Join-Path $_.FullName 'Login Data For Account'
  }
}
foreach ($f in $files) {
  if (-not (Test-Path -LiteralPath $f)) { continue }
  try {
    $acl = Get-Acl -LiteralPath $f -Audit
    $has = @($acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $everyone -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::ReadData) })
    if ($has.Count) { continue }
    $acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule($everyone, 'ReadData', 'None', 'None', 'Success')))
    Set-Acl -LiteralPath $f -AclObject $acl
    $fixed++
  } catch { }
}
$fixed
