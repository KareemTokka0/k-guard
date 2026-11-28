# Makes sure every browser credential file of one user carries K Guard's read-audit rule (run as SYSTEM).
# Chrome rewrites "Local State" by saving a new file and renaming it, which drops the rule; new profiles have
# none yet. Only files missing the rule are touched. Prints how many were fixed.
# Covered: saved passwords, the key that decrypts them, autofill, and COOKIES (a stolen cookie is a stolen login:
# that is how the Facebook account was taken in Nov 2026), for Chrome, Edge, Brave, Vivaldi, Opera and Firefox.
param([Parameter(Mandatory)][string]$LocalAppData)
$ErrorActionPreference = 'Continue'
$everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
$roaming = Join-Path (Split-Path $LocalAppData -Parent) 'Roaming'
$fixed = 0
$chromium = @('Google\Chrome\User Data', 'Microsoft\Edge\User Data', 'BraveSoftware\Brave-Browser\User Data', 'Vivaldi\User Data') | ForEach-Object { Join-Path $LocalAppData $_ } | Where-Object { Test-Path -LiteralPath $_ }
$profileFiles = 'Login Data', 'Web Data', 'Login Data For Account', 'Network\Cookies', 'Cookies'
$files = foreach ($r in $chromium) {
  Join-Path $r 'Local State'
  Get-ChildItem -LiteralPath $r -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Default|Profile \d+)$' } | ForEach-Object {
    $p = $_.FullName; foreach ($n in $profileFiles) { Join-Path $p $n }
  }
}
# Opera keeps one profile directly in its folder.
$opera = Join-Path $roaming 'Opera Software\Opera Stable'
if (Test-Path -LiteralPath $opera) { $files += foreach ($n in @('Local State') + $profileFiles) { Join-Path $opera $n } }
# Firefox: passwords (logins.json), their key (key4.db) and cookies.
$ff = Join-Path $roaming 'Mozilla\Firefox\Profiles'
if (Test-Path -LiteralPath $ff) {
  $files += Get-ChildItem -LiteralPath $ff -Directory -ErrorAction SilentlyContinue | ForEach-Object { $p = $_.FullName; 'logins.json', 'key4.db', 'cookies.sqlite' | ForEach-Object { Join-Path $p $_ } }
}
foreach ($f in $files) {
  if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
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
