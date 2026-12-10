# K Guard update key (Ed25519). The public half is pinned in every install (engine\data\update-key.pub); the
# private half signs releases and must never reach GitHub or anyone else.
#   -Action New     make a new key pair (once). Private key: protected with Windows DPAPI for this Windows user, in
#                   %USERPROFILE%\.kfamily\keys\kguard-update.key (another user or another PC cannot read it).
#                   Public key: written to engine\data\update-key.pub.
#   -Action Backup  write a password-protected copy (AES-256) for a USB stick or a password manager. Without a
#                   backup, losing this PC means no more updates can be signed for the installed copies.
#   -Action Export  print the private key (PEM) to stdout, for tools\release.ps1 only.
param([ValidateSet('New', 'Backup', 'Export')][string]$Action = 'Export', [string]$KeyFile = '', [string]$BackupFile = '')
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$repo = Split-Path -Parent $PSScriptRoot
$node = Join-Path $repo 'bin\node.exe'
if (-not $KeyFile) { $KeyFile = Join-Path $env:USERPROFILE '.kfamily\keys\kguard-update.key' }
$entropy = [Text.Encoding]::UTF8.GetBytes('K Guard update key v1')
function Read-Key {
  if (-not (Test-Path -LiteralPath $KeyFile)) { throw "no key at $KeyFile (run -Action New once)" }
  $plain = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($KeyFile), $entropy, 'CurrentUser')
  [Text.Encoding]::ASCII.GetString($plain)
}
if ($Action -eq 'New') {
  if (Test-Path -LiteralPath $KeyFile) { throw "a key already exists at $KeyFile; a new one would stop installed copies from accepting updates" }
  $pair = & $node -e "const c=require('crypto');const k=c.generateKeyPairSync('ed25519');process.stdout.write(JSON.stringify({priv:k.privateKey.export({type:'pkcs8',format:'pem'}),pub:k.publicKey.export({type:'spki',format:'pem'})}))" | ConvertFrom-Json
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $KeyFile) | Out-Null
  $blob = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::ASCII.GetBytes($pair.priv), $entropy, 'CurrentUser')
  [IO.File]::WriteAllBytes($KeyFile, $blob)
  # Only this Windows user (and SYSTEM) may even read the protected file.
  icacls (Split-Path -Parent $KeyFile) /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' /Q | Out-Null
  # node writes it: Controlled Folder Access blocks powershell.exe from creating files in a protected project folder.
  $pair.pub | & $node -e "require('fs').writeFileSync(process.argv[1], require('fs').readFileSync(0,'utf8').replace(/\r\n/g,'\n').trim()+'\n')" (Join-Path $repo 'engine\data\update-key.pub')
  "new key: $KeyFile; public key: engine\data\update-key.pub"
} elseif ($Action -eq 'Backup') {
  if (-not $BackupFile) { throw '-BackupFile is needed' }
  $pw = Read-Host 'Backup password (keep it in K Vault)' -AsSecureString
  $plainPw = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw))
  $env:KG_BACKUP_PW = $plainPw
  try { Read-Key | & $node -e "const c=require('crypto');const k=c.createPrivateKey(require('fs').readFileSync(0,'utf8'));process.stdout.write(k.export({type:'pkcs8',format:'pem',cipher:'aes-256-cbc',passphrase:process.env.KG_BACKUP_PW}))" | Set-Content -LiteralPath $BackupFile -Encoding ascii }
  finally { Remove-Item Env:KG_BACKUP_PW -ErrorAction SilentlyContinue }
  "backup written: $BackupFile"
} else {
  Read-Key
}
