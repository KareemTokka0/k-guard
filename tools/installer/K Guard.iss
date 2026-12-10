; K Guard: Inno Setup script for a real setup.exe (Arabic + English wizard, one UAC, Apps & features entry).
; NOT used yet. An unsigned setup.exe is exactly what Smart App Control, SmartScreen and K Guard's own ASR
; prevalence rule block, so until K Guard has a code-signing certificate (SignPath Foundation or Certum Open
; Source) the installer is setup\setup.ps1 (a window run by Microsoft's signed PowerShell). Build with
; tools\build-setup.ps1, which signs setup.exe and its uninstaller when -SignCommand is given.
; The wizard only copies the release into a temp folder; install.ps1 (the same engine the setup window uses) does
; the work, hidden, so both installers behave the same.
#ifndef AppVersion
  #error Pass /DAppVersion=x.y.z /DStage=<release folder> (tools\build-setup.ps1 does)
#endif

[Setup]
AppId={{6B0B7E52-3F4C-4C55-9A0E-7C1E2D9B4A10}
AppName=K Guard
AppVersion={#AppVersion}
AppVerName=K Guard {#AppVersion}
AppPublisher=Kareem Waheed
AppPublisherURL=https://github.com/KareemTokka0/k-guard
AppSupportURL=https://github.com/KareemTokka0/k-guard/issues
DefaultDirName={autopf}\K Guard
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist\v{#AppVersion}
OutputBaseFilename=K-Guard-Setup-{#AppVersion}
SetupIconFile=..\..\ui\kguard.ico
UninstallDisplayIcon={app}\ui\kguard.ico
UninstallDisplayName=K Guard
WizardStyle=modern
ShowLanguageDialog=auto
LanguageDetectionMethod=uilanguage
Compression=lzma2/max
SolidCompression=yes
CloseApplications=no
#ifdef SignCommand
SignTool=kguard
SignedUninstaller=yes
#endif

[Languages]
Name: "arabic"; MessagesFile: "compiler:Languages\Arabic.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
arabic.Installing=بيسطّب K Guard ويشغّل حماية Defender المتقدمة (دقيقة أو اتنين)...
english.Installing=Installing K Guard and turning on Defender's advanced protection (a minute or two)...
arabic.Removing=بيشيل K Guard ويرجّع إعدادات الويندوز...
english.Removing=Removing K Guard and putting Windows' settings back...
arabic.OpenNow=افتح K Guard
english.OpenNow=Open K Guard

[Files]
Source: "{#Stage}\*"; DestDir: "{tmp}\kguard-src"; Flags: recursesubdirs createallsubdirs ignoreversion deleteafterinstall

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{tmp}\kguard-src\install.ps1"" -NoUninstallEntry -UserHome ""{%USERPROFILE}"" -LocalAppData ""{localappdata}"" -UserName ""{username}"" -LogFile ""{%TEMP}\kguard-install.log"""; StatusMsg: "{cm:Installing}"; Flags: runhidden waituntilterminated
Filename: "{commonprograms}\K Guard.lnk"; Description: "{cm:OpenNow}"; Flags: postinstall shellexec nowait skipifsilent unchecked

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\uninstall.ps1"""; StatusMsg: "{cm:Removing}"; Flags: runhidden waituntilterminated; RunOnceId: "KGuardRemove"
