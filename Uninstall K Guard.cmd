@echo off
rem Removes K Guard and puts Windows' security settings back as they were before it.
set "SCRIPT=%ProgramFiles%\K Guard\uninstall.ps1"
if not exist "%SCRIPT%" set "SCRIPT=%~dp0uninstall.ps1"
echo Removing K Guard. Windows will ask for permission...
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File \"' + $env:SCRIPT + '\"') -ErrorAction Stop; exit $p.ExitCode } catch { 'Permission was not given.'; exit 99 }"
pause
