@echo off
rem Removes K Guard and puts Windows' security settings back as they were before it (also in Apps & features).
set "SETUP=%ProgramFiles%\K Guard\setup\setup.ps1"
if not exist "%SETUP%" set "SETUP=%~dp0setup\setup.ps1"
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%SETUP%" -Uninstall
