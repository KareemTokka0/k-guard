@echo off
rem K Guard installer: asks Windows for administrator rights once, then installs and tests itself.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
echo.
if "%ERRORLEVEL%"=="0" (echo K Guard is installed and its self-test passed.) else if "%ERRORLEVEL%"=="99" (echo Nothing was installed.) else (echo K Guard was installed, but the self-test found problems. Details: %TEMP%\kguard-install.log)
pause
