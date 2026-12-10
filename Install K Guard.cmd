@echo off
rem K Guard setup: opens the K Guard setup window (one Windows approval, no console).
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%~dp0setup\setup.ps1"
