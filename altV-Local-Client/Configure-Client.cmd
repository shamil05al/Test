@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Configure-Client.ps1"
if errorlevel 1 pause
