@echo off
cd /d "%~dp0"
LocalLauncher.exe
if errorlevel 1 pause
