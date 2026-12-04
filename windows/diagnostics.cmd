@echo off
rem Loads diagnostics.ps1 into memory and runs it. This works even when script files are blocked
rem by execution policy (including Group Policy), and needs no admin rights.
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create([IO.File]::ReadAllText('%~dp0diagnostics.ps1')))" %*
pause
