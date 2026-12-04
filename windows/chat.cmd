@echo off
rem Loads chat.ps1 into memory and runs it. This works even when script files are blocked
rem by execution policy (including Group Policy), and needs no admin rights.
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create([IO.File]::ReadAllText('%~dp0chat.ps1')))" %*
if errorlevel 1 pause
