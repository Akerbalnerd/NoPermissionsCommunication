@echo off
rem LanChat with a web page UI: starts LanChat and opens http://127.0.0.1:<port>/ in your browser.
rem Keep this window open while chatting (closing it stops LanChat).
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create([IO.File]::ReadAllText('%~dp0chat.ps1')))" -Web %*
if errorlevel 1 pause
