@echo off
rem LanChat in your web browser. Starts LanChat hidden (no console stays open) and opens
rem http://127.0.0.1:<port>/ in your browser. Use "Quit LanChat" on the page to stop it.
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "& ([scriptblock]::Create([IO.File]::ReadAllText('%~dp0chat.ps1')))" -Web -ErrorBox %*
