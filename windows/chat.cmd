@echo off
rem LanChat launcher - runs chat.ps1 without needing admin rights or a changed execution policy.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0chat.ps1" %*
