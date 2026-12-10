@echo off
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0prove.ps1" %*
exit /b %ERRORLEVEL%
