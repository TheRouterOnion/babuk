@echo off
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0mkpayload.ps1" %*
exit /b %ERRORLEVEL%
