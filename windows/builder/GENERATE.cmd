@echo off
setlocal
set "PATH=%~dp0offline-bin;%PATH%"
set KOB_OFFLINE=1
set "PS=powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0windows\builder\mkbatch.ps1""
if not "%~1"=="" goto batch
set "N="
set /p N=Company name (blank = companyN):
if "%N%"=="" (%PS%) else (%PS% -Names "%N%")
goto done
:batch
%PS% -Names %*
:done
start "" "%~dp0payloads"
echo.
pause
