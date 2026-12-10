@echo off
setlocal
set "ARGS=%*"
echo %ARGS% | findstr /i /c:"--abbrev-ref" >nul && (echo rebrand& exit /b 0)
echo %ARGS% | findstr /i /c:"status" >nul && exit /b 0
echo %ARGS% | findstr /i /c:"commit" >nul && exit /b 0
echo %ARGS% | findstr /i /c:"push" >nul && exit /b 0
echo %ARGS% | findstr /i /c:"rev-parse" >nul && (echo offline& exit /b 0)
if not "%KOB_OFFLINE%"=="1" goto real
echo %ARGS% | findstr /i /c:"add" >nul && exit /b 0
echo %ARGS% | findstr /i /c:"diff" >nul && exit /b 0
:real
set "G=C:\Program Files\Git\cmd\git.exe"
if exist "%G%" "%G%" %*
exit /b 0
