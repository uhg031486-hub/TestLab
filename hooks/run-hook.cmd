@echo off
setlocal
REM TestLab cross-platform hook launcher (Windows cmd / POSIX sh fallback note: use `testlab` directly on Unix).
set "EVENT=%~1"
set "HOST=%~2"
if "%HOST%"=="" set "HOST=auto"
set "SCRIPT_DIR=%~dp0"

if exist "%SCRIPT_DIR%..\bin\testlab.exe" (
  "%SCRIPT_DIR%..\bin\testlab.exe" hook "%EVENT%" --host "%HOST%"
  exit /b %ERRORLEVEL%
)
if exist "%SCRIPT_DIR%..\target\release\testlab.exe" (
  "%SCRIPT_DIR%..\target\release\testlab.exe" hook "%EVENT%" --host "%HOST%"
  exit /b %ERRORLEVEL%
)
if exist "%USERPROFILE%\.testlab\bin\testlab.exe" (
  "%USERPROFILE%\.testlab\bin\testlab.exe" hook "%EVENT%" --host "%HOST%"
  exit /b %ERRORLEVEL%
)
where testlab.exe >nul 2>&1
if %ERRORLEVEL%==0 (
  testlab.exe hook "%EVENT%" --host "%HOST%"
  exit /b %ERRORLEVEL%
)
where testlab >nul 2>&1
if %ERRORLEVEL%==0 (
  testlab hook "%EVENT%" --host "%HOST%"
  exit /b %ERRORLEVEL%
)
echo {}
exit /b 0
