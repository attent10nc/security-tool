@echo off
rem Intro, then your program in the same window: intro.bat my.exe args
if not defined SECTOOL_INTRO (
  call "%~dp0find_python.bat"
  if errorlevel 1 exit /b 1
  set "SECTOOL_INTRO=1"
  set "WT_SESSION="
  start "" /min conhost.exe cmd.exe /c call "%~f0" %*
  exit /b
)
set "SECTOOL_INTRO="
call "%~dp0find_python.bat"
if errorlevel 1 exit /b 1
"%PY%" %PYOPT% "%~dp0play.py" --intro
if "%~1"=="" (cmd.exe /k) else (%*)
