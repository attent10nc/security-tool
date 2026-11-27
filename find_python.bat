@echo off
rem Sets PY: own runtime, then installed Python with numpy and Pillow, then downloads the runtime.
set "PY=%LOCALAPPDATA%\security-tool\runtime-1\tools\python.exe"
set "PYOPT=-s"
if exist "%LOCALAPPDATA%\security-tool\runtime-1\ready" exit /b 0
python -c "import sys,numpy,PIL.Image; sys.exit(sys.version_info[:2] < (3,10))" >nul 2>nul
if not errorlevel 1 (
  set "PY=python"
  set "PYOPT="
  exit /b 0
)
if not exist "%~dp0setup.ps1" (
  echo Unpack the whole archive first, then start again.
  pause
  exit /b 1
)
title security tool
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1"
if errorlevel 1 (
  pause
  exit /b 1
)
exit /b 0
