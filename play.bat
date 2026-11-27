@echo off
call "%~dp0find_python.bat"
if errorlevel 1 exit /b 1
set "WT_SESSION="
start "" /min conhost.exe "%PY%" %PYOPT% "%~dp0play.py" %*
