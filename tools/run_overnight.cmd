@echo off
REM WKS autonomous improvement cycle runner.
REM Triggered from the Startup folder by wks_startup.vbs (Task Scheduler needs
REM admin, which this account does not have). Runs a bounded overnight session
REM and appends the output to a log so every run is auditable. Bounded by
REM --cycles/--sleep so it always terminates.
setlocal

set "WKS_ROOT=C:\Users\Administrator\.hermes\cyber-v3"
set "PYTHONPATH=C:\Users\Administrator\.hermes\cyber-v3\wks"
set "LOGDIR=C:\Users\Administrator\.hermes\cyber-v3\reports\cycles"
if not exist "%LOGDIR%" mkdir "%LOGDIR%"

REM Timestamp for the log filename. wmic is deprecated (removed in recent
REM Windows builds), so prefer PowerShell and fall back to wmic, then to a
REM fixed name. The log name only needs to be unique-ish per run.
set "STAMP="
for /f "tokens=2 delims==" %%i in ('powershell -NoProfile -Command "Get-Date -Format 'yyyyMMdd_HHmmss'" 2^>nul') do set "STAMP=%%i"
if not defined STAMP for /f "tokens=2 delims==" %%i in ('wmic os get localdatetime /value 2^>nul') do set "STAMP=%%i"
if defined STAMP set "STAMP=%STAMP:~0,8%_%STAMP:~8,6%"
if not defined STAMP set "STAMP=run"
set "LOG=%LOGDIR%\overnight_%STAMP%.log"

echo === WKS overnight %DATE% %TIME% === >> "%LOG%"
python -m wks.overnight --cycles 4 --sleep 60 --max-tasks 1 >> "%LOG%" 2>&1
set "RC=%ERRORLEVEL%"
echo === exit code %RC% === >> "%LOG%"

REM Record the outcome for the startup launcher's retry logic: a non-zero exit
REM means the cycle did not complete, so the launcher may retry later the same
REM day instead of waiting until tomorrow.
set "STATEDIR=%WKS_ROOT%\runtime\state"
if not exist "%STATEDIR%" mkdir "%STATEDIR%"
echo %RC% > "%STATEDIR%\wks_overnight.lastrc"

endlocal & exit /b %RC%
