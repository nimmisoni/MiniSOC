@echo off
REM Stops any MiniSOC server listening on port 5000 and starts it again in its own window.
cd /d "%~dp0"
echo Stopping the MiniSOC server on port 5000 (if running) ...
for /f "tokens=5" %%P in ('netstat -ano ^| findstr /R /C:"127.0.0.1:5000 .*LISTENING"') do (
    tasklist /FI "PID eq %%P" | findstr /I "python" >nul && (
        echo   stopping python process %%P
        taskkill /PID %%P /T /F >nul
    )
)
ping -n 3 127.0.0.1 >nul
echo Starting MiniSOC ...
start "MiniSOC server" /D "%~dp0" "%~dp0venv\Scripts\python.exe" -u main.py
echo MiniSOC is starting in a separate window: http://127.0.0.1:5000
echo Missing security tools are installed/repaired automatically in the background (see logs\minisoc.log).
