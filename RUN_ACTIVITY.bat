@echo off
cd /d "%~dp0"
title MiniSOC activity run
venv\Scripts\python.exe -u run_activity.py
echo.
pause
