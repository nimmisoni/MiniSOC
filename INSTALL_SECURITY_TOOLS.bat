@echo off
REM MiniSOC - install the security tools natively on Windows (no admin, no WSL).
REM Downloads official Windows builds of Nuclei, Gobuster, Nikto (+portable Perl),
REM WhatWeb (+Ruby) and theHarvester into MiniSOC\tools.
REM Same as: MiniSOC > Settings > Tools > "Install missing tools".
cd /d "%~dp0"
if not exist "venv\Scripts\python.exe" call SETUP_AND_RUN.bat install
"venv\Scripts\python.exe" -u main.py --install-tools
echo.
echo Done. In MiniSOC open Settings ^> Tools and click "Re-check tools".
pause
