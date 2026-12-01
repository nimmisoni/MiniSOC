@echo off
REM ============================================================
REM  MiniSOC - one-click setup and launch for Windows
REM  1st run: creates .\venv and installs all Python packages
REM  Later runs: starts MiniSOC immediately
REM  Usage:  SETUP_AND_RUN.bat            (setup if needed + run)
REM          SETUP_AND_RUN.bat install    (setup only, used by VS Code)
REM ============================================================
setlocal
cd /d "%~dp0"
if not exist ".vscode" mkdir ".vscode"
for %%F in (vscode_config\*.json) do if not exist ".vscode\%%~nxF" copy "%%F" ".vscode\" >nul
set MINISOC_NO_BOOTSTRAP=1

if exist "venv\Scripts\python.exe" goto :deps

echo [*] Looking for Python 3.10+ ...
set "PYEXE="
where py >nul 2>nul && (py -3 -c "import sys,tkinter;assert sys.version_info>=(3,10)" >nul 2>nul && set "PYEXE=py -3")
if not defined PYEXE (where python >nul 2>nul && (python -c "import sys,tkinter;assert sys.version_info>=(3,10)" >nul 2>nul && set "PYEXE=python"))
if not defined PYEXE if exist "%USERPROFILE%\anaconda3\python.exe" set "PYEXE=%USERPROFILE%\anaconda3\python.exe"
if not defined PYEXE (
  echo [!] Python 3.10+ with Tkinter was not found.
  echo     Install Python 3.12 from https://www.python.org/downloads/ ^(tick "Add python.exe to PATH"^)
  pause
  exit /b 1
)
echo [*] Using %PYEXE%
echo [*] Creating virtual environment ...
%PYEXE% -m venv venv
if errorlevel 1 ( echo [!] venv creation failed & pause & exit /b 1 )

:deps
if exist "venv\.deps_ok" goto :run
echo [*] Installing Python packages (first run only, takes a few minutes) ...
"venv\Scripts\python.exe" -m pip install --upgrade pip
"venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 ( echo [!] pip install failed - check your internet connection & pause & exit /b 1 )
echo ok> "venv\.deps_ok"
echo [+] Setup complete.
"venv\Scripts\python.exe" main.py --check

:run
if /i "%~1"=="install" exit /b 0
echo [*] Starting MiniSOC ...
"venv\Scripts\python.exe" main.py %*
if errorlevel 1 pause
endlocal
