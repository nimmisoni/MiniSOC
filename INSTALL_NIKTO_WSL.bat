@echo off
REM Installs Nikto inside the Kali Linux (WSL) distro, where Windows antivirus does not block it,
REM and tells MiniSOC to use WSL tools. Output is also written to logs\nikto_wsl_install.log
cd /d "%~dp0"
if not exist logs mkdir logs
set LOG=logs\nikto_wsl_install.log
echo === %DATE% %TIME% === > %LOG%
wsl -l -v >> %LOG% 2>&1
set DISTRO=kali-linux
wsl -d %DISTRO% -u root -- true >nul 2>&1 || set DISTRO=
if "%DISTRO%"=="" (
  echo kali-linux distro not found - using the default WSL distro >> %LOG%
  wsl -u root -- sh -c "export DEBIAN_FRONTEND=noninteractive; apt-get update && apt-get install -y nikto && nikto -Version" >> %LOG% 2>&1
) else (
  wsl -d %DISTRO% -u root -- sh -c "export DEBIAN_FRONTEND=noninteractive; apt-get update && apt-get install -y nikto && nikto -Version" >> %LOG% 2>&1
)
if errorlevel 1 (
  echo RESULT: FAILED >> %LOG%
  type %LOG%
  exit /b 1
)
echo enabled > tools\.use_wsl
echo RESULT: OK >> %LOG%
type %LOG%
