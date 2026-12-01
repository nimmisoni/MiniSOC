@echo off
cd /d "%~dp0"
title Push MiniSOC to GitHub
where git >nul 2>nul
if errorlevel 1 (
  echo Git is not installed. Install it from https://git-scm.com/download/win and run this again.
  pause & exit /b
)
echo.
echo Before you continue, create an EMPTY repository on https://github.com/new
echo (no README, no .gitignore, no licence). Then copy its URL.
echo.
set /p REPO=Paste the repository URL (e.g. https://github.com/yourname/MiniSOC.git): 
if "%REPO%"=="" (echo No URL given. & pause & exit /b)

git config user.name >nul 2>nul || (set /p GN=Your name for commits: & call git config --global user.name "%%GN%%")
git config user.email >nul 2>nul || (set /p GE=Your GitHub email: & call git config --global user.email "%%GE%%")

if not exist .git git init
git add -A
echo.
echo ===== Files that will be uploaded =====
git status --short
echo =======================================
echo (database, venv, tools, captures and reports are excluded on purpose)
echo.
set /p OK=Type YES to commit and push: 
if /i not "%OK%"=="YES" (echo Cancelled. & pause & exit /b)

git commit -m "MiniSOC - Mini Security Operations Centre" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>" -m "Claude-Session: https://claude.ai/code/session_012CWYVsHfVTkY4qhYCDNsHi"
git branch -M main
git remote remove origin >nul 2>nul
git remote add origin %REPO%
echo.
echo A GitHub sign-in window may open in your browser - sign in there.
git push -u origin main
echo.
if errorlevel 1 (echo Push failed - see the message above.) else (echo Done! Open %REPO:.git=% in your browser.)
pause
