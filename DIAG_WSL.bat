@echo off
cd /d "%~dp0"
set MINISOC_NO_FEEDS=1
"venv\Scripts\python.exe" -c "import shutil,subprocess;from core.tool_manager import ToolManager,wsl_enabled;from core.config import TOOLS_DIR;t=ToolManager();print('wsl=',shutil.which('wsl'),'enabled=',wsl_enabled(),'marker=',(TOOLS_DIR/'.use_wsl').exists());print('lookup=',t._wsl_lookup());cp=subprocess.run(['wsl','-d','kali-linux','-u','root','--','sh','-c','command -v nikto; echo rc=$?'],capture_output=True,timeout=90);print('raw=',cp.returncode,cp.stdout[:300],cp.stderr[:300]);print(t.detect('nikto'))" > logs\diag_wsl.log 2>&1
type logs\diag_wsl.log
