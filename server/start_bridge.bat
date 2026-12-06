@echo off
REM Muse Bridge — start the relay and the Windows agent.
REM Two minimized windows will open; do not close them while the bridge is in use.
REM First run: a strong token is generated into bridge_config.json and printed
REM once in the relay window — copy it to the client as BRIDGE_TK.
cd /d %~dp0
start "muse-bridge relay" /min python relay_server.py
timeout /t 2 /nobreak >nul
start "muse-bridge agent" /min python windows_agent.py
echo Bridge started: relay + agent running in two minimized windows.
echo Check health: curl http://127.0.0.1:8765/health
echo Stop with stop_bridge.bat
