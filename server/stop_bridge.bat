@echo off
REM Muse Bridge — stop the relay and the Windows agent.
taskkill /FI "WINDOWTITLE eq muse-bridge relay" /F >nul 2>&1
taskkill /FI "WINDOWTITLE eq muse-bridge agent" /F >nul 2>&1
REM Kill anything still listening on 8765 (leftover relay).
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":8765" ^| findstr "LISTENING"') do taskkill /F /PID %%a >nul 2>&1
echo Bridge stopped.
