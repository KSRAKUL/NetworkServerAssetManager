@echo off
title Asset Manager - demo
cd /d "%~dp0"
echo Starting demo. Keep this window open while you use it. Close it to stop.
start "" /min powershell -NoProfile -WindowStyle Hidden -Command "for ($i=0; $i -lt 180; $i++) { try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 http://127.0.0.1:8000/health/live | Out-Null; Start-Process 'http://localhost:8000'; break } catch { Start-Sleep 1 } }"
powershell -NoProfile -ExecutionPolicy Bypass -File "scripts\start.ps1"
echo.
echo It has stopped. Any reason is shown above. If the port is already in use, it is running in another window.
pause
