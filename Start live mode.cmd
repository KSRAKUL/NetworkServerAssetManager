@echo off
title Asset Manager - live mode
cd /d "%~dp0"
echo Starting live mode. Keep this window open while you use it. Close it to stop.
start "" /min powershell -NoProfile -WindowStyle Hidden -Command "for ($i=0; $i -lt 180; $i++) { try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 http://127.0.0.1:8001/health/live | Out-Null; Start-Process 'http://127.0.0.1:8001'; break } catch { Start-Sleep 1 } }"
powershell -NoProfile -ExecutionPolicy Bypass -File "scripts\start-live.ps1"
echo.
echo It has stopped. Any reason is shown above. If the port is already in use, it is running in another window.
pause
