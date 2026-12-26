# Starts live mode on this computer, next to the demo: own settings (.env.live), own empty database, port 8001.
param([int]$Port = 8001)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "Run scripts/start.ps1 once first. It installs what is needed." }
$envFile = Join-Path $root ".env.live"
if (-not (Test-Path $envFile)) {
    $db = "sqlite:///" + ((Join-Path $root "data\live.db") -replace "\\", "/")
    # 127.0.0.1 only: the demo uses localhost, so the two sign-ins stay apart in the browser.
    $text = (Get-Content (Join-Path $root ".env.example") -Raw) -replace "(?m)^PLATFORM_DATA_MODE=.*$", "PLATFORM_DATA_MODE=LIVE" `
        -replace "(?m)^DATABASE_URL=.*$", "DATABASE_URL=$db" -replace "(?m)^ALLOWED_HOSTS=.*$", "ALLOWED_HOSTS=127.0.0.1"
    [IO.File]::WriteAllText($envFile, $text)
}
$before = $env:ENV_FILE
$env:ENV_FILE = $envFile
Push-Location (Join-Path $root "backend")
try {
    & $py -c "import sys; from sqlalchemy import func, select; from app.main import prepare; from app.core import db; prepare(); c = db.engine().connect(); sys.exit(0 if c.execute(select(func.count()).select_from(db.user)).scalar() else 3)" | Out-Null
    if ($LASTEXITCODE -eq 3) {
        Write-Host "First start: choose a password for the user 'admin'. Nothing is shown while you type."
        & $py -m app.cli create-user admin --name "Administrator" --role admin
        if ($LASTEXITCODE -ne 0) { throw "The user was not created. Run this script again." }
    } elseif ($LASTEXITCODE -ne 0) { throw "Live mode could not start. The reason is shown above." }
    Write-Host "Open http://127.0.0.1:$Port and sign in as admin. Press Ctrl+C here to stop."
    & $py -m uvicorn app.main:app --host 127.0.0.1 --port $Port
} finally { Pop-Location; $env:ENV_FILE = $before }
