# Starts Asset Manager on this computer. First run: creates the Python environment and a private .env file.
param([int]$Port = 8000)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
    & python -m venv (Join-Path $root ".venv")
    if ($LASTEXITCODE -ne 0) { throw "Python 3.12 or newer is needed: https://www.python.org/downloads/" }
}
& $py -c "import fastapi, uvicorn, sqlalchemy, psycopg" 2>$null
if ($LASTEXITCODE -ne 0) {
    & $py -m pip install --disable-pip-version-check -q -r (Join-Path $root "requirements.txt")
    if ($LASTEXITCODE -ne 0) { throw "The packages could not be installed. Check the internet connection." }
}
$envFile = Join-Path $root ".env"
if (-not (Test-Path $envFile)) {
    $password = & $py -c "import secrets; print(secrets.token_urlsafe(12))"
    $text = (Get-Content (Join-Path $root ".env.example") -Raw) -replace "(?m)^DEMO_PASSWORD=.*$", "DEMO_PASSWORD=$password"
    [IO.File]::WriteAllText($envFile, $text)
    Write-Host "Created .env with a new demo password."
}
Write-Host "Open http://localhost:$Port  Users: analyst, infra, app, admin, viewer, and DEMO_LOGIN if set. The password is DEMO_PASSWORD in .env"
& $py -m uvicorn app.main:app --app-dir (Join-Path $root "backend") --host 127.0.0.1 --port $Port
