$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$python = if (Test-Path ".venv\Scripts\python.exe") { ".\.venv\Scripts\python.exe" } else { "python" }

# Database tests must run against PostgreSQL, never SQLite and never the
# development database.  Derive the test URL from .env when it is not already
# exported by the caller.
if (-not $env:TEST_DATABASE_URL) {
    $envFile = Join-Path $root ".env"
    if (Test-Path $envFile) {
        $config = @{}
        Get-Content $envFile | Where-Object { $_ -match '^\s*([^#=]+)=(.*)$' } | ForEach-Object {
            $config[$Matches[1].Trim()] = $Matches[2].Trim()
        }
        if ($config.ContainsKey("POSTGRES_PASSWORD")) {
            $user = [uri]::EscapeDataString($config["POSTGRES_USER"])
            $pass = [uri]::EscapeDataString($config["POSTGRES_PASSWORD"])
            $port = if ($config.ContainsKey("POSTGRES_PORT")) { $config["POSTGRES_PORT"] } else { "5433" }
            $env:TEST_DATABASE_URL = "postgresql+psycopg://${user}:${pass}@localhost:${port}/llm_firewall_test"
        }
    }
}
if (-not $env:TEST_DATABASE_URL) {
    throw "TEST_DATABASE_URL is required for PostgreSQL tests; see backend/tests/README.md"
}

Write-Host "== backend tests (PostgreSQL: llm_firewall_test) =="
& $python -m pytest backend/tests
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "== frontend build =="
$frontendTmp = Join-Path $root "frontend\.tmp"
New-Item -ItemType Directory -Force $frontendTmp | Out-Null
$env:TEMP = $frontendTmp
$env:TMP = $frontendTmp
Push-Location frontend
try {
    npm run build
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
finally {
    Pop-Location
    Remove-Item -Recurse -Force $frontendTmp -ErrorAction SilentlyContinue
}

Write-Host "== verification passed =="
