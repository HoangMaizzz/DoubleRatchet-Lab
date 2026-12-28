param(
    [switch]$Production,
    [ValidateRange(1,65535)][int]$Port = 8000
)

$ErrorActionPreference = "Stop"
$MonitorRoot = $PSScriptRoot
$RepoRoot = (Resolve-Path (Join-Path $MonitorRoot "..")).Path
$VenvPython = Join-Path $MonitorRoot ".venv\Scripts\python.exe"
if (!(Test-Path -LiteralPath $VenvPython)) {
    throw "Run demo-monitor\setup.ps1 before starting the Observatory."
}
$env:PYTHONPATH = (Join-Path $RepoRoot "project2\src") + [IO.Path]::PathSeparator + $MonitorRoot
if (!$env:APP_MODE) { $env:APP_MODE = "local" }
if ($Production) {
    if (!(Test-Path -LiteralPath (Join-Path $MonitorRoot "frontend\dist\index.html"))) {
        throw "Build the frontend with npm --prefix demo-monitor/frontend run build first."
    }
    $ErrorActionPreference = "Continue"
    & $VenvPython -B -m uvicorn app:app --app-dir $RepoRoot --host 127.0.0.1 --port $Port
} else {
    $ErrorActionPreference = "Continue"
    & $VenvPython -B -m uvicorn backend.api:app --app-dir $MonitorRoot --host 127.0.0.1 --port $Port --reload
}
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
