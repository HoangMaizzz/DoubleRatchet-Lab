param(
    [string]$PythonPath
)

$ErrorActionPreference = "Stop"
$MonitorRoot = $PSScriptRoot
$VenvPython = Join-Path $MonitorRoot ".venv\Scripts\python.exe"

if (!(Test-Path -LiteralPath $VenvPython)) {
    $candidates = @()
    if ($PythonPath) {
        $candidates += $PythonPath
    } else {
        # py -0p lists registered uv interpreters by company-qualified name,
        # even where a short selector such as py -3.12 does not resolve.
        $launcher = Get-Command py -ErrorAction SilentlyContinue
        if ($launcher) {
            $candidates += @(& $launcher.Source -0p 2>$null | ForEach-Object {
                if ($_ -match '([A-Za-z]:\\.*python\.exe)\s*$') { $Matches[1] }
            })
        }
        $uvRoot = Join-Path $env:APPDATA "uv\python"
        if (Test-Path -LiteralPath $uvRoot) {
            $candidates += @(Get-ChildItem -LiteralPath $uvRoot -Directory |
                Where-Object { $_.Name -match '^cpython-3\.(12|14)\.' } |
                ForEach-Object { Join-Path $_.FullName "python.exe" })
        }
        $python = Get-Command python -ErrorAction SilentlyContinue
        if ($python -and $python.Source -notlike "*\WindowsApps\*") {
            $candidates += $python.Source
        }
    }
    $available = @()
    foreach ($candidate in ($candidates | Select-Object -Unique)) {
        if (!(Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        $version = & $candidate -c "import sys; print('.'.join(map(str, sys.version_info[:2])))"
        if ($LASTEXITCODE -eq 0 -and $version -in @("3.12", "3.14")) {
            $available += [PSCustomObject]@{ Path = $candidate; Version = $version }
        }
    }
    $selected = $available | Sort-Object Version | Select-Object -First 1
    if (!$selected) {
        throw "Python 3.12 or 3.14 was not found. Pass an existing interpreter with -PythonPath."
    }
    Write-Host "Creating Observatory environment with Python $($selected.Version)"
    & $selected.Path -m venv (Join-Path $MonitorRoot ".venv")
    if ($LASTEXITCODE -ne 0) { throw "Virtual environment creation failed." }
} else {
    $version = & $VenvPython -c "import sys; print('.'.join(map(str, sys.version_info[:2])))"
    if ($LASTEXITCODE -ne 0 -or $version -notin @("3.12", "3.14")) {
        throw "The existing demo-monitor/.venv requires Python 3.12 or 3.14."
    }
    Write-Host "Using existing Observatory virtual environment (Python $version)"
}

# Windows PowerShell can treat ordinary native stderr progress/warnings as
# terminating errors under Stop, particularly when output is redirected.
$ErrorActionPreference = "Continue"
& $VenvPython -m pip --disable-pip-version-check install -r (Join-Path $MonitorRoot "backend\requirements-dev.txt")
$installExit = $LASTEXITCODE
$ErrorActionPreference = "Stop"
if ($installExit -ne 0) { throw "Dependency installation failed." }
Write-Host "Setup complete. Start the API with demo-monitor\run.ps1."
