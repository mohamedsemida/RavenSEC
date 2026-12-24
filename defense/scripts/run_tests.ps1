<#
.SYNOPSIS
    Runs RavenSEC Defense Python compile checks and tests on Windows.
#>
[CmdletBinding()]
param(
    [string]$PythonPath,
    [switch]$SkipCompile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$python = $PythonPath
if (-not $python) {
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd) { $python = $cmd.Source }
}
if (-not $python -or -not (Test-Path -LiteralPath $python)) {
    throw 'Python was not found. Install Python 3.11+ or pass -PythonPath.'
}

$env:PYTHONPATH = Join-Path $RepoRoot 'src'
Write-Host "Using Python: $python"
& $python --version

if (-not $SkipCompile) {
    Write-Host 'Compiling Python sources...'
    & $python -m compileall -q (Join-Path $RepoRoot 'src') (Join-Path $RepoRoot 'tests')
    if ($LASTEXITCODE -ne 0) { throw "compileall failed with exit code $LASTEXITCODE." }
}

$testsDir = Join-Path $RepoRoot 'tests'
if (-not (Test-Path -LiteralPath $testsDir)) {
    throw "Tests directory not found: $testsDir"
}

& $python -c "import pytest" 2>$null
if ($LASTEXITCODE -eq 0) {
    Write-Host 'Running pytest...'
    & $python -m pytest $testsDir -q
} else {
    Write-Host 'pytest not available; running unittest discovery...'
    & $python -m unittest discover -s $testsDir -v
}
if ($LASTEXITCODE -ne 0) { throw "Tests failed with exit code $LASTEXITCODE." }
Write-Host 'All Python checks passed.'
