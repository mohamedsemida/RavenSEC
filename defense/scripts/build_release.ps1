<#
.SYNOPSIS
    Builds a RavenSEC Defense release ZIP with checksums.

.DESCRIPTION
    Optionally builds the minifilter driver with MSBuild/WDK when a driver
    solution/project and Visual Studio are available, stages the Python
    application plus installer/scripts/docs, writes SHA256SUMS, and creates
    a ZIP under dist\.

    If the driver cannot be built, the release is clearly marked as a
    monitor-fallback package unless -RequireDriver is given. This script
    never enables test signing and never changes execution policy.
#>
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release',

    [string]$Version = '1.1.14',

    [string]$OutputDir,

    [switch]$SkipDriver,

    [switch]$RequireDriver,

    [string]$PythonPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutputDir) { $OutputDir = Join-Path $RepoRoot 'dist' }
$StageName = "RavenSECDefense-$Version"
$StageDir = Join-Path $OutputDir $StageName
$ZipPath = Join-Path $OutputDir "$StageName.zip"

function Write-Log {
    param([Parameter(Mandatory)][string]$Message, [string]$Level = 'INFO')
    Write-Host ('{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message)
}

function Find-MSBuild {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $install = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild `
            -property installationPath 2>$null
        if ($install) {
            $msbuild = Join-Path $install.Trim() 'MSBuild\Current\Bin\MSBuild.exe'
            if (Test-Path -LiteralPath $msbuild) { return $msbuild }
        }
    }
    $cmd = Get-Command MSBuild.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Test-DriverPackage {
    param([Parameter(Mandatory)][string]$Root)
    $driverDir = Join-Path $Root 'driver'
    if (-not (Test-Path -LiteralPath $driverDir)) { return $false }
    $inf = Get-ChildItem -LiteralPath $driverDir -Recurse -Filter '*.inf' -File -ErrorAction SilentlyContinue
    $sys = Get-ChildItem -LiteralPath $driverDir -Recurse -Filter '*.sys' -File -ErrorAction SilentlyContinue
    return [bool]($inf -and $sys)
}

# --- Validate source layout. ---
foreach ($required in @('src\ravensec_defense', 'installer\install.ps1', 'README.md')) {
    if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot $required))) {
        throw "Release source is incomplete: missing $required."
    }
}

# --- Optional driver build (Windows + VS + WDK only). ---
$driverBuilt = Test-DriverPackage -Root $RepoRoot
if (-not $SkipDriver -and -not $driverBuilt) {
    $solution = Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'driver') -Recurse `
        -Include '*.sln', '*.vcxproj' -File -ErrorAction SilentlyContinue |
        Sort-Object { if ($_.Extension -eq '.sln') { 0 } else { 1 } } |
        Select-Object -First 1
    $msbuild = Find-MSBuild
    if ($solution -and $msbuild) {
        Write-Log "Building driver $($solution.FullName) ($Configuration|x64) with $msbuild."
        & $msbuild $solution.FullName /m /p:Configuration=$Configuration /p:Platform=x64
        if ($LASTEXITCODE -ne 0) { throw "Driver build failed with exit code $LASTEXITCODE." }
        $driverBuilt = Test-DriverPackage -Root $RepoRoot
    } else {
        Write-Log 'Driver solution or MSBuild/WDK not available; cannot build the minifilter here.' 'WARN'
    }
}

if (-not $driverBuilt) {
    if ($RequireDriver) {
        throw 'No built driver .inf/.sys package is available and -RequireDriver was given. Build on Windows with Visual Studio + WDK first.'
    }
    Write-Log 'Packaging WITHOUT a built driver: this release supports monitor fallback only and must not be described as pre-write protection.' 'WARN'
}

# --- Optional Python sanity check. ---
$python = $null
if ($PythonPath) { $python = $PythonPath }
else {
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd) { $python = $cmd.Source }
}
if ($python -and (Test-Path -LiteralPath $python)) {
    Write-Log 'Compiling Python sources as a release sanity check.'
    & $python -m compileall -q (Join-Path $RepoRoot 'src')
    if ($LASTEXITCODE -ne 0) { throw 'Python compileall failed.' }
} else {
    Write-Log 'Python not found; skipping compileall sanity check.' 'WARN'
}

# --- Stage payload. ---
if (Test-Path -LiteralPath $StageDir) { Remove-Item -LiteralPath $StageDir -Recurse -Force }
New-Item -ItemType Directory -Path $StageDir -Force | Out-Null
foreach ($item in @('src', 'config', 'driver', 'docs', 'installer', 'scripts', 'tests', 'README.md', 'START_HERE_AR.md', 'START_HERE_AR.txt', 'CHANGELOG.md', 'VERSION', 'VERIFICATION_REPORT.md', 'pyproject.toml', 'requirements.txt', 'requirements-windows.txt')) {
    $srcItem = Join-Path $RepoRoot $item
    if (Test-Path -LiteralPath $srcItem) {
        Copy-Item -LiteralPath $srcItem -Destination $StageDir -Recurse -Force
    }
}
Get-ChildItem -LiteralPath $RepoRoot -Filter '*.bat' -File -ErrorAction SilentlyContinue | Copy-Item -Destination $StageDir -Force
Get-ChildItem -LiteralPath $StageDir -Recurse -Directory -Filter '__pycache__' -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force
Get-ChildItem -LiteralPath $StageDir -Recurse -File -Filter '*.pyc' -ErrorAction SilentlyContinue |
    Remove-Item -Force

$modeNote = if ($driverBuilt) {
    'Includes a built driver package. Windows VM validation is still required before protection claims.'
} else {
    'MONITOR FALLBACK PACKAGE: no built driver included. No pre-write blocking.'
}
@(
    "RavenSEC Defense $Version"
    "Configuration: $Configuration"
    "Driver package included: $driverBuilt"
    $modeNote
    'Start: START_HERE_AR.txt, then 5_Status_Doctor.bat / 2_Run_Protection.bat.',
    'Install: 6_Install_Service_Admin.bat (elevated). Driver build: 7_Build_Driver.bat.',
    'Verify SHA256SUMS before installation.'
) | Set-Content -LiteralPath (Join-Path $StageDir 'RELEASE.txt') -Encoding UTF8

# --- Checksums + ZIP. ---
$checksumFile = Join-Path $StageDir 'SHA256SUMS'
$lines = Get-ChildItem -LiteralPath $StageDir -Recurse -File |
    Where-Object { $_.FullName -ne $checksumFile } |
    Sort-Object FullName |
    ForEach-Object {
        $relative = $_.FullName.Substring($StageDir.Length + 1) -replace '\\', '/'
        '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $relative
    }
Set-Content -LiteralPath $checksumFile -Value $lines -Encoding ASCII

if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
Compress-Archive -Path $StageDir -DestinationPath $ZipPath -CompressionLevel Optimal
$zipHash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath "$ZipPath.sha256" -Value "$zipHash  $(Split-Path -Leaf $ZipPath)" -Encoding ASCII

Write-Log "Release staged at $StageDir"
Write-Log "Release ZIP: $ZipPath"
Write-Log "ZIP SHA-256: $zipHash"
