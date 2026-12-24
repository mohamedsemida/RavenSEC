<#
.SYNOPSIS
    Uninstalls RavenSEC Defense.

.DESCRIPTION
    Stops and deletes the Windows service, unloads the minifilter, removes
    the application directory and registry parameters. Data under ProgramData
    (configuration, API token, logs, vault, canaries, quarantine) is preserved
    by default for review/recovery.

    Use -RemoveData for authorized full removal and -RemoveDriver to also
    remove the driver package from the Windows driver store when it can be
    identified. This script never changes boot/test-signing policy or
    execution policy.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'RavenSECDefense'),

    [string]$DataDir = (Join-Path $env:ProgramData 'RavenSECDefense'),

    [string]$ServiceName = 'RavenSECDefense',

    [string]$FilterName = 'RavenSecFilter',

    [switch]$RemoveData,

    [switch]$RemoveDriver,

    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    Write-Host ('{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message)
}

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator rights are required. Re-run from an elevated PowerShell session.'
    }
}

function Assert-SafeRemovalPath {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedLeaf
    )
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $leaf = Split-Path -Leaf $full
    if ($leaf -ne $ExpectedLeaf) {
        throw "Refusing to remove unexpected path '$full' (expected leaf '$ExpectedLeaf')."
    }
    $root = [IO.Path]::GetPathRoot($full).TrimEnd('\')
    if ($full -eq $root -or $full.Length -lt 10) {
        throw "Refusing to remove unsafe path '$full'."
    }
    return $full
}

Assert-Administrator

# Prefer recorded install locations when parameters were left at defaults.
$appKey = 'HKLM:\SOFTWARE\RavenSECDefense'
if (Test-Path -LiteralPath $appKey) {
    $recorded = Get-ItemProperty -LiteralPath $appKey -ErrorAction SilentlyContinue
    if ($recorded) {
        if (-not $PSBoundParameters.ContainsKey('InstallDir') -and $recorded.InstallDir) {
            $InstallDir = [string]$recorded.InstallDir
        }
        if (-not $PSBoundParameters.ContainsKey('DataDir') -and $recorded.DataDir) {
            $DataDir = [string]$recorded.DataDir
        }
        if (-not $PSBoundParameters.ContainsKey('ServiceName') -and $recorded.ServiceName) {
            $ServiceName = [string]$recorded.ServiceName
        }
        if (-not $PSBoundParameters.ContainsKey('FilterName') -and $recorded.FilterName) {
            $FilterName = [string]$recorded.FilterName
        }
    }
}

$InstallDir = Assert-SafeRemovalPath -Path $InstallDir -ExpectedLeaf 'RavenSECDefense'
$DataDir = Assert-SafeRemovalPath -Path $DataDir -ExpectedLeaf 'RavenSECDefense'

if ($RemoveData -and -not $Force) {
    $answer = Read-Host "Remove ALL RavenSEC data including vault, logs, quarantine and API token at $DataDir? Type REMOVE to continue"
    if ($answer -ne 'REMOVE') {
        Write-Log 'Data removal not confirmed; uninstall cancelled.' 'WARN'
        return
    }
}

# --- Stop and delete the service. ---
$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($service) {
    if ($service.Status -ne 'Stopped') {
        if ($PSCmdlet.ShouldProcess($ServiceName, 'Stop Windows service')) {
            Write-Log "Stopping service $ServiceName."
            Stop-Service -Name $ServiceName -Force
            $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        }
    }
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Delete Windows service')) {
        & sc.exe delete $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Log "sc.exe delete returned $LASTEXITCODE; the service may be marked for deletion until reboot." 'WARN'
        } else {
            Write-Log "Service $ServiceName deleted."
        }
    }
} else {
    Write-Log "Service $ServiceName not found; continuing." 'WARN'
}

# --- Unload the minifilter; optionally remove its driver package. ---
try {
    $filters = & fltmc.exe filters 2>$null
    if ($filters -match [regex]::Escape($FilterName)) {
        if ($PSCmdlet.ShouldProcess($FilterName, 'Unload minifilter')) {
            & fltmc.exe unload $FilterName | Out-Null
            if ($LASTEXITCODE -ne 0) {
                Write-Log "fltmc unload returned $LASTEXITCODE; a reboot may be required to fully unload the filter." 'WARN'
            } else {
                Write-Log "Minifilter $FilterName unloaded."
            }
        }
    } else {
        Write-Log "Minifilter $FilterName is not loaded."
    }
} catch {
    Write-Log "Could not query/unload minifilter: $($_.Exception.Message)" 'WARN'
}

if ($RemoveDriver) {
    try {
        $drivers = & pnputil.exe /enum-drivers 2>$null
        $published = $null
        $current = $null
        foreach ($line in $drivers) {
            if ($line -match 'Published Name:\s*(oem\d+\.inf)') { $current = $Matches[1] }
            if ($current -and $line -match 'RavenSec|RavenSEC') { $published = $current }
        }
        if ($published) {
            if ($PSCmdlet.ShouldProcess($published, 'Remove driver package from driver store')) {
                & pnputil.exe /delete-driver $published /uninstall
                if ($LASTEXITCODE -ne 0) {
                    Write-Log "pnputil delete-driver returned $LASTEXITCODE; remove $published manually if required." 'WARN'
                } else {
                    Write-Log "Driver package $published removed."
                }
            }
        } else {
            Write-Log 'No RavenSEC driver package identified in the driver store; nothing removed.' 'WARN'
        }
    } catch {
        Write-Log "Driver package removal failed: $($_.Exception.Message)" 'WARN'
    }
}

# --- Remove application files. ---
if (Test-Path -LiteralPath $InstallDir) {
    if ($PSCmdlet.ShouldProcess($InstallDir, 'Remove application directory')) {
        Remove-Item -LiteralPath $InstallDir -Recurse -Force
        Write-Log "Removed application directory $InstallDir."
    }
}

# --- Registry parameters. ---
if (Test-Path -LiteralPath $appKey) {
    if ($PSCmdlet.ShouldProcess($appKey, 'Remove registry parameters')) {
        Remove-Item -LiteralPath $appKey -Recurse -Force
        Write-Log 'Removed HKLM\SOFTWARE\RavenSECDefense.'
    }
}

# --- Data: preserve unless explicitly authorized. ---
if ($RemoveData) {
    if (Test-Path -LiteralPath $DataDir) {
        if ($PSCmdlet.ShouldProcess($DataDir, 'Remove ALL RavenSEC data')) {
            Remove-Item -LiteralPath $DataDir -Recurse -Force
            Write-Log "Removed data directory $DataDir (configuration, token, logs, vault, canaries, quarantine)."
        }
    }
} else {
    Write-Log "Data preserved at $DataDir. Re-run with -RemoveData for authorized full removal."
}

Write-Log 'RavenSEC Defense uninstall complete. Reboot if the filter/service was marked for deletion.'
