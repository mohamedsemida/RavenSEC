<#
.SYNOPSIS
    Installs or upgrades RavenSEC Defense on Windows.

.DESCRIPTION
    Copies the application to Program Files, creates protected data
    directories under ProgramData, generates/preserves the API token,
    registers the RavenSECDefense Windows service running
    "python -m ravensec_defense --config <config> service", and installs/loads the minifilter
    driver when a .inf/.sys package is present under driver\.

    This script never enables test signing, never changes execution policy,
    and never exposes the API beyond localhost. Run it from an elevated
    PowerShell session under an approved execution policy (sign the script
    for real distribution).

.PARAMETER Mode
    monitor  = fallback user-mode monitoring (no pre-write blocking claim)
    enforce  = full driver enforcement (driver required unless -AllowFallback)
    failclosed = enforce with fail-closed protected roots

.PARAMETER AllowFallback
    If the driver cannot be installed/loaded, continue in monitor mode with
    a clear warning instead of rolling back.

.PARAMETER SkipDriver
    Do not attempt driver installation even if a package is present.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('monitor', 'enforce', 'failclosed')]
    [string]$Mode = 'enforce',

    [string]$SourcePath,

    [string]$InstallDir = (Join-Path $env:ProgramFiles 'RavenSECDefense'),

    [string]$DataDir = (Join-Path $env:ProgramData 'RavenSECDefense'),

    [string]$PythonPath,

    [string]$ServiceName = 'RavenSECDefense',

    [string]$FilterName = 'RavenSecFilter',

    [switch]$SkipDriver,

    [switch]$AllowFallback,

    [switch]$SkipServiceStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:LogFile = $null
$script:Rollback = [System.Collections.Generic.List[scriptblock]]::new()
$script:DriverLoaded = $false
$script:ServiceCreated = $false

function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line
    if ($script:LogFile) {
        try { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 } catch { }
    }
}

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator rights are required. Re-run from an elevated PowerShell session.'
    }
}

function Assert-WindowsVersion {
    $os = Get-CimInstance Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    Write-Log "Detected $($os.Caption) build $build."
    if ($build -lt 19041) {
        throw "Unsupported Windows build $build. RavenSEC Defense requires Windows 10 build 19041 or later (or Windows 11)."
    }
}

function Resolve-Python {
    param([string]$Requested)
    $candidates = @()
    if ($Requested) { $candidates += $Requested }
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd) { $candidates += $cmd.Source }
    $py = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($py) {
        try {
            $resolved = & $py.Source -3 -c "import sys; print(sys.executable)" 2>$null
            if ($resolved) { $candidates += $resolved.Trim() }
        } catch { }
    }
    foreach ($base in @("$env:LOCALAPPDATA\Programs\Python", "$env:LOCALAPPDATA\python", "$env:ProgramFiles\Python313", "$env:ProgramFiles\Python312", "$env:ProgramFiles\Python311")) {
        if (Test-Path -LiteralPath $base) {
            Get-ChildItem -LiteralPath $base -Recurse -Filter 'python.exe' -File -ErrorAction SilentlyContinue |
                ForEach-Object { $candidates += $_.FullName }
        }
    }
    foreach ($candidate in ($candidates | Select-Object -Unique | Sort-Object { $_ -match 'WindowsApps' })) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) {
            $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            try { $version = & $candidate -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null }
            catch { $version = $null }
            finally { $ErrorActionPreference = $prevEap }
            if ($LASTEXITCODE -eq 0 -and $version) {
                $parts = $version.Trim().Split('.')
                if ([int]$parts[0] -gt 3 -or ([int]$parts[0] -eq 3 -and [int]$parts[1] -ge 11)) {
                    Write-Log "Using Python $version at $candidate."
                    return $candidate
                }
                Write-Log "Ignoring Python $version at $candidate (3.11+ required)." 'WARN'
            }
        }
    }
    throw 'Python 3.11+ was not found. Install Python or pass -PythonPath to python.exe.'
}

function Set-ProtectedAcl {
    param(
        [Parameter(Mandatory)][string]$Path,
        [switch]$AllowUsersRead
    )
    # SYSTEM + Administrators full control; optionally Users read-only (logs).
    & icacls.exe $Path /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to set ACL on $Path." }
    if ($AllowUsersRead) {
        & icacls.exe $Path /grant 'Users:(OI)(CI)RX' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed to grant read ACL on $Path." }
    }
}

function Get-TestSigningState {
    try {
        $output = & bcdedit.exe /enum '{current}' 2>$null
        if ($output -match 'testsigning\s+Yes') { return $true }
        return $false
    } catch {
        return $null
    }
}

function Find-DriverPackage {
    param([Parameter(Mandatory)][string]$Root)
    $driverDir = Join-Path $Root 'driver'
    if (-not (Test-Path -LiteralPath $driverDir)) { return $null }
    $infs = @(Get-ChildItem -LiteralPath $driverDir -Recurse -Filter '*.inf' -File -ErrorAction SilentlyContinue)
    foreach ($inf in $infs) {
        $sys = Get-ChildItem -LiteralPath $inf.DirectoryName -Filter '*.sys' -File -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($sys) {
            # Prefer x64 Release packages when several exist.
            $score = 0
            if ($inf.FullName -match 'x64') { $score += 2 }
            if ($inf.FullName -match 'Release') { $score += 1 }
            [pscustomobject]@{ Inf = $inf.FullName; Sys = $sys.FullName; Score = $score }
        }
    }
}

function Invoke-Rollback {
    Write-Log 'Rolling back installation changes (data directory is preserved).' 'WARN'
    for ($i = $script:Rollback.Count - 1; $i -ge 0; $i--) {
        try { & $script:Rollback[$i] } catch { Write-Log "Rollback step failed: $($_.Exception.Message)" 'WARN' }
    }
}

try {
    Assert-Administrator
    Assert-WindowsVersion

    if (-not $SourcePath) { $SourcePath = Split-Path -Parent $PSScriptRoot }
    $SourcePath = (Resolve-Path -LiteralPath $SourcePath).Path
    foreach ($required in @('src\ravensec_defense')) {
        if (-not (Test-Path -LiteralPath (Join-Path $SourcePath $required))) {
            throw "Source layout is incomplete: missing $required under $SourcePath."
        }
    }
    $python = Resolve-Python -Requested $PythonPath
    $effectiveMode = $Mode

    # --- Data directories first so logging/token survive app rollback. ---
    $subDirs = @('config', 'data', 'logs', 'vault', 'canaries', 'quarantine')
    if ($PSCmdlet.ShouldProcess($DataDir, 'Create protected data directories')) {
        New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
        foreach ($sub in $subDirs) {
            New-Item -ItemType Directory -Path (Join-Path $DataDir $sub) -Force | Out-Null
        }
        Set-ProtectedAcl -Path $DataDir
        foreach ($sub in $subDirs) {
            if ($sub -eq 'logs') {
                Set-ProtectedAcl -Path (Join-Path $DataDir $sub) -AllowUsersRead
            } else {
                Set-ProtectedAcl -Path (Join-Path $DataDir $sub)
            }
        }
    }
    $script:LogFile = Join-Path $DataDir 'logs\install.log'
    Write-Log "Installing RavenSEC Defense (requested mode: $Mode) from $SourcePath."

    # --- API token: generate once, preserve on upgrade. ---
    $tokenFile = Join-Path $DataDir 'api-token.txt'
    if (-not (Test-Path -LiteralPath $tokenFile)) {
        if ($PSCmdlet.ShouldProcess($tokenFile, 'Generate API token')) {
            $bytes = [byte[]]::new(32)
            $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
            try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
            $token = [Convert]::ToBase64String($bytes)
            Set-Content -LiteralPath $tokenFile -Value $token -Encoding ASCII -NoNewline
            & icacls.exe $tokenFile /inheritance:r /grant:r 'SYSTEM:F' 'Administrators:F' | Out-Null
            Write-Log 'Generated a new API token (value not logged).'
        }
    } else {
        Write-Log 'Preserving existing API token.'
    }

    # --- Configuration: generate Windows defaults if absent; on upgrade,
    # preserve operator settings and only refresh mode/state/token wiring. ---
    $configTarget = Join-Path $DataDir 'config\config.json'
    if (-not (Test-Path -LiteralPath $configTarget)) {
        if ($PSCmdlet.ShouldProcess($configTarget, 'Generate default configuration')) {
            $env:PYTHONPATH = Join-Path $SourcePath 'src'
            & $python -m ravensec_defense init-config $configTarget
            if ($LASTEXITCODE -ne 0) { throw 'Failed to generate default configuration.' }
            Write-Log 'Generated default configuration.'
        }
    } else {
        Write-Log 'Preserving existing configuration (mode/state/token wiring refreshed below).'
    }

    # --- Application payload with upgrade backup for rollback. ---
    $backupDir = $null
    if (Test-Path -LiteralPath $InstallDir) {
        $backupDir = '{0}.backup-{1}' -f $InstallDir, (Get-Date -Format 'yyyyMMddHHmmss')
        if ($PSCmdlet.ShouldProcess($InstallDir, "Back up existing install to $backupDir")) {
            Move-Item -LiteralPath $InstallDir -Destination $backupDir
            $script:Rollback.Add({
                if (Test-Path -LiteralPath $InstallDir) { Remove-Item -LiteralPath $InstallDir -Recurse -Force }
                if ($backupDir -and (Test-Path -LiteralPath $backupDir)) {
                    Move-Item -LiteralPath $backupDir -Destination $InstallDir
                }
            }.GetNewClosure())
        }
    } else {
        $script:Rollback.Add({
            if (Test-Path -LiteralPath $InstallDir) { Remove-Item -LiteralPath $InstallDir -Recurse -Force }
        }.GetNewClosure())
    }

    if ($PSCmdlet.ShouldProcess($InstallDir, 'Copy application payload')) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        foreach ($item in @('src', 'config', 'docs', 'installer', 'scripts', 'tests', 'README.md', 'START_HERE_AR.md', 'START_HERE_AR.txt', 'CHANGELOG.md', 'VERSION', 'VERIFICATION_REPORT.md', 'pyproject.toml', 'requirements.txt', 'requirements-windows.txt')) {
            $srcItem = Join-Path $SourcePath $item
            if (Test-Path -LiteralPath $srcItem) {
                Copy-Item -LiteralPath $srcItem -Destination $InstallDir -Recurse -Force
            }
        }
        Get-ChildItem -LiteralPath $SourcePath -Filter '*.bat' -File -ErrorAction SilentlyContinue |
            Copy-Item -Destination $InstallDir -Force
        # Driver package is copied when present so repair/reinstall is possible.
        $driverSrc = Join-Path $SourcePath 'driver'
        if (Test-Path -LiteralPath $driverSrc) {
            Copy-Item -LiteralPath $driverSrc -Destination $InstallDir -Recurse -Force
        }
        Get-ChildItem -LiteralPath $InstallDir -Recurse -Directory -Filter '__pycache__' -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force
        Set-ProtectedAcl -Path $InstallDir -AllowUsersRead
        Write-Log "Application installed to $InstallDir."
    }

    # --- Registry parameters (app + driver service). ---
    if ($PSCmdlet.ShouldProcess('HKLM\SOFTWARE\RavenSECDefense', 'Write installation parameters')) {
        $appKey = 'HKLM:\SOFTWARE\RavenSECDefense'
        New-Item -Path $appKey -Force | Out-Null
        New-ItemProperty -Path $appKey -Name 'InstallDir' -Value $InstallDir -Force | Out-Null
        New-ItemProperty -Path $appKey -Name 'DataDir' -Value $DataDir -Force | Out-Null
        New-ItemProperty -Path $appKey -Name 'PythonPath' -Value $python -Force | Out-Null
        New-ItemProperty -Path $appKey -Name 'Mode' -Value $effectiveMode -Force | Out-Null
        New-ItemProperty -Path $appKey -Name 'ServiceName' -Value $ServiceName -Force | Out-Null
        New-ItemProperty -Path $appKey -Name 'FilterName' -Value $FilterName -Force | Out-Null
    }

    # Wire the JSON configuration to this installation: mode names match
    # DefenseConfig (monitor_only|enforce|fail_closed), state lives under
    # DataDir (vault/logs/canaries/quarantine derive from it), and the API
    # token matches the protected token file. Other operator settings and
    # allowlist entries are preserved.
    if (Test-Path -LiteralPath $configTarget) {
        $configMode = switch ($effectiveMode) {
            'monitor'    { 'monitor_only' }
            'failclosed' { 'fail_closed' }
            default      { 'enforce' }
        }
        $cfg = Get-Content -LiteralPath $configTarget -Raw | ConvertFrom-Json
        $cfg.mode = $configMode
        $cfg.state_dir = $DataDir
        # Whole-device service coverage: known data folders for every
        # user profile on the system drive, Public folders, and the
        # root of every non-system fixed drive (protected-extension
        # files elsewhere on C: are covered by extension policy;
        # Windows/system folders are excluded).
        $knownFolders = @('Documents','Desktop','Pictures','Downloads','Music','Videos','OneDrive','Dropbox','Google Drive')
        $roots = @()
        $usersDir = Join-Path $env:SystemDrive 'Users'
        if (Test-Path -LiteralPath $usersDir) {
            foreach ($profile in Get-ChildItem -LiteralPath $usersDir -Directory -ErrorAction SilentlyContinue) {
                if ($profile.Name -in @('Default','Default User','All Users')) { continue }
                foreach ($folder in $knownFolders) {
                    $candidate = Join-Path $profile.FullName $folder
                    if (Test-Path -LiteralPath $candidate) { $roots += $candidate }
                }
            }
        }
        $fixedDrives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' |
            ForEach-Object { $_.DeviceID + '\' })
        foreach ($drive in $fixedDrives) {
            if ($drive -ne ($env:SystemDrive + '\')) { $roots += $drive }
        }
        if ($roots) { $cfg.protected_roots = @($roots | Select-Object -Unique) }
        $cfg | Add-Member -NotePropertyName coverage_mode -NotePropertyValue 'whole_device' -Force
        $cfg | Add-Member -NotePropertyName protect_extensions_everywhere -NotePropertyValue $true -Force
        $cfg | Add-Member -NotePropertyName excluded_roots -NotePropertyValue @('%SystemRoot%','%ProgramFiles%','%ProgramFiles(x86)%','%ProgramData%\Microsoft','C:\Recovery','C:\$Recycle.Bin','C:\System Volume Information','C:\EFI') -Force
        if (Test-Path -LiteralPath $tokenFile) {
            $cfg.api_token = (Get-Content -LiteralPath $tokenFile -Raw).Trim()
        }
        $cfg.api_host = '127.0.0.1'
        $cfg | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $configTarget -Encoding UTF8
        & icacls.exe $configTarget /inheritance:r /grant:r 'SYSTEM:F' 'Administrators:F' | Out-Null
        Write-Log "Configuration wired: mode=$configMode, state_dir=$DataDir."
    }


    # --- Driver install/load (full mode). ---
    $wantDriver = (-not $SkipDriver) -and ($Mode -ne 'monitor')
    if ($wantDriver) {
        $packages = @(Find-DriverPackage -Root $SourcePath | Sort-Object Score -Descending)
        if ($packages.Count -eq 0) {
            $msg = 'No driver .inf/.sys package found under driver\. Pre-write blocking is NOT active.'
            if ($AllowFallback) {
                Write-Log "$msg Continuing in monitor fallback because -AllowFallback was given." 'WARN'
                $effectiveMode = 'monitor'
            } else {
                throw "$msg Build the driver with the WDK, or re-run with -Mode monitor / -AllowFallback."
            }
        } else {
            $pkg = $packages[0]
            $testSigning = Get-TestSigningState
            if ($testSigning -eq $false) {
                Write-Log 'Test signing appears to be OFF. An unsigned/test-signed lab driver will fail to load. This installer will not enable test signing; do that deliberately inside an isolated VM per Microsoft guidance if appropriate.' 'WARN'
            }
            try {
                if ($PSCmdlet.ShouldProcess($pkg.Inf, 'Install driver package with pnputil')) {
                    Write-Log "Installing driver package $($pkg.Inf)."
                    & pnputil.exe /add-driver $pkg.Inf /install
                    # 259 = package added, no matching device to install on
                    # (expected for a file-system minifilter).
                    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 259) { throw "pnputil failed with exit code $LASTEXITCODE." }
                    Write-Log "Driver package staged (pnputil exit $LASTEXITCODE)."
                    # A minifilter has no PnP device, so pnputil only stages
                    # the package; InstallHinfSection creates the service.
                    & rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 132 $pkg.Inf
                    Start-Sleep -Seconds 2
                    $svc = Get-Service -Name $FilterName -ErrorAction SilentlyContinue
                    if (-not $svc) { throw "Driver service '$FilterName' was not created by INF install." }
                    Write-Log "Driver service '$FilterName' created." 
                }
                # Driver service parameters.
                $driverKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$FilterName\Parameters"
                New-Item -Path $driverKey -Force | Out-Null
                $modeValue = if ($Mode -eq 'failclosed') { 2 } else { 1 }
                New-ItemProperty -Path $driverKey -Name 'Mode' -Value $modeValue -PropertyType DWord -Force | Out-Null
                New-ItemProperty -Path $driverKey -Name 'DataDir' -Value $DataDir -Force | Out-Null
                New-ItemProperty -Path $driverKey -Name 'InstallDir' -Value $InstallDir -Force | Out-Null
                New-ItemProperty -Path $driverKey -Name 'DefenseRoot' -Value $DataDir -PropertyType String -Force | Out-Null
                New-ItemProperty -Path $driverKey -Name 'VaultRoot' -Value (Join-Path $DataDir 'vault') -PropertyType String -Force | Out-Null
                New-ItemProperty -Path $driverKey -Name 'ServiceRoot' -Value (Split-Path -Parent $python) -PropertyType String -Force | Out-Null
                New-ItemProperty -Path $driverKey -Name 'RequireServicePath' -Value 1 -PropertyType DWord -Force | Out-Null
                # Whole-device coverage: the Users tree of every fixed
                # volume (all profiles), plus the install/data dirs.
                # Protected-extension files elsewhere on fixed volumes
                # are flagged by the filter's own classification;
                # Windows/system folders are excluded there and in the
                # service policy. Dummy files are canaries/tests only.
                $fixedDrives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' |
                    ForEach-Object { $_.DeviceID + '\' })
                if (-not $fixedDrives) { $fixedDrives = @($env:SystemDrive + '\') }
                $protectedRoots = @($fixedDrives | ForEach-Object { Join-Path $_ 'Users' }) +
                    @($InstallDir, $DataDir)
                New-ItemProperty -Path $driverKey -Name 'ProtectedRoots' -Value $protectedRoots -PropertyType MultiString -Force | Out-Null
                # 328010 collides with Windows Defender's WdFilter in the VM;
                # use a free altitude in the FSFilter Anti-Virus range.
                $instanceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$FilterName\Instances\$FilterName Instance"
                New-Item -Path $instanceKey -Force | Out-Null
                New-ItemProperty -Path $instanceKey -Name 'Altitude' -Value '328020' -PropertyType String -Force | Out-Null
                New-ItemProperty -Path $instanceKey -Name 'Flags' -Value 0 -PropertyType DWord -Force | Out-Null
                $instancesKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$FilterName\Instances"
                New-ItemProperty -Path $instancesKey -Name 'DefaultInstance' -Value "$FilterName Instance" -PropertyType String -Force | Out-Null

                if ($PSCmdlet.ShouldProcess($FilterName, 'Load minifilter with fltmc')) {
                    $loaded = (& fltmc.exe filters 2>$null) -match $FilterName
                    if (-not $loaded) {
                        & fltmc.exe load $FilterName
                        if ($LASTEXITCODE -ne 0) {
                            $loaded = (& fltmc.exe filters 2>$null) -match $FilterName
                            if (-not $loaded) { throw "fltmc load failed with exit code $LASTEXITCODE." }
                            Write-Log "Minifilter '$FilterName' already loaded (altitude instance exists)."
                        }
                    } else {
                        Write-Log "Minifilter '$FilterName' already loaded."
                    }
                    $script:DriverLoaded = $true
                    $script:Rollback.Add({
                        & fltmc.exe unload $FilterName 2>$null | Out-Null
                    }.GetNewClosure())
                    Write-Log "Minifilter '$FilterName' loaded."
                }
            } catch {
                if ($AllowFallback) {
                    Write-Log "Driver install/load failed: $($_.Exception.Message) Continuing in monitor fallback because -AllowFallback was given. Pre-write blocking is NOT active." 'WARN'
                    $effectiveMode = 'monitor'
                } else {
                    throw
                }
            }
        }
    } elseif ($Mode -eq 'monitor' -or $SkipDriver) {
        Write-Log 'Monitor fallback selected: user-mode detection/response only, no pre-write blocking claim.' 'WARN'
        $effectiveMode = 'monitor'
    }

    # Record the effective mode after any fallback decision.
    New-ItemProperty -Path 'HKLM:\SOFTWARE\RavenSECDefense' -Name 'Mode' -Value $effectiveMode -Force | Out-Null

    # --- Windows service running the Python module. ---
    $srcDir = Join-Path $InstallDir 'src'
    $configPath = Join-Path $DataDir 'config\config.json'
    # Global --config precedes the subcommand; 'service' hosts under the SCM
    # via the native SCM entry point in service.py (no pywin32 required).
    $binPath = '"{0}" -m ravensec_defense --config "{1}" service' -f $python, $configPath

    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($existing -and $existing.Status -ne 'Stopped') {
        Write-Log "Stopping existing service $ServiceName for upgrade."
        Stop-Service -Name $ServiceName -Force
        $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }

    if ($PSCmdlet.ShouldProcess($ServiceName, 'Register Windows service')) {
        if ($existing) {
            & sc.exe config $ServiceName binPath= $binPath start= auto | Out-Null
        } else {
            & sc.exe create $ServiceName binPath= $binPath start= auto `
                DisplayName= 'RavenSEC Defense' | Out-Null
            $script:ServiceCreated = $true
            $script:Rollback.Add({
                & sc.exe stop $ServiceName 2>$null | Out-Null
                & sc.exe delete $ServiceName 2>$null | Out-Null
            }.GetNewClosure())
        }
        if ($LASTEXITCODE -ne 0) { throw "sc.exe service registration failed with exit code $LASTEXITCODE." }
        & sc.exe description $ServiceName 'Behavioral ransomware defense service (RavenSEC).' | Out-Null
        # PYTHONPATH for the service process via its registry Environment value.
        $svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
        New-ItemProperty -Path $svcKey -Name 'Environment' -PropertyType MultiString `
            -Value @("PYTHONPATH=$srcDir", "RAVENSEC_DATA_DIR=$DataDir") -Force | Out-Null
        Write-Log "Service $ServiceName registered: $binPath"
    }

    if (-not $SkipServiceStart) {
        if ($PSCmdlet.ShouldProcess($ServiceName, 'Start Windows service')) {
            try {
                Start-Service -Name $ServiceName -ErrorAction Stop
                (Get-Service -Name $ServiceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
                Write-Log "Service $ServiceName is running in '$effectiveMode' mode."
            } catch {
                Write-Log "Service did not start. Driver stays loaded; run 2_Run_Protection.bat as administrator." 'WARN'
            }
        }
    }

    if ($backupDir -and (Test-Path -LiteralPath $backupDir)) {
        try {
            Remove-Item -LiteralPath $backupDir -Recurse -Force -ErrorAction Stop
            Write-Log 'Removed pre-upgrade application backup after successful install.'
        } catch {
            Write-Log "Backup left in place (driver protection): $backupDir" 'WARN'
        }
    }

    Write-Log 'RavenSEC Defense installation complete.'
    if ($effectiveMode -eq 'monitor') {
        Write-Log 'IMPORTANT: monitor fallback is active. Do not claim pre-write blocking.' 'WARN'
    }
    Write-Host ''
    Write-Host 'Verify with:'
    Write-Host "  sc.exe query $ServiceName"
    Write-Host '  fltmc.exe filters'
    Write-Host '  python -m ravensec_defense status'
}
catch {
    Write-Log "Installation failed: $($_.Exception.Message)" 'ERROR'
    Invoke-Rollback
    throw
}
