# RavenSEC Defense - test-sign the built driver catalog (VM ONLY)
# Run inside the isolated, snapshotted VM with Test Mode ON.
# Creates a self-signed test certificate, trusts it in this VM only,
# and signs RavenSecFilter.cat so pnputil/fltmc will load the driver.
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '[ERROR] Run as administrator.' -ForegroundColor Red; exit 1
}
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$cats = @(Get-ChildItem -LiteralPath (Join-Path $root 'driver') -Recurse -Filter '*.cat' -File)
if ($cats.Count -eq 0) { Write-Host '[ERROR] No .cat found under driver\ - build the driver first.' -ForegroundColor Red; exit 1 }
$cat = ($cats | Sort-Object { $_.FullName -match 'x64' } -Descending | Select-Object -First 1).FullName
Write-Host "Catalog: $cat"

$subject = 'CN=RavenSEC Test Signing'
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq $subject } | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject `
        -CertStoreLocation 'Cert:\LocalMachine\My' -KeyExportPolicy Exportable `
        -KeyUsage DigitalSignature -FriendlyName 'RavenSEC Test Signing' `
        -NotAfter (Get-Date).AddYears(2)
    Write-Host 'Created test certificate.'
} else { Write-Host 'Reusing existing test certificate.' }

$cerPath = Join-Path $env:TEMP 'RavenSEC-Test.cer'
Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null
& certutil.exe -addstore -f Root $cerPath | Out-Null
if ($LASTEXITCODE -ne 0) { throw "certutil Root import failed ($LASTEXITCODE)" }
& certutil.exe -addstore -f TrustedPublisher $cerPath | Out-Null
if ($LASTEXITCODE -ne 0) { throw "certutil TrustedPublisher import failed ($LASTEXITCODE)" }
Write-Host 'Certificate trusted in this VM (Root + TrustedPublisher).'

$result = Set-AuthenticodeSignature -FilePath $cat -Certificate $cert -HashAlgorithm SHA256
Write-Host "Sign status: $($result.Status) - $($result.StatusMessage)"
$check = Get-AuthenticodeSignature -FilePath $cat
Write-Host "Verify status: $($check.Status)"
if ($check.Status -ne 'Valid') {
    Write-Host '[ERROR] Catalog signature is not Valid.' -ForegroundColor Red; exit 1
}
Write-Host 'SUCCESS: catalog test-signed. Next run 6_Install_Service_Admin.bat' -ForegroundColor Green
