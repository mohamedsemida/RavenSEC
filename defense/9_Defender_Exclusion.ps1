$paths = @(
  (Split-Path -Parent $MyInvocation.MyCommand.Path),
  'C:\Program Files\RavenSECDefense',
  'C:\ProgramData\RavenSECDefense',
  'C:\Windows\System32\drivers\RavenSecFilter.sys'
)
Add-MpPreference -ExclusionPath $paths
Write-Host 'Defender exclusions added for RavenSEC in this VM.'
