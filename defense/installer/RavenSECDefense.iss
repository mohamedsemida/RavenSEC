; RavenSEC Defense - Inno Setup 6 script
;
; This setup is a bootstrapper: it stages the payload and invokes the same
; installer\install.ps1 / uninstall.ps1 used for scripted installs, so there
; is exactly one installation logic path (ACLs, token, service, driver,
; rollback, data preservation).
;
; It deliberately does NOT bypass PowerShell execution policy and does NOT
; enable test signing. Sign the PowerShell scripts (and this setup) for real
; distribution and run under an approved policy. Driver signing/test-signing
; for lab use remains an explicit operator decision inside an isolated VM.
;
; Build:  ISCC.exe installer\RavenSECDefense.iss
; Payload is taken from the repository root (parent of installer\).

#define MyAppName "RavenSEC Defense"
#define MyAppVersion "1.1.14"
#define MyAppPublisher "RavenSEC"
#define PayloadDir ".."

[Setup]
AppId={{7B3E1C2A-9F44-4D6B-8E21-52A0C4D91F07}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\RavenSECDefense
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
OutputDir=..\dist
OutputBaseFilename=RavenSECDefense-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName={#MyAppName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "enforce"; Description: "Full driver enforcement mode (requires built/signed driver; lab VM only for test-signed builds)"; GroupDescription: "Protection mode:"
Name: "monitor"; Description: "Monitor fallback mode (no pre-write blocking)"; GroupDescription: "Protection mode:"; Flags: exclusive

[Files]
; Stage the payload under {app}\payload; install.ps1 copies it to its final
; Program Files location and creates protected ProgramData directories.
Source: "{#PayloadDir}\src\*"; DestDir: "{app}\payload\src"; Flags: recursesubdirs ignoreversion
Source: "{#PayloadDir}\config\*"; DestDir: "{app}\payload\config"; Flags: recursesubdirs ignoreversion skipifsourcedoesntexist
Source: "{#PayloadDir}\driver\*"; DestDir: "{app}\payload\driver"; Flags: recursesubdirs ignoreversion skipifsourcedoesntexist
Source: "{#PayloadDir}\docs\*"; DestDir: "{app}\payload\docs"; Flags: recursesubdirs ignoreversion
Source: "{#PayloadDir}\installer\*"; DestDir: "{app}\payload\installer"; Flags: ignoreversion
Source: "{#PayloadDir}\scripts\*"; DestDir: "{app}\payload\scripts"; Flags: ignoreversion
Source: "{#PayloadDir}\README.md"; DestDir: "{app}\payload"; Flags: ignoreversion
Source: "{#PayloadDir}\START_HERE_AR.md"; DestDir: "{app}\payload"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#PayloadDir}\START_HERE_AR.txt"; DestDir: "{app}\payload"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#PayloadDir}\*.bat"; DestDir: "{app}\payload"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#PayloadDir}\pyproject.toml"; DestDir: "{app}\payload"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#PayloadDir}\requirements.txt"; DestDir: "{app}\payload"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#PayloadDir}\requirements-windows.txt"; DestDir: "{app}\payload"; Flags: ignoreversion skipifsourcedoesntexist

[Run]
; Enforce mode: driver required; install.ps1 rolls back on failure.
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -File ""{app}\payload\installer\install.ps1"" -SourcePath ""{app}\payload"" -Mode enforce"; \
  StatusMsg: "Installing RavenSEC Defense service and driver..."; \
  Flags: runhidden waituntilterminated; Tasks: enforce
; Monitor fallback: explicit, no driver, no pre-write blocking claim.
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -File ""{app}\payload\installer\install.ps1"" -SourcePath ""{app}\payload"" -Mode monitor -SkipDriver"; \
  StatusMsg: "Installing RavenSEC Defense in monitor fallback mode..."; \
  Flags: runhidden waituntilterminated; Tasks: monitor

[UninstallRun]
; Preserve data by default; full data removal stays an explicit,
; authorized uninstall.ps1 -RemoveData operation.
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -File ""{app}\payload\installer\uninstall.ps1"""; \
  Flags: runhidden waituntilterminated; RunOnceId: "RavenSECUninstall"

[Messages]
WelcomeLabel2=This will install RavenSEC Defense, a behavioral ransomware-defense prototype.%n%nFull enforcement requires the Windows minifilter driver and should be validated in an isolated VM. Monitor mode provides detection/response only and does not guarantee pre-write blocking.
