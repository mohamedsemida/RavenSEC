# Research-to-Simulator Coverage Matrix

## Framework
The supplied `The 6 Selected Families` document defines **12 research axes**. Those axes are not the same thing as a count of shared behaviors or selected simulation categories. This matrix maps the simulator only to relevant simulator-stage axes; prevention and forensics remain future modules.

| Axis | Research purpose | Simulator treatment |
|---|---|---|
| 1 Overview | Context/classification | Family profile names and research notes |
| 2 Attack Lifecycle | Stages before impact | High-level synthetic event sequence; no exploit/foothold |
| 3 File Behavior | File discovery/selection/modification | Actual dummy-file enumeration, selection, rename-only operation |
| 4 Impact | File/system impact | Visible filename changes only; no content encryption or OS disruption |
| 5 Recovery Interference | Obstruct recovery | Synthetic events only |
| 6 Data Theft | Collection/extortion | Cl0p local-only dummy copy demonstration; other signals synthetic |
| 7 Network Behavior | Network activity | Synthetic events only; no network traffic or scanning |
| 8 Detection Opportunities | Observable signals | Timestamped ground-truth events |
| 9 Prevention Opportunities | Preventable behaviors | Out of current implementation scope; event classification can support future work |
| 10 Forensic Evidence | Preserve/analyze evidence | Run reports and event stream are simulator outputs, not a Forensics module |
| 11 MITRE ATT&CK | Standardize mapping | Candidate technique tags; require independent validation against current ATT&CK |
| 12 Safe Simulation | Safe representation | Marked dummy folder, backups, stop flag, restore, SHA-256 baseline |

## Family-specific representation

### LockBit
Research themes: version-dependent file selection, recovery inhibition, backup/service disruption, event-log interference, data theft/extortion, Windows/Linux/ESXi variants. Current safe representation: bulk dummy-file rename and synthetic recovery/service/event-log signals. Platform-specific ESXi/Linux behavior is not executed.

### WannaCry
Research themes: file impact, SMBv1-related worm propagation, service artifact, recovery interference. Current safe representation: dummy-file rename and synthetic SMB/propagation/service/recovery events. No SMB scan, exploit, service creation, or external host contact.

### Conti
Research themes: canary interaction, rapid file impact, recovery interference, lateral movement, staging and cloud exfiltration. Current safe representation: first dummy file selected first, rename-only impact, synthetic remote-execution/staging/cloud-sync signals. No PsExec/WMI, service stops, or data egress.

### BlackCat / ALPHV
Research themes: Rust-based cross-platform family, human-operated intrusion, discovery/credential access, lateral movement, defense evasion, exfiltration/double extortion, encryption. Current safe representation: variable simulated extension, rename-only impact, synthetic credential/defense/lateral/extortion signals. No credential access, EDR tampering, or real exfiltration.

### Cl0p
Research themes: modern exfiltration-only campaigns as well as older encryption builds; collection/staging and mass theft from file-transfer/application environments. Current safe representation: (a) selective rename-only impact, or (b) local-only copies of dummy files to an isolated collector folder. No application exploitation, web shell, database access, compression-to-network transfer, or extortion communication.

### Akira
Research themes: compromised VPN/remote access, discovery, credentials, lateral movement, staging/exfiltration, recovery interference and impact; variant/platform differences. Current safe representation: file eligibility filter and synthetic VPN/discovery/share/recovery/staging signals. No VPN login, credential testing, network scan, or real data movement.

## Interpretation rules
- `execution_mode=actual` means only a benign local filesystem operation performed by this simulator.
- `execution_mode=synthetic` means a generated event describing a researched behavior that was deliberately not executed.
- `classification=blockable` identifies harmless local file changes that a future Defender may monitor; it does not claim the current package blocks anything.
- ATT&CK IDs are candidate tags to support research review. They are not proof that a technique executed, and exact technique/sub-technique mappings should be checked against the ATT&CK version used in the final report.
- A profile is family-inspired, not a faithful malware clone. Real incidents and affiliates vary.
