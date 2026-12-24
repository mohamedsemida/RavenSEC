# Validation and Acceptance Record

## Automated checks performed for this package build
The build process runs unit tests against temporary directories (not the user's real VM data):
- Initialize a dedicated dummy lab and generate a SHA-256 baseline.
- Execute every family's `impact` mode.
- Restore each family run and verify exact baseline match.
- Execute Cl0p `exfil_only`, verify local collector copies, restore and verify.
- Execute telemetry-only mode and confirm no file rename.
- Execute v3 partial-run behavior and verify restore.
- Confirm a non-empty target folder is refused without overwrite.
- Confirm a stop flag prevents a new run until explicitly reset.
- Confirm event records distinguish actual local operations from synthetic behavior.

## Not claimed / requires testing in the actual Windows VM
- Sysmon integration or Windows Event Log ingestion.
- Real network telemetry, SMB traffic, VPN activity, lateral movement, C2, or exfiltration.
- Any ransomware encryption or cryptographic transformation.
- Defender prevention, detection performance, or Forensics module behavior.
- Final academic validity of every ATT&CK candidate mapping.
- Performance/compatibility on the team's exact Windows VM and VMware configuration.

## Manual acceptance checklist in the Unprotected VM
1. Take a VMware snapshot.
2. Initialize the lab once.
3. Run one family in impact mode.
4. Observe renamed files in `C:\RavenSEC_Dummy`.
5. Open `C:\RavenSEC\runs\<RUN_ID>\report.json` and `events.jsonl`.
6. Restore the run.
7. Run verify and confirm `passed: true`.
8. Repeat with the other profiles only after restoring.
9. For Cl0p, run `exfil_only` and confirm copies exist only in `C:\RavenSEC\runs\<RUN_ID>\local_collector`.
