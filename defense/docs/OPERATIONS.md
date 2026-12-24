# Operations

## Daily checks

```powershell
sc.exe query RavenSECDefense
fltmc.exe filters
python -m ravensec_defense status
python -m ravensec_defense verify-log
```

Confirm all of the following before trusting protection:

- service is running;
- mode is what you expect (`monitor` fallback vs. `enforce` driver mode);
- in enforce mode, the minifilter is loaded;
- canaries verify and the vault has free capacity;
- configuration validates and the API token file is present with restricted
  ACLs.

## Start, stop, restart

```powershell
sc.exe stop RavenSECDefense
sc.exe start RavenSECDefense
Restart-Service RavenSECDefense   # elevated PowerShell
```

Stopping the service does not remove the driver. In fail-closed protected
root mode the driver continues denying non-system writes to protected roots
while the service is down; ordinary Windows use elsewhere remains possible.
For maintenance, plan the window, snapshot the VM, and record the change.

To unload/load the filter manually in a lab (elevated):

```powershell
fltmc.exe unload RavenSecFilter
fltmc.exe load RavenSecFilter
```

Use the exact filter name reported by `fltmc.exe filters` for your build.

## Alerts and incidents

When protection acts, record and review:

- timestamp, process tree identity (path, hash, signature, parent, user);
- indicators that fired and the risk score;
- decision taken (monitor/throttle/deny/suspend/terminate/quarantine);
- files blocked, damaged, snapshotted, quarantined, and restored;
- whether the workload was legitimate (false positive) or hostile.

Do not tune thresholds from a single anecdote. Reproduce in the lab, keep the
dummy-file evidence, and change one policy variable at a time.

## Quarantine and restore

```powershell
python -m ravensec_defense vault list
python -m ravensec_defense vault restore <snapshot_id>
```

Restore only after the hostile process tree is stopped and the snapshot hash
verifies. Restoring into a still-compromised session can re-expose files.
Keep quarantined executables isolated; never execute them to "see what
happens" outside a disposable VM.

## Canaries and vault

```powershell
python -m ravensec_defense canary verify
python -m ravensec_defense canary deploy
```

- Investigate any canary modification as a high-severity event.
- Monitor vault capacity; oldest snapshots expire first when limits are hit.
- Back up configuration and logs through your normal protected backup path.
  The vault is a recovery aid, not a substitute for offline backups.

## Configuration and API token

- Configuration lives under `ProgramData\RavenSECDefense\config\config.json`
  with restricted ACLs. The loader validates mode, loopback API host, port,
  and thresholds on every start; check a candidate file before restarting:

```powershell
python -m ravensec_defense --config C:\ProgramData\RavenSECDefense\config\config.json status
```

- The API token is generated at install and preserved on upgrade. Treat it as
  a password: do not paste it into tickets, chats, or screenshots. Rotate it
  by stopping the service, replacing the token file with a new random value
  under the same ACLs, and restarting; then update local GUI/tooling.
- The API binds to localhost. Do not port-forward or reverse-proxy it to a
  network without a separate reviewed design.

## Logs

Service and incident logs live under `ProgramData\RavenSECDefense\logs`.
Protect them from modification, review them after every block/false positive,
and include relevant excerpts (with token/path secrets removed) in evaluation
reports. Define retention so logs cannot fill the disk; log failure must
alert, not silently disable enforcement.

## Update and rollback

1. Snapshot the VM / back up configuration and logs.
2. Run the new package's `installer\install.ps1`; data and token are
   preserved and the previous app directory is backed up for rollback.
3. Verify `status`, `verify-log`, service, and filter state.
4. Run a benign workload and a dummy-file controlled check before returning
   the machine to use.

If verification fails, reinstall the previous package or restore the VM
snapshot. Do not leave a half-installed driver/service combination running.

## Uninstall

```powershell
.\installer\uninstall.ps1                    # preserve data
.\installer\uninstall.ps1 -RemoveData -RemoveDriver
```

Preserve data when incidents may still need review or recovery. Full removal
deletes configuration, token, logs, vault, canaries, and quarantine contents
and therefore needs explicit authorization.
