# Security

## Trust boundaries

| Boundary | Trusted side | Untrusted side | Controls |
|---|---|---|---|
| Kernel/user mode | Minifilter + Defense Service | Any ordinary process | Fixed-size protocol, request IDs, 2-second decision budget, local fail-closed rules |
| Service/API | Local GUI/tooling with token | Other local processes, network | Localhost binding, bearer token, restricted token ACLs |
| Filesystem | SYSTEM/Administrators, Defense identity | Standard users, suspicious processes | ProgramData ACLs, minifilter deny rules for vault/canaries/config/backups |
| Installer | Elevated authorized operator | Downloaded/modified packages | Verify release checksums, sign scripts/driver for real deployment, no silent boot-policy changes |

## Core rules

- **Never allowlist by process name alone.** Identity is path + hash +
  signature + parent/tree + user/session context. A changed binary returns
  to unknown trust.
- **No silent security weakening.** The installer never enables test signing,
  changes execution policy, disables Secure Boot, or exposes the API beyond
  localhost.
- **Fail closed where it matters.** If the service is unreachable, protected
  roots, vault, canaries, Defense files, and backups remain denied to
  non-system processes; the rest of Windows stays usable to avoid bricking
  the machine.
- **Least privilege for data.** Token, configuration, vault, canaries, and
  quarantine are readable only by SYSTEM/Administrators (and the service
  identity). Logs are protected from tampering.
- **Graduated response.** Weak signals monitor/throttle/snapshot; only
  accumulated or decisive behavior denies, suspends, terminates, and
  quarantines. This limits damage from false positives.
- **Audit every exception.** Allowlist changes, restores, token rotation,
  mode changes, and uninstall/data removal are logged with operator context.

## Driver and protocol hardening

- The protocol in `docs/PROTOCOL.md` is fixed-size and versioned; both sides
  must validate magic, version, message type, and total size before trusting
  fields, and must treat paths as untrusted input.
- The driver must not wait indefinitely for user mode: two seconds maximum,
  then local rules.
- Policy updates (cached process decisions, protected roots, mode) must be
  accepted only from the authenticated Defense Service connection.
- Driver development and testing belong in a snapshotted VM. Kernel bugs can
  blue-screen the machine; never debug an unsigned prototype driver on a
  personal workstation.
- For any deployment beyond a lab, obtain proper driver signing and follow
  Microsoft's driver security and HLK/attestation requirements as applicable.

## API and token handling

- Generate at least 256 bits of randomness at install; store only under
  restricted ACLs; preserve on upgrade so local tooling keeps working.
- Send the token only over localhost to the Defense API. Never log it, embed
  it in URLs, or include it in evaluation reports/screenshots.
- Rotate on suspected disclosure or operator change. Revocation is rotation
  plus service restart; there is no network session to revoke.
- Rate-limit and log authentication failures; repeated failures are an
  incident signal, not background noise.

## Installer and supply chain

- Build releases with `scripts/build_release.ps1`, publish `SHA256SUMS`, and
  verify checksums before installation.
- Sign PowerShell scripts and the Inno Setup package for real distribution;
  run them under an approved execution policy instead of bypassing policy.
- The installer validates elevation, Windows build, Python, source layout,
  and target paths, preserves data on upgrade, and rolls back on failure.
- Uninstall preserves data by default. `-RemoveData` is destructive and
  requires explicit authorized use.

## Anti-tamper expectations

The design protects Defense files, configuration, logs, vault, canaries, and
backup/shadow-copy mechanisms from ordinary and suspicious processes, and
treats attempts to stop protection or delete recovery data as high-risk
indicators. It does **not** claim resistance to a kernel-level attacker, a
malicious administrator, compromised boot chain, or physical access. Those
require platform controls (Secure Boot, HVCI, credential guard, disk
encryption, offline backups) outside this prototype's scope.

## Reporting a problem

For this graduation/lab project, record the VM snapshot state, RavenSEC mode,
service/filter status, relevant protected-log excerpts with secrets removed,
dummy-file hashes before/after, and exact reproduction steps. Do not attach
real user files, tokens, or live malware.
