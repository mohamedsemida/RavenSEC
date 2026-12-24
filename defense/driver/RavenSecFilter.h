/*
 * RavenSecFilter.h
 *
 * RavenSEC Defense file-system minifilter: internal definitions.
 *
 * The filter is the enforcement point of RavenSEC Defense.  It intercepts
 * file create/write/rename/delete operations on every attached volume
 * before they execute, asks the RavenSEC Defense Service for a decision
 * over a Filter Communication Port (docs/PROTOCOL.md), and denies the
 * operation in the kernel when the service (or the local fail-closed
 * rules) says so.  It never decides based on a process name alone.
 */
#ifndef RAVENSEC_FILTER_H
#define RAVENSEC_FILTER_H

#include <ntifs.h>
#include <fltkernel.h>
#include <ntstrsafe.h>

/* Undocumented but stable kernel export; not declared in ntifs.h. */
NTKERNELAPI PUCHAR PsGetProcessImageFileName(_In_ PEPROCESS Process);

#define RAVENSEC_KERNEL 1
#include "RavenSecProtocol.h"

/* Pool tag: appears as "RSDF" in poolmon/Verifier (stored little-endian). */
#define RS_POOL_TAG 'FDSR'

/* Filter Communication Port name the Defense Service connects to. */
#define RS_PORT_NAME L"\\RavenSecDefensePort"

/* Instance name; must match the INF [RavenSecFilter Instance] section. */
#define RS_INSTANCE_NAME L"RavenSecFilter Instance"

/*
 * Decision wait bound.  PROTOCOL.md fixes this at two seconds; a longer
 * wait would stall arbitrary application threads inside file I/O.
 */
#define RS_DECISION_TIMEOUT_MS 2000

/* Throttle delays are clamped so a buggy/hostile reply cannot wedge I/O. */
#define RS_MAX_THROTTLE_DELAY_MS 1000

/* Policy limits (defence against unbounded kernel allocations). */
#define RS_MAX_PROTECTED_ROOTS   64
#define RS_MAX_CACHE_ENTRIES     256
#define RS_MAX_ROOT_CHARS        512
#define RS_MAX_PATH_CHARS        4096
#define RS_MAX_REGISTRY_VALUE_BYTES (64 * 1024)

/* Cache TTL bounds in seconds. */
#define RS_CACHE_DEFAULT_TTL_SECONDS 60
#define RS_CACHE_MAX_TTL_SECONDS     3600
#define RS_AUTO_DENY_CACHE_TTL_SECONDS 60
#define RS_AUTO_THROTTLE_CACHE_TTL_SECONDS 5

/* Default roots, used when the registry parameters are absent.  These are
 * DOS paths; the driver converts them to NT device paths at load time
 * when the directories exist and otherwise matches by path suffix. */
#define RS_DEFAULT_DEFENSE_ROOT L"\\??\\C:\\ProgramData\\RavenSECDefense"
#define RS_DEFAULT_VAULT_ROOT   L"\\??\\C:\\ProgramData\\RavenSECDefense\\vault"

/* Registry value names under <service key>\Parameters. */
#define RS_REG_MODE             L"Mode"
#define RS_REG_ALLOW_UNLOAD     L"AllowUnload"
#define RS_REG_REQUIRE_SERVICE_PATH L"RequireServicePath"
#define RS_REG_DEFENSE_ROOT     L"DefenseRoot"
#define RS_REG_SERVICE_ROOT     L"ServiceRoot"
#define RS_REG_VAULT_ROOT       L"VaultRoot"
#define RS_REG_PROTECTED_ROOTS  L"ProtectedRoots"

/* One cached per-process decision.  Guarded by the policy fast mutex. */
typedef struct _RS_CACHE_ENTRY {
    LIST_ENTRY ListEntry;
    ULONG ProcessId;
    LONGLONG ProcessCreateTime; /* 0 = match any create time for this PID */
    ULONG Action;               /* RS_ACTION_* */
    LARGE_INTEGER Expiry;       /* system time (FILETIME) */
} RS_CACHE_ENTRY, *PRS_CACHE_ENTRY;

/* One configured protected root.  Guarded by the policy fast mutex. */
typedef struct _RS_ROOT_ENTRY {
    LIST_ENTRY ListEntry;
    UNICODE_STRING Root;        /* Buffer owned by this entry */
} RS_ROOT_ENTRY, *PRS_ROOT_ENTRY;

/* Driver entry point (also referenced by the project entry symbol). */
DRIVER_INITIALIZE DriverEntry;

#endif /* RAVENSEC_FILTER_H */
