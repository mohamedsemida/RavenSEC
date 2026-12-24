/*
 * RavenSecFilter.c
 *
 * RavenSEC Defense file-system minifilter.
 *
 * Architecture
 * ------------
 *  - Pre-operation callbacks intercept IRP_MJ_CREATE (write/delete
 *    access), IRP_MJ_WRITE, IRP_MJ_SET_INFORMATION (rename, delete
 *    disposition, truncation) and IRP_MJ_SET_SECURITY (DACL/owner
 *    changes) on every attached volume, before the operation executes.
 *  - For each interesting operation the filter builds a fixed-size
 *    RS_EVENT_MESSAGE (docs/PROTOCOL.md) and synchronously asks the
 *    RavenSEC Defense Service for a decision over a Filter Communication
 *    Port, waiting at most RS_DECISION_TIMEOUT_MS (2 s).
 *  - A deny decision completes the operation with STATUS_ACCESS_DENIED
 *    in the kernel, so the file is never modified.  Suspend / terminate
 *    / quarantine are performed by the service, which receives the event
 *    before it replies; the driver's part of those actions is the deny.
 *  - When no service is connected, or it does not answer in time, local
 *    fail-closed rules protect the Defense installation, the snapshot
 *    vault, canary files, backup locations and (in fail-closed mode)
 *    configured protected roots, while ordinary I/O elsewhere is
 *    allowed so Windows stays usable.
 *
 * Deadlock / stability rules honoured throughout:
 *  - Paging I/O, kernel-mode requestors, the System process and the
 *    Defense Service process itself are never blocked or delayed.
 *  - No message is sent and no name is queried above APC_LEVEL.
 *  - No lock is held across FltSendMessage or any other blocking call.
 *  - Critical Windows processes touching Windows paths are allowed so
 *    boot, logon and servicing cannot be wedged by the filter.
 *  - Every allocation is bounded, tagged and freed on every path;
 *    every name-information structure is released exactly once.
 *
 * This driver must only ever be loaded in an isolated test VM until it
 * has passed Driver Verifier and stress testing on Windows.  See
 * README.md in this directory.
 */

#include "RavenSecFilter.h"

/* ------------------------------------------------------------------ */
/* Globals                                                             */
/* ------------------------------------------------------------------ */

static PFLT_FILTER g_Filter = NULL;
static PFLT_PORT g_ServerPort = NULL;

/* Guarded by g_StateLock.  A client port is NOT a filter/instance/
 * volume object, so FltObjectReference/FltObjectDereference must
 * never be called on it (doing so corrupts the port object and
 * FltSendMessage then bugchecks, 0x3B/c0000005).  In-flight decision
 * requests instead hold g_ClientPortRundown; disconnect clears
 * g_ClientPort, waits for the rundown to drain, and only then calls
 * FltCloseClientPort. */
static FAST_MUTEX g_StateLock;
static PFLT_PORT g_ClientPort = NULL;
static EX_RUNDOWN_REF g_ClientPortRundown;
static PEPROCESS g_ServiceProcess = NULL; /* referenced while connected */
static ULONG g_ServiceProcessId = 0;

/* Guarded by g_PolicyLock. */
static FAST_MUTEX g_PolicyLock;
static LIST_ENTRY g_CacheList;
static ULONG g_CacheCount = 0;
static LIST_ENTRY g_RootList;
static ULONG g_RootCount = 0;

/* Written at load / by policy update; read lock-free (ULONG is atomic
 * on the supported architectures). */
static volatile ULONG g_Mode = RS_MODE_ENFORCE;
static volatile ULONG g_RequireServicePath = 1;

/* Set once at load, freed at unload; read-only afterwards. */
static UNICODE_STRING g_DefenseRoot = { 0, 0, NULL };
static UNICODE_STRING g_ServiceRoot = { 0, 0, NULL };
static UNICODE_STRING g_VaultRoot = { 0, 0, NULL };
static UNICODE_STRING g_RegistryPath = { 0, 0, NULL };
static UNICODE_STRING g_Altitude = { 0, 0, NULL };

static volatile LONGLONG g_NextRequestId = 0;

/* ------------------------------------------------------------------ */
/* Logging                                                             */
/* ------------------------------------------------------------------ */

#define RsLog(level, fmt, ...) \
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, (level), \
               "RavenSecFilter: " fmt "\n", ##__VA_ARGS__)

#define RsLogInfo(fmt, ...)  RsLog(DPFLTR_INFO_LEVEL, fmt, ##__VA_ARGS__)
#define RsLogWarn(fmt, ...)  RsLog(DPFLTR_WARNING_LEVEL, fmt, ##__VA_ARGS__)
#define RsLogError(fmt, ...) RsLog(DPFLTR_ERROR_LEVEL, fmt, ##__VA_ARGS__)

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

static PVOID
RsAllocate(SIZE_T Size)
{
    if (Size == 0) {
        return NULL;
    }
    return ExAllocatePool2(POOL_FLAG_NON_PAGED, Size, RS_POOL_TAG);
}

static VOID
RsFree(PVOID Pointer)
{
    if (Pointer != NULL) {
        ExFreePoolWithTag(Pointer, RS_POOL_TAG);
    }
}

/* Bounded wide-string length; never scans past RS_MAX_PATH_CHARS. */
static SIZE_T
RsWcsLen(PCWSTR String)
{
    SIZE_T length = 0;
    if (String == NULL) {
        return 0;
    }
    while (length <= RS_MAX_PATH_CHARS && String[length] != L'\0') {
        length++;
    }
    return length;
}

static VOID
RsFreeUnicodeString(PUNICODE_STRING String)
{
    if (String->Buffer != NULL) {
        RsFree(String->Buffer);
    }
    String->Buffer = NULL;
    String->Length = 0;
    String->MaximumLength = 0;
}

/*
 * Duplicate a UNICODE_STRING into a fresh NUL-terminated allocation.
 * Returns STATUS_INSUFFICIENT_RESOURCES or STATUS_INVALID_PARAMETER.
 */
static NTSTATUS
RsDuplicateUnicodeString(PCUNICODE_STRING Source, PUNICODE_STRING Destination)
{
    USHORT length;
    PWCHAR buffer;

    Destination->Buffer = NULL;
    Destination->Length = 0;
    Destination->MaximumLength = 0;

    if (Source == NULL || Source->Buffer == NULL || Source->Length == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Source->Length > (RS_MAX_PATH_CHARS * sizeof(WCHAR))) {
        return STATUS_INVALID_PARAMETER;
    }

    length = Source->Length;
    buffer = (PWCHAR)RsAllocate((SIZE_T)length + sizeof(WCHAR));
    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(buffer, Source->Buffer, length);
    buffer[length / sizeof(WCHAR)] = L'\0';

    Destination->Buffer = buffer;
    Destination->Length = length;
    Destination->MaximumLength = (USHORT)(length + sizeof(WCHAR));
    return STATUS_SUCCESS;
}

/* Case-insensitive single-character comparison for path matching. */
static BOOLEAN
RsCharsEqualInsensitive(WCHAR A, WCHAR B)
{
    if (A == B) {
        return TRUE;
    }
    return (BOOLEAN)(RtlUpcaseUnicodeChar(A) == RtlUpcaseUnicodeChar(B));
}

/*
 * Does Path (LengthBytes, not necessarily NUL-terminated) contain the
 * NUL-terminated Needle as a substring, case-insensitively?
 * Bounded by the caller-supplied length; never reads past it.
 */
static BOOLEAN
RsPathContainsInsensitive(PCUNICODE_STRING Path, PCWSTR Needle)
{
    SIZE_T pathChars;
    SIZE_T needleChars;
    SIZE_T i;
    SIZE_T j;

    if (Path == NULL || Path->Buffer == NULL || Needle == NULL) {
        return FALSE;
    }
    pathChars = Path->Length / sizeof(WCHAR);
    needleChars = 0;
    while (Needle[needleChars] != L'\0') {
        needleChars++;
        if (needleChars > RS_MAX_PATH_CHARS) {
            return FALSE;
        }
    }
    if (needleChars == 0 || needleChars > pathChars) {
        return FALSE;
    }

    for (i = 0; i + needleChars <= pathChars; i++) {
        for (j = 0; j < needleChars; j++) {
            if (!RsCharsEqualInsensitive(Path->Buffer[i + j], Needle[j])) {
                break;
            }
        }
        if (j == needleChars) {
            return TRUE;
        }
    }
    return FALSE;
}

/*
 * Does Path contain Component as a whole path component, i.e. bounded
 * by backslashes or the ends of the string?  Component must not contain
 * backslashes itself.
 */
static BOOLEAN
RsPathHasComponent(PCUNICODE_STRING Path, PCWSTR Component)
{
    SIZE_T pathChars;
    SIZE_T compChars;
    SIZE_T i;
    SIZE_T j;

    if (Path == NULL || Path->Buffer == NULL || Component == NULL) {
        return FALSE;
    }
    pathChars = Path->Length / sizeof(WCHAR);
    compChars = 0;
    while (Component[compChars] != L'\0') {
        compChars++;
        if (compChars > RS_MAX_PATH_CHARS) {
            return FALSE;
        }
    }
    if (compChars == 0 || compChars > pathChars) {
        return FALSE;
    }

    for (i = 0; i + compChars <= pathChars; i++) {
        if (i > 0 && Path->Buffer[i - 1] != L'\\') {
            continue;
        }
        if (i + compChars < pathChars &&
            Path->Buffer[i + compChars] != L'\\') {
            continue;
        }
        for (j = 0; j < compChars; j++) {
            if (!RsCharsEqualInsensitive(Path->Buffer[i + j], Component[j])) {
                break;
            }
        }
        if (j == compChars) {
            return TRUE;
        }
    }
    return FALSE;
}

/* Does Path end with Suffix (case-insensitive), on a component or
 * extension boundary supplied by the caller inside Suffix itself? */
static BOOLEAN
RsPathEndsWithInsensitive(PCUNICODE_STRING Path, PCWSTR Suffix)
{
    SIZE_T pathChars;
    SIZE_T suffixChars;
    SIZE_T i;

    if (Path == NULL || Path->Buffer == NULL || Suffix == NULL) {
        return FALSE;
    }
    pathChars = Path->Length / sizeof(WCHAR);
    suffixChars = 0;
    while (Suffix[suffixChars] != L'\0') {
        suffixChars++;
        if (suffixChars > RS_MAX_PATH_CHARS) {
            return FALSE;
        }
    }
    if (suffixChars == 0 || suffixChars > pathChars) {
        return FALSE;
    }
    for (i = 0; i < suffixChars; i++) {
        if (!RsCharsEqualInsensitive(
                Path->Buffer[pathChars - suffixChars + i], Suffix[i])) {
            return FALSE;
        }
    }
    return TRUE;
}

/*
 * Is Path equal to Root or underneath it?  Root may be an NT device
 * path (\Device\HarddiskVolume3\...) which is matched as a prefix, or
 * a DOS path (\??\C:\... or C:\...) which is matched by its component
 * suffix because the volume device name is not known from the letter.
 * The suffix form is only a fallback for roots that could not be
 * converted at load time; converted NT roots always take the exact
 * prefix path.
 */
static BOOLEAN
RsPathIsUnderRoot(PCUNICODE_STRING Path, PCUNICODE_STRING Root)
{
    SIZE_T pathChars;
    SIZE_T rootChars;
    SIZE_T i;
    SIZE_T suffixStart;

    if (Path == NULL || Path->Buffer == NULL ||
        Root == NULL || Root->Buffer == NULL || Root->Length == 0) {
        return FALSE;
    }
    pathChars = Path->Length / sizeof(WCHAR);
    rootChars = Root->Length / sizeof(WCHAR);

    /* Trim a single trailing backslash from the root (but keep "\"). */
    if (rootChars > 1 && Root->Buffer[rootChars - 1] == L'\\') {
        rootChars--;
    }
    if (rootChars == 0) {
        return FALSE;
    }

    if (rootChars <= pathChars) {
        for (i = 0; i < rootChars; i++) {
            if (!RsCharsEqualInsensitive(Path->Buffer[i], Root->Buffer[i])) {
                break;
            }
        }
        if (i == rootChars &&
            (rootChars == pathChars || Path->Buffer[rootChars] == L'\\')) {
            return TRUE;
        }
    }

    /*
     * DOS-form fallback: \??\C:\Program Files\RavenSEC or
     * C:\Program Files\RavenSEC -> match "\Program Files\RavenSEC" as a
     * component-bounded substring of the NT path.
     */
    suffixStart = (SIZE_T)-1;
    if (rootChars >= 7 &&
        Root->Buffer[0] == L'\\' && Root->Buffer[1] == L'?' &&
        Root->Buffer[2] == L'?' && Root->Buffer[3] == L'\\' &&
        Root->Buffer[5] == L':') {
        suffixStart = 6; /* index of backslash after drive letter */
    } else if (rootChars >= 3 && Root->Buffer[1] == L':' &&
               Root->Buffer[2] == L'\\') {
        suffixStart = 2;
    }
    if (suffixStart != (SIZE_T)-1 && suffixStart < rootChars) {
        UNICODE_STRING suffix;
        suffix.Buffer = Root->Buffer + suffixStart;
        suffix.Length = (USHORT)((rootChars - suffixStart) * sizeof(WCHAR));
        suffix.MaximumLength = suffix.Length;
        /* The suffix starts with a backslash, so any match starts on
         * a component boundary; also require the tail to end on a
         * boundary or at the end of the path. */
        {
            SIZE_T suffixChars = rootChars - suffixStart;
            SIZE_T p;
            SIZE_T q;
            for (p = 0; p + suffixChars <= pathChars; p++) {
                for (q = 0; q < suffixChars; q++) {
                    if (!RsCharsEqualInsensitive(Path->Buffer[p + q],
                                                 suffix.Buffer[q])) {
                        break;
                    }
                }
                if (q == suffixChars &&
                    (p + suffixChars == pathChars ||
                     Path->Buffer[p + suffixChars] == L'\\')) {
                    return TRUE;
                }
            }
        }
    }
    return FALSE;
}

/* ------------------------------------------------------------------ */
/* Path classification                                                 */
/* ------------------------------------------------------------------ */


/*
 * Whole-device coverage helpers.  The filter attaches to every writable
 * volume and sends every mutating operation to the service; these flags
 * additionally mark user data anywhere on a fixed volume (any profile
 * tree, or a protected-extension file outside the known folders) as a
 * protected candidate for the local fail-closed rules.  Top-level
 * Windows/system folders are excluded from that marking so servicing
 * and boot are not wedged; Defense/vault/backup flags above still win.
 */
static BOOLEAN
RsHasProtectedExtension(PCUNICODE_STRING Path)
{
    static const PCWSTR extensions[] = {
        L".doc", L".docx", L".xls", L".xlsx", L".ppt", L".pptx", L".pdf",
        L".txt", L".rtf", L".odt", L".ods", L".odp", L".csv", L".jpg",
        L".jpeg", L".png", L".gif", L".bmp", L".tif", L".tiff", L".webp",
        L".heic", L".mp3", L".mp4", L".mov", L".avi", L".mkv", L".zip",
        L".rar", L".7z", L".db", L".sqlite", L".sqlite3", L".mdb",
        L".accdb", L".pst", L".ost", L".eml", L".msg", L".psd", L".ai",
        L".dwg", L".dxf", L".bak", L".backup", L".sql", L".json", L".xml",
        L".html", L".py", L".js", L".ts", L".java", L".c", L".cpp",
        L".cs", L".go", L".rs", L".php", L".rb", L".swift", L".kt",
    };
    SIZE_T i;
    for (i = 0; i < RTL_NUMBER_OF(extensions); i++) {
        if (RsPathEndsWithInsensitive(Path, extensions[i])) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN
RsIsExcludedSystemPath(PCUNICODE_STRING Path)
{
    /* Component checks are deliberately paired with a volume-root
     * anchor where possible; a user folder literally named "Windows"
     * deep in a data tree is still evaluated by the service, it just
     * is not locally fail-closed on extension alone. */
    return (BOOLEAN)(
        RsPathContainsInsensitive(Path, L"\\Windows\\System32\\") ||
        RsPathContainsInsensitive(Path, L"\\Windows\\SysWOW64\\") ||
        RsPathContainsInsensitive(Path, L"\\Windows\\WinSxS\\") ||
        RsPathContainsInsensitive(Path, L"\\Program Files\\") ||
        RsPathContainsInsensitive(Path, L"\\Program Files (x86)\\") ||
        RsPathContainsInsensitive(Path, L"\\ProgramData\\Microsoft\\") ||
        RsPathHasComponent(Path, L"$Recycle.Bin") ||
        RsPathHasComponent(Path, L"System Volume Information") ||
        RsPathContainsInsensitive(Path, L"\\EFI\\Microsoft\\"));
}

/*
 * Classify a normalized NT path into RS_EVENT_FLAG_* bits.  These flags
 * are hints for the service and inputs to the local fail-closed rules;
 * they are deliberately conservative and based on location, never on
 * the requesting process name.
 *
 * Caller must hold g_PolicyLock (protected-root list walk).
 */
static ULONG
RsClassifyPathLocked(PCUNICODE_STRING Path)
{
    ULONG flags = 0;
    PLIST_ENTRY entry;

    if (Path == NULL || Path->Buffer == NULL || Path->Length == 0) {
        return 0;
    }

    if (g_VaultRoot.Length != 0 && RsPathIsUnderRoot(Path, &g_VaultRoot)) {
        flags |= RS_EVENT_FLAG_VAULT_PATH;
    }
    if (RsPathHasComponent(Path, L"RavenSEC-Vault") ||
        RsPathHasComponent(Path, L"SnapshotVault")) {
        flags |= RS_EVENT_FLAG_VAULT_PATH;
    }

    if (g_DefenseRoot.Length != 0 &&
        RsPathIsUnderRoot(Path, &g_DefenseRoot)) {
        flags |= RS_EVENT_FLAG_DEFENSE_PATH;
    }

    if (RsPathHasComponent(Path, L"RavenSEC-Canaries") ||
        RsPathContainsInsensitive(Path, L".ravencanary")) {
        flags |= RS_EVENT_FLAG_CANARY;
    }

    if (RsPathContainsInsensitive(Path, L"HarddiskVolumeShadowCopy") ||
        RsPathHasComponent(Path, L"System Volume Information") ||
        RsPathHasComponent(Path, L"WindowsImageBackup") ||
        RsPathEndsWithInsensitive(Path, L".vhdx") ||
        RsPathEndsWithInsensitive(Path, L".vhd") ||
        ((RsPathHasComponent(Path, L"Backup") ||
          RsPathHasComponent(Path, L"Backups")) &&
         RsPathEndsWithInsensitive(Path, L".bak"))) {
        flags |= RS_EVENT_FLAG_BACKUP_PATH;
    }

    if (RsPathContainsInsensitive(Path, L"\\Windows\\System32\\config\\") ||
        RsPathContainsInsensitive(Path, L"\\Windows\\System32\\drivers\\") ||
        RsPathContainsInsensitive(Path, L"\\Windows\\SysWOW64\\config\\") ||
        RsPathContainsInsensitive(Path, L"\\EFI\\Microsoft\\Boot\\") ||
        RsPathEndsWithInsensitive(Path, L"\\Boot\\BCD")) {
        flags |= RS_EVENT_FLAG_SENSITIVE_PATH;
    }

    for (entry = g_RootList.Flink; entry != &g_RootList;
         entry = entry->Flink) {
        PRS_ROOT_ENTRY root =
            CONTAINING_RECORD(entry, RS_ROOT_ENTRY, ListEntry);
        if (RsPathIsUnderRoot(Path, &root->Root)) {
            flags |= RS_EVENT_FLAG_PROTECTED_CANDIDATE;
            break;
        }
    }

    /* Whole-device user data: any profile tree on any volume, and
     * protected-extension files anywhere else on the volume, unless
     * the path is an excluded Windows/system location. */
    if (!RsIsExcludedSystemPath(Path) &&
        (RsPathHasComponent(Path, L"Users") ||
         RsHasProtectedExtension(Path))) {
        flags |= RS_EVENT_FLAG_PROTECTED_CANDIDATE;
    }

    if (flags & (RS_EVENT_FLAG_CANARY | RS_EVENT_FLAG_SENSITIVE_PATH |
                 RS_EVENT_FLAG_BACKUP_PATH | RS_EVENT_FLAG_VAULT_PATH |
                 RS_EVENT_FLAG_DEFENSE_PATH)) {
        flags |= RS_EVENT_FLAG_PROTECTED_CANDIDATE;
    }
    return flags;
}

static ULONG
RsClassifyPath(PCUNICODE_STRING Path)
{
    ULONG flags;
    ExAcquireFastMutex(&g_PolicyLock);
    flags = RsClassifyPathLocked(Path);
    ExReleaseFastMutex(&g_PolicyLock);
    return flags;
}

/*
 * Cheap pre-filter on the (possibly relative) FileObject name, used to
 * decide whether a cached "allow" may be honoured without a full name
 * query.  Anything that even looks like Defense/vault/canary material
 * forces full evaluation.
 */
static BOOLEAN
RsNameLooksCritical(PCUNICODE_STRING FileName)
{
    if (FileName == NULL || FileName->Buffer == NULL) {
        return TRUE; /* unknown: evaluate fully */
    }
    return (BOOLEAN)(
        RsPathContainsInsensitive(FileName, L"RavenSEC") ||
        RsPathContainsInsensitive(FileName, L".ravencanary") ||
        RsPathContainsInsensitive(FileName, L"HarddiskVolumeShadowCopy") ||
        RsPathContainsInsensitive(FileName, L"System Volume Information"));
}

/* ------------------------------------------------------------------ */
/* Decision cache                                                      */
/* ------------------------------------------------------------------ */

static VOID
RsPruneCacheLocked(PLARGE_INTEGER Now)
{
    PLIST_ENTRY entry = g_CacheList.Flink;
    while (entry != &g_CacheList) {
        PLIST_ENTRY next = entry->Flink;
        PRS_CACHE_ENTRY cache =
            CONTAINING_RECORD(entry, RS_CACHE_ENTRY, ListEntry);
        if (cache->Expiry.QuadPart <= Now->QuadPart) {
            RemoveEntryList(entry);
            RsFree(cache);
            if (g_CacheCount > 0) {
                g_CacheCount--;
            }
        }
        entry = next;
    }
}

/*
 * Look up a cached decision for this process.  Returns TRUE and the
 * action when an unexpired entry matches PID and (when recorded)
 * process create time, which guards against PID reuse.
 */
static BOOLEAN
RsLookupCache(ULONG ProcessId, LONGLONG CreateTime, PULONG Action)
{
    LARGE_INTEGER now;
    PLIST_ENTRY entry;
    BOOLEAN found = FALSE;

    KeQuerySystemTime(&now);
    ExAcquireFastMutex(&g_PolicyLock);
    RsPruneCacheLocked(&now);
    for (entry = g_CacheList.Flink; entry != &g_CacheList;
         entry = entry->Flink) {
        PRS_CACHE_ENTRY cache =
            CONTAINING_RECORD(entry, RS_CACHE_ENTRY, ListEntry);
        if (cache->ProcessId == ProcessId &&
            (cache->ProcessCreateTime == 0 ||
             cache->ProcessCreateTime == CreateTime)) {
            *Action = cache->Action;
            found = TRUE;
            break;
        }
    }
    ExReleaseFastMutex(&g_PolicyLock);
    return found;
}

static VOID
RsStoreCache(ULONG ProcessId, LONGLONG CreateTime, ULONG Action,
             ULONG TtlSeconds)
{
    LARGE_INTEGER now;
    PLIST_ENTRY entry;
    PRS_CACHE_ENTRY cache = NULL;

    if (Action > RS_ACTION_DENY_TERMINATE_QUARANTINE) {
        return;
    }
    if (TtlSeconds == 0) {
        TtlSeconds = RS_CACHE_DEFAULT_TTL_SECONDS;
    }
    if (TtlSeconds > RS_CACHE_MAX_TTL_SECONDS) {
        TtlSeconds = RS_CACHE_MAX_TTL_SECONDS;
    }

    KeQuerySystemTime(&now);
    ExAcquireFastMutex(&g_PolicyLock);
    RsPruneCacheLocked(&now);

    for (entry = g_CacheList.Flink; entry != &g_CacheList;
         entry = entry->Flink) {
        PRS_CACHE_ENTRY existing =
            CONTAINING_RECORD(entry, RS_CACHE_ENTRY, ListEntry);
        if (existing->ProcessId == ProcessId &&
            existing->ProcessCreateTime == CreateTime) {
            cache = existing;
            break;
        }
    }

    if (cache == NULL) {
        if (g_CacheCount >= RS_MAX_CACHE_ENTRIES) {
            /* Evict the oldest entry (tail) to stay bounded. */
            PLIST_ENTRY tail = g_CacheList.Blink;
            if (tail != &g_CacheList) {
                RemoveEntryList(tail);
                RsFree(CONTAINING_RECORD(tail, RS_CACHE_ENTRY, ListEntry));
                g_CacheCount--;
            }
        }
        cache = (PRS_CACHE_ENTRY)RsAllocate(sizeof(RS_CACHE_ENTRY));
        if (cache == NULL) {
            ExReleaseFastMutex(&g_PolicyLock);
            return;
        }
        RtlZeroMemory(cache, sizeof(RS_CACHE_ENTRY));
        cache->ProcessId = ProcessId;
        cache->ProcessCreateTime = CreateTime;
        InsertHeadList(&g_CacheList, &cache->ListEntry);
        g_CacheCount++;
    }

    cache->Action = Action;
    cache->Expiry.QuadPart =
        now.QuadPart + (LONGLONG)TtlSeconds * 10000000LL;
    ExReleaseFastMutex(&g_PolicyLock);
}

static VOID
RsClearCacheForProcess(ULONG ProcessId)
{
    PLIST_ENTRY entry;
    ExAcquireFastMutex(&g_PolicyLock);
    entry = g_CacheList.Flink;
    while (entry != &g_CacheList) {
        PLIST_ENTRY next = entry->Flink;
        PRS_CACHE_ENTRY cache =
            CONTAINING_RECORD(entry, RS_CACHE_ENTRY, ListEntry);
        if (cache->ProcessId == ProcessId) {
            RemoveEntryList(entry);
            RsFree(cache);
            if (g_CacheCount > 0) {
                g_CacheCount--;
            }
        }
        entry = next;
    }
    ExReleaseFastMutex(&g_PolicyLock);
}

static VOID
RsClearAllCache(VOID)
{
    PLIST_ENTRY entry;
    ExAcquireFastMutex(&g_PolicyLock);
    while (!IsListEmpty(&g_CacheList)) {
        entry = RemoveHeadList(&g_CacheList);
        RsFree(CONTAINING_RECORD(entry, RS_CACHE_ENTRY, ListEntry));
    }
    g_CacheCount = 0;
    ExReleaseFastMutex(&g_PolicyLock);
}

/* ------------------------------------------------------------------ */
/* Protected roots                                                     */
/* ------------------------------------------------------------------ */

static NTSTATUS
RsAddProtectedRoot(PCUNICODE_STRING Root)
{
    PRS_ROOT_ENTRY entry;
    PLIST_ENTRY listEntry;
    NTSTATUS status;

    if (Root == NULL || Root->Buffer == NULL || Root->Length == 0 ||
        Root->Length > (RS_MAX_ROOT_CHARS * sizeof(WCHAR))) {
        return STATUS_INVALID_PARAMETER;
    }

    entry = (PRS_ROOT_ENTRY)RsAllocate(sizeof(RS_ROOT_ENTRY));
    if (entry == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(entry, sizeof(RS_ROOT_ENTRY));
    status = RsDuplicateUnicodeString(Root, &entry->Root);
    if (!NT_SUCCESS(status)) {
        RsFree(entry);
        return status;
    }

    ExAcquireFastMutex(&g_PolicyLock);
    for (listEntry = g_RootList.Flink; listEntry != &g_RootList;
         listEntry = listEntry->Flink) {
        PRS_ROOT_ENTRY existing =
            CONTAINING_RECORD(listEntry, RS_ROOT_ENTRY, ListEntry);
        if (RtlEqualUnicodeString(&existing->Root, &entry->Root, TRUE)) {
            ExReleaseFastMutex(&g_PolicyLock);
            RsFreeUnicodeString(&entry->Root);
            RsFree(entry);
            return STATUS_SUCCESS; /* already present */
        }
    }
    if (g_RootCount >= RS_MAX_PROTECTED_ROOTS) {
        ExReleaseFastMutex(&g_PolicyLock);
        RsFreeUnicodeString(&entry->Root);
        RsFree(entry);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    InsertTailList(&g_RootList, &entry->ListEntry);
    g_RootCount++;
    ExReleaseFastMutex(&g_PolicyLock);
    return STATUS_SUCCESS;
}

static VOID
RsRemoveProtectedRoot(PCUNICODE_STRING Root)
{
    PLIST_ENTRY entry;
    if (Root == NULL || Root->Buffer == NULL) {
        return;
    }
    ExAcquireFastMutex(&g_PolicyLock);
    entry = g_RootList.Flink;
    while (entry != &g_RootList) {
        PLIST_ENTRY next = entry->Flink;
        PRS_ROOT_ENTRY root =
            CONTAINING_RECORD(entry, RS_ROOT_ENTRY, ListEntry);
        if (RtlEqualUnicodeString(&root->Root, Root, TRUE)) {
            RemoveEntryList(entry);
            RsFreeUnicodeString(&root->Root);
            RsFree(root);
            if (g_RootCount > 0) {
                g_RootCount--;
            }
        }
        entry = next;
    }
    ExReleaseFastMutex(&g_PolicyLock);
}

static VOID
RsFreeAllRoots(VOID)
{
    PLIST_ENTRY entry;
    ExAcquireFastMutex(&g_PolicyLock);
    while (!IsListEmpty(&g_RootList)) {
        PRS_ROOT_ENTRY root;
        entry = RemoveHeadList(&g_RootList);
        root = CONTAINING_RECORD(entry, RS_ROOT_ENTRY, ListEntry);
        RsFreeUnicodeString(&root->Root);
        RsFree(root);
    }
    g_RootCount = 0;
    ExReleaseFastMutex(&g_PolicyLock);
}

/* ------------------------------------------------------------------ */
/* Path conversion and registry parameters                             */
/* ------------------------------------------------------------------ */

/*
 * Convert a DOS-form directory path (\??\C:\... or C:\...) to its NT
 * device form (\Device\HarddiskVolumeN\...) by opening the directory
 * and querying the device object name.  PASSIVE_LEVEL only.  On any
 * failure the original path is returned unchanged; RsPathIsUnderRoot
 * can still match DOS-form roots by component suffix.
 *
 * The returned string is a fresh allocation the caller owns.
 */
static NTSTATUS
RsConvertToNtPath(PCUNICODE_STRING Input, PUNICODE_STRING Output)
{
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK ioStatus;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    POBJECT_NAME_INFORMATION nameInfo = NULL;
    ULONG nameLength = 0;
    NTSTATUS status;
    BOOLEAN isDosForm = FALSE;

    Output->Buffer = NULL;
    Output->Length = 0;
    Output->MaximumLength = 0;

    if (Input == NULL || Input->Buffer == NULL || Input->Length == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return RsDuplicateUnicodeString(Input, Output);
    }

    if (Input->Length >= 7 * sizeof(WCHAR) &&
        Input->Buffer[0] == L'\\' && Input->Buffer[1] == L'?' &&
        Input->Buffer[2] == L'?' && Input->Buffer[3] == L'\\' &&
        Input->Buffer[5] == L':') {
        isDosForm = TRUE;
    } else if (Input->Length >= 3 * sizeof(WCHAR) &&
               Input->Buffer[1] == L':' && Input->Buffer[2] == L'\\') {
        isDosForm = TRUE;
    }
    if (!isDosForm) {
        return RsDuplicateUnicodeString(Input, Output);
    }

    /*
     * ZwOpenFile needs an NT object path: bare drive-letter form
     * (C:\...) gets a \??\ prefix for the open only.
     */
    {
        UNICODE_STRING openPath;
        PWCHAR openBuffer = NULL;
        BOOLEAN needsPrefix =
            (BOOLEAN)(Input->Length >= 3 * sizeof(WCHAR) &&
                      Input->Buffer[1] == L':' &&
                      Input->Buffer[2] == L'\\');
        openPath = *Input;
        if (needsPrefix) {
            openBuffer = (PWCHAR)RsAllocate(
                (SIZE_T)Input->Length + 4 * sizeof(WCHAR) + sizeof(WCHAR));
            if (openBuffer == NULL) {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            RtlCopyMemory(openBuffer, L"\\??\\", 4 * sizeof(WCHAR));
            RtlCopyMemory(openBuffer + 4, Input->Buffer, Input->Length);
            openBuffer[4 + Input->Length / sizeof(WCHAR)] = L'\0';
            openPath.Buffer = openBuffer;
            openPath.Length = (USHORT)(Input->Length + 4 * sizeof(WCHAR));
            openPath.MaximumLength =
                (USHORT)(openPath.Length + sizeof(WCHAR));
        }
        InitializeObjectAttributes(&attributes, &openPath,
                                   OBJ_KERNEL_HANDLE |
                                       OBJ_CASE_INSENSITIVE,
                                   NULL, NULL);
        status = ZwOpenFile(&handle, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                        &attributes, &ioStatus,
                        FILE_SHARE_READ | FILE_SHARE_WRITE |
                            FILE_SHARE_DELETE,
                            FILE_DIRECTORY_FILE |
                                FILE_SYNCHRONOUS_IO_NONALERT);
        RsFree(openBuffer);
    }
    if (!NT_SUCCESS(status)) {
        return RsDuplicateUnicodeString(Input, Output);
    }

    status = ObReferenceObjectByHandle(handle, 0, *IoFileObjectType,
                                       KernelMode,
                                       (PVOID *)&fileObject, NULL);
    ZwClose(handle);
    if (!NT_SUCCESS(status) || fileObject == NULL ||
        fileObject->DeviceObject == NULL) {
        if (fileObject != NULL) {
            ObDereferenceObject(fileObject);
        }
        return RsDuplicateUnicodeString(Input, Output);
    }

    status = ObQueryNameString(fileObject->DeviceObject, NULL, 0,
                               &nameLength);
    if (status != STATUS_INFO_LENGTH_MISMATCH || nameLength == 0 ||
        nameLength > (RS_MAX_PATH_CHARS * sizeof(WCHAR))) {
        ObDereferenceObject(fileObject);
        return RsDuplicateUnicodeString(Input, Output);
    }
    nameInfo = (POBJECT_NAME_INFORMATION)RsAllocate(nameLength);
    if (nameInfo == NULL) {
        ObDereferenceObject(fileObject);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = ObQueryNameString(fileObject->DeviceObject, nameInfo,
                               nameLength, &nameLength);
    if (!NT_SUCCESS(status)) {
        RsFree(nameInfo);
        ObDereferenceObject(fileObject);
        return RsDuplicateUnicodeString(Input, Output);
    }

    /* Result = device name + FileObject->FileName (starts with '\'). */
    {
        SIZE_T totalBytes = (SIZE_T)nameInfo->Name.Length +
                            fileObject->FileName.Length;
        PWCHAR buffer;
        if (totalBytes == 0 ||
            totalBytes > (RS_MAX_PATH_CHARS * sizeof(WCHAR))) {
            RsFree(nameInfo);
            ObDereferenceObject(fileObject);
            return RsDuplicateUnicodeString(Input, Output);
        }
        buffer = (PWCHAR)RsAllocate(totalBytes + sizeof(WCHAR));
        if (buffer == NULL) {
            RsFree(nameInfo);
            ObDereferenceObject(fileObject);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        RtlCopyMemory(buffer, nameInfo->Name.Buffer, nameInfo->Name.Length);
        RtlCopyMemory((PUCHAR)buffer + nameInfo->Name.Length,
                      fileObject->FileName.Buffer,
                      fileObject->FileName.Length);
        buffer[totalBytes / sizeof(WCHAR)] = L'\0';
        Output->Buffer = buffer;
        Output->Length = (USHORT)totalBytes;
        Output->MaximumLength = (USHORT)(totalBytes + sizeof(WCHAR));
    }

    RsFree(nameInfo);
    ObDereferenceObject(fileObject);
    return STATUS_SUCCESS;
}

/* Query one registry value into a fresh allocation.  PASSIVE_LEVEL. */
static NTSTATUS
RsQueryRegistryValue(HANDLE KeyHandle, PCWSTR ValueName,
                     PKEY_VALUE_PARTIAL_INFORMATION *ValueInfo)
{
    UNICODE_STRING name;
    ULONG resultLength = 0;
    PKEY_VALUE_PARTIAL_INFORMATION info;
    NTSTATUS status;

    *ValueInfo = NULL;
    RtlInitUnicodeString(&name, ValueName);

    status = ZwQueryValueKey(KeyHandle, &name, KeyValuePartialInformation,
                             NULL, 0, &resultLength);
    if (status != STATUS_BUFFER_TOO_SMALL &&
        status != STATUS_BUFFER_OVERFLOW) {
        return status;
    }
    if (resultLength == 0 || resultLength > RS_MAX_REGISTRY_VALUE_BYTES) {
        return STATUS_INVALID_PARAMETER;
    }
    info = (PKEY_VALUE_PARTIAL_INFORMATION)RsAllocate(resultLength);
    if (info == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = ZwQueryValueKey(KeyHandle, &name, KeyValuePartialInformation,
                             info, resultLength, &resultLength);
    if (!NT_SUCCESS(status)) {
        RsFree(info);
        return status;
    }
    *ValueInfo = info;
    return STATUS_SUCCESS;
}

static BOOLEAN
RsReadRegistryDword(HANDLE KeyHandle, PCWSTR ValueName, PULONG Value)
{
    PKEY_VALUE_PARTIAL_INFORMATION info = NULL;
    BOOLEAN ok = FALSE;
    if (NT_SUCCESS(RsQueryRegistryValue(KeyHandle, ValueName, &info)) &&
        info->Type == REG_DWORD && info->DataLength >= sizeof(ULONG)) {
        RtlCopyMemory(Value, info->Data, sizeof(ULONG));
        ok = TRUE;
    }
    RsFree(info);
    return ok;
}

/*
 * Read a REG_SZ value and store it (converted to NT form when it is a
 * DOS path) into Destination, replacing any previous content.
 */
static VOID
RsReadRegistryRoot(HANDLE KeyHandle, PCWSTR ValueName,
                   PUNICODE_STRING Destination, PCWSTR DefaultValue)
{
    PKEY_VALUE_PARTIAL_INFORMATION info = NULL;
    UNICODE_STRING raw;
    UNICODE_STRING converted;
    NTSTATUS status;

    RtlZeroMemory(&raw, sizeof(raw));
    RtlZeroMemory(&converted, sizeof(converted));

    if (NT_SUCCESS(RsQueryRegistryValue(KeyHandle, ValueName, &info)) &&
        (info->Type == REG_SZ || info->Type == REG_EXPAND_SZ) &&
        info->DataLength >= sizeof(WCHAR) &&
        info->DataLength <= (RS_MAX_ROOT_CHARS * sizeof(WCHAR))) {
        raw.Buffer = (PWCHAR)info->Data;
        raw.Length = (USHORT)info->DataLength;
        /* Registry strings are not guaranteed NUL-terminated. */
        while (raw.Length >= sizeof(WCHAR) &&
               raw.Buffer[(raw.Length / sizeof(WCHAR)) - 1] == L'\0') {
            raw.Length -= sizeof(WCHAR);
        }
        raw.MaximumLength = raw.Length;
    }
    if (raw.Length == 0) {
        RtlInitUnicodeString(&raw, DefaultValue);
    }

    status = RsConvertToNtPath(&raw, &converted);
    RsFree(info);
    if (NT_SUCCESS(status) && converted.Length != 0) {
        RsFreeUnicodeString(Destination);
        *Destination = converted;
    } else {
        RsFreeUnicodeString(&converted);
        RsLogWarn("could not read root %ws; keeping previous value",
                  ValueName);
    }
}

/* Open <RegistryPath>\<SubKey> for reading.  Caller closes the handle. */
static NTSTATUS
RsOpenRegistrySubKey(PCWSTR SubKey, PHANDLE KeyHandle)
{
    UNICODE_STRING keyPath;
    OBJECT_ATTRIBUTES attributes;
    SIZE_T bytes;
    PWCHAR buffer;
    NTSTATUS status;

    *KeyHandle = NULL;
    if (g_RegistryPath.Length == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    bytes = (SIZE_T)g_RegistryPath.Length +
            (RsWcsLen(SubKey) + 1) * sizeof(WCHAR);
    if (bytes > (RS_MAX_PATH_CHARS * sizeof(WCHAR))) {
        return STATUS_INVALID_PARAMETER;
    }
    buffer = (PWCHAR)RsAllocate(bytes + sizeof(WCHAR));
    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(buffer, g_RegistryPath.Buffer, g_RegistryPath.Length);
    buffer[g_RegistryPath.Length / sizeof(WCHAR)] = L'\\';
    RtlCopyMemory((PUCHAR)buffer + g_RegistryPath.Length + sizeof(WCHAR),
                  SubKey, RsWcsLen(SubKey) * sizeof(WCHAR));
    buffer[bytes / sizeof(WCHAR)] = L'\0';

    keyPath.Buffer = buffer;
    keyPath.Length = (USHORT)bytes;
    keyPath.MaximumLength = (USHORT)(bytes + sizeof(WCHAR));

    InitializeObjectAttributes(&attributes, &keyPath,
                               OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
                               NULL, NULL);
    status = ZwOpenKey(KeyHandle, KEY_READ, &attributes);
    RsFree(buffer);
    return status;
}

/*
 * Load Parameters (Mode, roots, flags) and the instance Altitude.
 * Missing values fall back to safe defaults; failures never abort load
 * because a filter that refuses to load protects nothing, while the
 * defaults still fail closed on Defense/vault/canary paths.
 */
static VOID
RsReadRegistryParameters(VOID)
{
    HANDLE key = NULL;
    ULONG value;
    PKEY_VALUE_PARTIAL_INFORMATION info = NULL;

    /* Defaults first, so classification works even with no registry. */
    {
        UNICODE_STRING raw;
        RtlInitUnicodeString(&raw, RS_DEFAULT_DEFENSE_ROOT);
        (VOID)RsConvertToNtPath(&raw, &g_DefenseRoot);
        RtlInitUnicodeString(&raw, RS_DEFAULT_VAULT_ROOT);
        (VOID)RsConvertToNtPath(&raw, &g_VaultRoot);
    }

    if (!NT_SUCCESS(RsOpenRegistrySubKey(L"Parameters", &key))) {
        RsLogWarn("no Parameters key; using defaults (mode=enforce)");
        return;
    }

    if (RsReadRegistryDword(key, RS_REG_MODE, &value) &&
        value <= RS_MODE_FAIL_CLOSED_PROTECTED) {
        g_Mode = value;
    }
    if (RsReadRegistryDword(key, RS_REG_REQUIRE_SERVICE_PATH, &value)) {
        g_RequireServicePath = (value != 0) ? 1 : 0;
    }
    RsReadRegistryRoot(key, RS_REG_DEFENSE_ROOT, &g_DefenseRoot,
                       RS_DEFAULT_DEFENSE_ROOT);
    /* The service interpreter/launcher may live outside DefenseRoot
       (for example a system Python installation), so its permitted
       image root is configured separately.  Absent ServiceRoot, the
       DefenseRoot check remains the fallback. */
    RsReadRegistryRoot(key, RS_REG_SERVICE_ROOT, &g_ServiceRoot, L"");
    RsReadRegistryRoot(key, RS_REG_VAULT_ROOT, &g_VaultRoot,
                       RS_DEFAULT_VAULT_ROOT);

    /* ProtectedRoots: REG_MULTI_SZ of DOS or NT paths. */
    if (NT_SUCCESS(RsQueryRegistryValue(key, RS_REG_PROTECTED_ROOTS,
                                        &info)) &&
        info->Type == REG_MULTI_SZ && info->DataLength >= sizeof(WCHAR)) {
        PWCHAR cursor = (PWCHAR)info->Data;
        PWCHAR end = (PWCHAR)((PUCHAR)info->Data + info->DataLength);
        ULONG added = 0;
        while (cursor < end && *cursor != L'\0' &&
               added < RS_MAX_PROTECTED_ROOTS) {
            UNICODE_STRING raw;
            UNICODE_STRING converted;
            SIZE_T chars = 0;
            while (cursor + chars < end && cursor[chars] != L'\0') {
                chars++;
            }
            if (chars > 0 && chars <= RS_MAX_ROOT_CHARS) {
                raw.Buffer = cursor;
                raw.Length = (USHORT)(chars * sizeof(WCHAR));
                raw.MaximumLength = raw.Length;
                RtlZeroMemory(&converted, sizeof(converted));
                if (NT_SUCCESS(RsConvertToNtPath(&raw, &converted))) {
                    (VOID)RsAddProtectedRoot(&converted);
                    RsFreeUnicodeString(&converted);
                    added++;
                }
            }
            cursor += chars + 1;
        }
    }
    RsFree(info);
    ZwClose(key);

    /* Altitude is owned by the INF instance registration; read it back
     * purely so logs/status can report the effective value. */
    key = NULL;
    if (NT_SUCCESS(RsOpenRegistrySubKey(
            L"Instances\\" RS_INSTANCE_NAME, &key))) {
        info = NULL;
        if (NT_SUCCESS(RsQueryRegistryValue(key, L"Altitude", &info)) &&
            info->Type == REG_SZ && info->DataLength >= sizeof(WCHAR) &&
            info->DataLength <= 32 * sizeof(WCHAR)) {
            UNICODE_STRING raw;
            raw.Buffer = (PWCHAR)info->Data;
            raw.Length = (USHORT)info->DataLength;
            while (raw.Length >= sizeof(WCHAR) &&
                   raw.Buffer[(raw.Length / sizeof(WCHAR)) - 1] == L'\0') {
                raw.Length -= sizeof(WCHAR);
            }
            raw.MaximumLength = raw.Length;
            (VOID)RsDuplicateUnicodeString(&raw, &g_Altitude);
        }
        RsFree(info);
        ZwClose(key);
    }
}

/* AllowUnload is read dynamically so an administrator can permit a
 * maintenance unload without rebooting: set the DWORD to 1, then
 * `fltmc unload RavenSecFilter`. */
static BOOLEAN
RsUnloadPermitted(VOID)
{
    HANDLE key = NULL;
    ULONG value = 0;
    BOOLEAN permitted = FALSE;

    if (g_Mode == RS_MODE_MONITOR_ONLY) {
        return TRUE;
    }
    if (NT_SUCCESS(RsOpenRegistrySubKey(L"Parameters", &key))) {
        if (RsReadRegistryDword(key, RS_REG_ALLOW_UNLOAD, &value) &&
            value != 0) {
            permitted = TRUE;
        }
        ZwClose(key);
    }
    return permitted;
}

/* ------------------------------------------------------------------ */
/* Process identity and bypass rules                                   */
/* ------------------------------------------------------------------ */

/*
 * Critical Windows processes.  These are only bypassed for Windows /
 * System Volume Information paths (see RsIsCriticalSystemActivity);
 * the same image name anywhere else, or touching user data, is
 * evaluated like any other process.  This is a boot/servicing safety
 * valve, not an allowlist.
 */
static const PCSTR g_CriticalProcessNames[] = {
    "System", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "svchost.exe", "spoolsv.exe",
    "TrustedInstaller.exe", "TiWorker.exe", "SearchIndexer.exe",
    "MsMpEng.exe", "dwm.exe", "fontdrvhost.exe", "Registry",
};

static BOOLEAN
RsIsCriticalProcess(PEPROCESS Process)
{
    PUCHAR imageName;
    SIZE_T i;

    if (Process == NULL) {
        return FALSE;
    }
    imageName = PsGetProcessImageFileName(Process);
    if (imageName == NULL) {
        return FALSE;
    }
    for (i = 0; i < RTL_NUMBER_OF(g_CriticalProcessNames); i++) {
        if (_stricmp((PCSTR)imageName, g_CriticalProcessNames[i]) == 0) {
            return TRUE;
        }
    }
    return FALSE;
}

/* Is this path inside Windows or System Volume Information? */
static BOOLEAN
RsIsSystemPath(PCUNICODE_STRING Path)
{
    return (BOOLEAN)(
        RsPathContainsInsensitive(Path, L"\\Windows\\") ||
        RsPathHasComponent(Path, L"System Volume Information") ||
        RsPathContainsInsensitive(Path, L"\\$Recycle.Bin\\") ||
        RsPathEndsWithInsensitive(Path, L"\\pagefile.sys") ||
        RsPathEndsWithInsensitive(Path, L"\\hiberfil.sys") ||
        RsPathEndsWithInsensitive(Path, L"\\swapfile.sys"));
}

/* ------------------------------------------------------------------ */
/* File-name retrieval                                                 */
/* ------------------------------------------------------------------ */

/*
 * Obtain the normalized NT path for the target file into a fresh
 * allocation.  Falls back to the opened name, then to volume name +
 * FileObject name.  IRQL must be <= APC_LEVEL.
 */
static NTSTATUS
RsGetFilePath(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
              PUNICODE_STRING Path)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;

    Path->Buffer = NULL;
    Path->Length = 0;
    Path->MaximumLength = 0;

    status = FltGetFileNameInformation(
        Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo);
    if (!NT_SUCCESS(status)) {
        status = FltGetFileNameInformation(
            Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT,
            &nameInfo);
    }
    if (NT_SUCCESS(status) && nameInfo != NULL) {
        status = RsDuplicateUnicodeString(&nameInfo->Name, Path);
        FltReleaseFileNameInformation(nameInfo);
        if (NT_SUCCESS(status)) {
            return STATUS_SUCCESS;
        }
    }

    /* Fallback: volume device name + FileObject relative name. */
    if (FltObjects != NULL && FltObjects->Volume != NULL &&
        Data->Iopb != NULL && Data->Iopb->TargetFileObject != NULL) {
        ULONG volumeLength = 0;
        PUNICODE_STRING volumeName = NULL;
        PFILE_OBJECT fileObject = Data->Iopb->TargetFileObject;
        SIZE_T totalBytes;
        PWCHAR buffer;

        status = FltGetVolumeName(FltObjects->Volume, NULL, &volumeLength);
        if (status != STATUS_BUFFER_TOO_SMALL || volumeLength == 0 ||
            volumeLength > (RS_MAX_PATH_CHARS * sizeof(WCHAR))) {
            return STATUS_UNSUCCESSFUL;
        }
        volumeName = (PUNICODE_STRING)RsAllocate(
            sizeof(UNICODE_STRING) + volumeLength + sizeof(WCHAR));
        if (volumeName == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        volumeName->Buffer = (PWCHAR)(volumeName + 1);
        volumeName->Length = 0;
        volumeName->MaximumLength = (USHORT)(volumeLength + sizeof(WCHAR));
        status = FltGetVolumeName(FltObjects->Volume, volumeName,
                                  &volumeLength);
        if (!NT_SUCCESS(status)) {
            RsFree(volumeName);
            return status;
        }

        totalBytes = (SIZE_T)volumeName->Length + fileObject->FileName.Length;
        if (totalBytes == 0 ||
            totalBytes > (RS_MAX_PATH_CHARS * sizeof(WCHAR))) {
            RsFree(volumeName);
            return STATUS_INVALID_PARAMETER;
        }
        buffer = (PWCHAR)RsAllocate(totalBytes + sizeof(WCHAR));
        if (buffer == NULL) {
            RsFree(volumeName);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        RtlCopyMemory(buffer, volumeName->Buffer, volumeName->Length);
        RtlCopyMemory((PUCHAR)buffer + volumeName->Length,
                      fileObject->FileName.Buffer,
                      fileObject->FileName.Length);
        buffer[totalBytes / sizeof(WCHAR)] = L'\0';
        RsFree(volumeName);

        Path->Buffer = buffer;
        Path->Length = (USHORT)totalBytes;
        Path->MaximumLength = (USHORT)(totalBytes + sizeof(WCHAR));
        return STATUS_SUCCESS;
    }
    return STATUS_UNSUCCESSFUL;
}

/*
 * Extract the rename target path from a FILE_RENAME_INFORMATION buffer
 * into a fresh allocation.  Handles absolute NT names, volume-relative
 * names and RootDirectory-relative names.  All lengths are validated
 * against the caller-supplied buffer length before any read.
 */
static NTSTATUS
RsGetRenameTarget(PFLT_CALLBACK_DATA Data,
                  PCFLT_RELATED_OBJECTS FltObjects,
                  PUNICODE_STRING TargetPath)
{
    PFILE_RENAME_INFORMATION renameInfo;
    ULONG bufferLength;
    ULONG nameBytes;
    UNICODE_STRING relativeName;
    NTSTATUS status;

    TargetPath->Buffer = NULL;
    TargetPath->Length = 0;
    TargetPath->MaximumLength = 0;

    if (Data->Iopb == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    renameInfo = (PFILE_RENAME_INFORMATION)
        Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    bufferLength = Data->Iopb->Parameters.SetFileInformation.Length;
    if (renameInfo == NULL ||
        bufferLength < (ULONG)FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName)) {
        return STATUS_INVALID_PARAMETER;
    }
    nameBytes = renameInfo->FileNameLength;
    if (nameBytes == 0 ||
        nameBytes > (RS_MAX_PATH_CHARS * sizeof(WCHAR)) ||
        (nameBytes % sizeof(WCHAR)) != 0 ||
        (ULONG)FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) + nameBytes >
            bufferLength) {
        return STATUS_INVALID_PARAMETER;
    }

    relativeName.Buffer = renameInfo->FileName;
    relativeName.Length = (USHORT)nameBytes;
    relativeName.MaximumLength = (USHORT)nameBytes;

    if (renameInfo->RootDirectory != NULL) {
        /* Name is relative to the directory handle: resolve the
         * directory's NT path and append. */
        PFILE_OBJECT dirObject = NULL;
        POBJECT_NAME_INFORMATION nameInfo = NULL;
        ULONG nameLength = 0;
        SIZE_T totalBytes;
        PWCHAR buffer;

        status = ObReferenceObjectByHandle(
            renameInfo->RootDirectory, 0, *IoFileObjectType,
            Data->RequestorMode, (PVOID *)&dirObject, NULL);
        if (!NT_SUCCESS(status) || dirObject == NULL) {
            return STATUS_UNSUCCESSFUL;
        }
        status = ObQueryNameString(dirObject, NULL, 0, &nameLength);
        if (status == STATUS_INFO_LENGTH_MISMATCH && nameLength != 0 &&
            nameLength <= (RS_MAX_PATH_CHARS * sizeof(WCHAR))) {
            nameInfo = (POBJECT_NAME_INFORMATION)RsAllocate(nameLength);
            if (nameInfo != NULL) {
                status = ObQueryNameString(dirObject, nameInfo,
                                           nameLength, &nameLength);
            } else {
                status = STATUS_INSUFFICIENT_RESOURCES;
            }
        }
        ObDereferenceObject(dirObject);
        if (!NT_SUCCESS(status) || nameInfo == NULL) {
            RsFree(nameInfo);
            return STATUS_UNSUCCESSFUL;
        }

        totalBytes = (SIZE_T)nameInfo->Name.Length + sizeof(WCHAR) +
                     relativeName.Length;
        if (totalBytes > (RS_MAX_PATH_CHARS * sizeof(WCHAR))) {
            RsFree(nameInfo);
            return STATUS_INVALID_PARAMETER;
        }
        buffer = (PWCHAR)RsAllocate(totalBytes + sizeof(WCHAR));
        if (buffer == NULL) {
            RsFree(nameInfo);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        RtlCopyMemory(buffer, nameInfo->Name.Buffer, nameInfo->Name.Length);
        buffer[nameInfo->Name.Length / sizeof(WCHAR)] = L'\\';
        RtlCopyMemory((PUCHAR)buffer + nameInfo->Name.Length +
                          sizeof(WCHAR),
                      relativeName.Buffer, relativeName.Length);
        buffer[totalBytes / sizeof(WCHAR)] = L'\0';
        RsFree(nameInfo);

        TargetPath->Buffer = buffer;
        TargetPath->Length = (USHORT)totalBytes;
        TargetPath->MaximumLength = (USHORT)(totalBytes + sizeof(WCHAR));
        return STATUS_SUCCESS;
    }

    if (relativeName.Length >= sizeof(WCHAR) &&
        relativeName.Buffer[0] == L'\\') {
        /* Already an NT path (possibly volume-relative \dir\file). */
        if (relativeName.Length >= 8 * sizeof(WCHAR) &&
            RsPathContainsInsensitive(&relativeName, L"\\Device\\") &&
            relativeName.Buffer[1] == L'D') {
            return RsDuplicateUnicodeString(&relativeName, TargetPath);
        }
        /* Volume-relative: prepend the volume device name. */
        if (FltObjects != NULL && FltObjects->Volume != NULL) {
            ULONG volumeLength = 0;
            PUNICODE_STRING volumeName;
            SIZE_T totalBytes;
            PWCHAR buffer;

            status = FltGetVolumeName(FltObjects->Volume, NULL,
                                      &volumeLength);
            if (status != STATUS_BUFFER_TOO_SMALL || volumeLength == 0 ||
                volumeLength > (RS_MAX_PATH_CHARS * sizeof(WCHAR))) {
                return RsDuplicateUnicodeString(&relativeName, TargetPath);
            }
            volumeName = (PUNICODE_STRING)RsAllocate(
                sizeof(UNICODE_STRING) + volumeLength + sizeof(WCHAR));
            if (volumeName == NULL) {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            volumeName->Buffer = (PWCHAR)(volumeName + 1);
            volumeName->Length = 0;
            volumeName->MaximumLength =
                (USHORT)(volumeLength + sizeof(WCHAR));
            status = FltGetVolumeName(FltObjects->Volume, volumeName,
                                      &volumeLength);
            if (!NT_SUCCESS(status)) {
                RsFree(volumeName);
                return RsDuplicateUnicodeString(&relativeName, TargetPath);
            }
            totalBytes = (SIZE_T)volumeName->Length + relativeName.Length;
            if (totalBytes > (RS_MAX_PATH_CHARS * sizeof(WCHAR))) {
                RsFree(volumeName);
                return STATUS_INVALID_PARAMETER;
            }
            buffer = (PWCHAR)RsAllocate(totalBytes + sizeof(WCHAR));
            if (buffer == NULL) {
                RsFree(volumeName);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            RtlCopyMemory(buffer, volumeName->Buffer, volumeName->Length);
            RtlCopyMemory((PUCHAR)buffer + volumeName->Length,
                          relativeName.Buffer, relativeName.Length);
            buffer[totalBytes / sizeof(WCHAR)] = L'\0';
            RsFree(volumeName);
            TargetPath->Buffer = buffer;
            TargetPath->Length = (USHORT)totalBytes;
            TargetPath->MaximumLength = (USHORT)(totalBytes + sizeof(WCHAR));
            return STATUS_SUCCESS;
        }
        return RsDuplicateUnicodeString(&relativeName, TargetPath);
    }

    /* Bare file name: same directory as the source.  The caller fills
     * in the directory part; here we just return the name. */
    return RsDuplicateUnicodeString(&relativeName, TargetPath);
}

/* ------------------------------------------------------------------ */
/* Decision request to the Defense Service                             */
/* ------------------------------------------------------------------ */

static VOID
RsCopyPathToEvent(PCUNICODE_STRING Path, PWCHAR Destination)
{
    SIZE_T chars;
    RtlZeroMemory(Destination, RS_PATH_MAX_CHARS * sizeof(WCHAR));
    if (Path == NULL || Path->Buffer == NULL) {
        return;
    }
    chars = Path->Length / sizeof(WCHAR);
    if (chars > RS_PATH_MAX_CHARS - 1) {
        chars = RS_PATH_MAX_CHARS - 1;
    }
    RtlCopyMemory(Destination, Path->Buffer, chars * sizeof(WCHAR));
    Destination[chars] = L'\0';
}

/*
 * Send one event to the connected service and wait for its decision.
 * Returns STATUS_SUCCESS with a validated action/delay, or an error
 * (no client, timeout, malformed reply) meaning "apply local rules".
 * No lock is held across the send.
 */
static NTSTATUS
RsRequestDecision(ULONG Operation, ULONG Flags, ULONG DesiredAccess,
                  ULONG FileAttributes, ULONGLONG FileSize,
                  PCUNICODE_STRING Path, PCUNICODE_STRING TargetPath,
                  PULONG Action, PULONG DelayMs)
{
    PFLT_PORT clientPort = NULL;
    PRS_EVENT_MESSAGE event = NULL;
    PRS_DECISION_MESSAGE reply = NULL;
    ULONG replyLength;
    LARGE_INTEGER timeout;
    LONGLONG requestId;
    NTSTATUS status;

    *Action = RS_ACTION_ALLOW;
    *DelayMs = 0;

    if (!ExAcquireRundownProtection(&g_ClientPortRundown)) {
        return STATUS_PORT_DISCONNECTED;
    }
    ExAcquireFastMutex(&g_StateLock);
    clientPort = g_ClientPort;
    ExReleaseFastMutex(&g_StateLock);
    if (clientPort == NULL) {
        ExReleaseRundownProtection(&g_ClientPortRundown);
        return STATUS_PORT_DISCONNECTED;
    }

    event = (PRS_EVENT_MESSAGE)RsAllocate(sizeof(RS_EVENT_MESSAGE));
    reply = (PRS_DECISION_MESSAGE)RsAllocate(sizeof(RS_DECISION_MESSAGE));
    if (event == NULL || reply == NULL) {
        RsFree(event);
        RsFree(reply);
        ExReleaseRundownProtection(&g_ClientPortRundown);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(event, sizeof(RS_EVENT_MESSAGE));
    RtlZeroMemory(reply, sizeof(RS_DECISION_MESSAGE));

    requestId = InterlockedIncrement64(&g_NextRequestId);
    event->header.magic = RS_PROTOCOL_MAGIC;
    event->header.version = (RS_UINT16)RS_PROTOCOL_VERSION;
    event->header.message_type = (RS_UINT16)RS_MSG_EVENT;
    event->header.message_size = sizeof(RS_EVENT_MESSAGE);
    event->header.reserved = 0;
    event->header.request_id = (RS_UINT64)requestId;
    {
        LARGE_INTEGER now;
        KeQuerySystemTime(&now);
        event->timestamp_filetime = (RS_UINT64)now.QuadPart;
    }
    event->process_id = HandleToULong(PsGetCurrentProcessId());
    event->thread_id = HandleToULong(PsGetCurrentThreadId());
    event->operation = Operation;
    event->flags = Flags;
    event->desired_access = DesiredAccess;
    event->file_attributes = FileAttributes;
    event->file_size = FileSize;
    RsCopyPathToEvent(Path, event->path);
    RsCopyPathToEvent(TargetPath, event->target_path);

    replyLength = sizeof(RS_DECISION_MESSAGE);
    timeout.QuadPart = -(LONGLONG)RS_DECISION_TIMEOUT_MS * 10000LL;
    status = FltSendMessage(g_Filter, &clientPort, event,
                           sizeof(RS_EVENT_MESSAGE), reply, &replyLength,
                           &timeout);

    if (NT_SUCCESS(status)) {
        if (replyLength < sizeof(RS_DECISION_MESSAGE) ||
            reply->header.magic != RS_PROTOCOL_MAGIC ||
            reply->header.version != RS_PROTOCOL_VERSION ||
            reply->header.message_type != RS_MSG_DECISION ||
            reply->header.message_size != sizeof(RS_DECISION_MESSAGE) ||
            reply->header.request_id != (RS_UINT64)requestId ||
            reply->action > RS_ACTION_DENY_TERMINATE_QUARANTINE) {
            RsLogWarn("malformed decision reply (len=%lu action=%lu); "
                      "applying local rules",
                      replyLength, reply->action);
            status = STATUS_INVALID_PARAMETER;
        } else {
            *Action = reply->action;
            *DelayMs = reply->delay_ms;
            if (*DelayMs > RS_MAX_THROTTLE_DELAY_MS) {
                *DelayMs = RS_MAX_THROTTLE_DELAY_MS;
            }
        }
    }

    RsFree(event);
    RsFree(reply);
    ExReleaseRundownProtection(&g_ClientPortRundown);
    return status;
}

/*
 * Local rules when the service is absent, times out or replies with
 * garbage.  Write-like operations only; reads are never denied locally.
 * See docs/PROTOCOL.md "Failure behavior".
 */
static ULONG
RsLocalDecision(ULONG Operation, ULONG Flags)
{
    ULONG mode = g_Mode;

    if (mode == RS_MODE_MONITOR_ONLY) {
        return RS_ACTION_ALLOW;
    }
    if (Operation == RS_OP_CREATE_READ) {
        return RS_ACTION_ALLOW;
    }
    if (Flags & (RS_EVENT_FLAG_DEFENSE_PATH | RS_EVENT_FLAG_VAULT_PATH |
                 RS_EVENT_FLAG_CANARY)) {
        return RS_ACTION_DENY;
    }
    if (mode == RS_MODE_FAIL_CLOSED_PROTECTED &&
        (Flags & (RS_EVENT_FLAG_BACKUP_PATH |
                  RS_EVENT_FLAG_SENSITIVE_PATH |
                  RS_EVENT_FLAG_PROTECTED_CANDIDATE))) {
        return RS_ACTION_DENY;
    }
    return RS_ACTION_ALLOW;
}

/* Apply a final action to the operation. */
static FLT_PREOP_CALLBACK_STATUS
RsApplyAction(PFLT_CALLBACK_DATA Data, ULONG Action, ULONG DelayMs)
{
    switch (Action) {
    case RS_ACTION_DENY:
    case RS_ACTION_DENY_AND_SUSPEND:
    case RS_ACTION_DENY_TERMINATE_QUARANTINE:
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;

    case RS_ACTION_THROTTLE:
        if (DelayMs != 0 && KeGetCurrentIrql() == PASSIVE_LEVEL) {
            LARGE_INTEGER interval;
            if (DelayMs > RS_MAX_THROTTLE_DELAY_MS) {
                DelayMs = RS_MAX_THROTTLE_DELAY_MS;
            }
            interval.QuadPart = -(LONGLONG)DelayMs * 10000LL;
            /* Non-alertable bounded delay; never at raised IRQL. */
            (VOID)KeDelayExecutionThread(KernelMode, FALSE, &interval);
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    case RS_ACTION_ALLOW:
    case RS_ACTION_MONITOR:
    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
}

/* ------------------------------------------------------------------ */
/* Pre-operation callback                                              */
/* ------------------------------------------------------------------ */

typedef struct _RS_OPERATION_INFO {
    ULONG Operation;        /* RS_OP_* */
    ULONG DesiredAccess;
    ULONG FileAttributes;
    BOOLEAN IsDirectory;
    BOOLEAN Interesting;    /* worth evaluating at all */
} RS_OPERATION_INFO, *PRS_OPERATION_INFO;

/* Decide whether this IRP is worth evaluating, and how to label it. */
static VOID
RsDescribeOperation(PFLT_CALLBACK_DATA Data, PRS_OPERATION_INFO Info)
{
    RtlZeroMemory(Info, sizeof(RS_OPERATION_INFO));

    switch (Data->Iopb->MajorFunction) {
    case IRP_MJ_CREATE: {
        ACCESS_MASK desired = 0;
        if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
            desired = Data->Iopb->Parameters.Create
                          .SecurityContext->DesiredAccess;
        }
        ULONG options = Data->Iopb->Parameters.Create.Options;
        ULONG disposition = (options >> 24) & 0xFF;
        Info->DesiredAccess = desired;
        Info->FileAttributes =
            Data->Iopb->Parameters.Create.FileAttributes;
        Info->IsDirectory =
            (BOOLEAN)((options & FILE_DIRECTORY_FILE) != 0 ||
                      (Info->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0);

        if ((desired & (FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE |
                        WRITE_DAC | WRITE_OWNER | GENERIC_WRITE |
                        GENERIC_ALL)) != 0 ||
            (options & FILE_DELETE_ON_CLOSE) != 0 ||
            disposition == FILE_OVERWRITE ||
            disposition == FILE_OVERWRITE_IF ||
            disposition == FILE_SUPERSEDE) {
            Info->Operation = RS_OP_CREATE_WRITE;
            Info->Interesting = TRUE;
        } else if ((desired & (FILE_READ_DATA | GENERIC_READ |
                               GENERIC_ALL)) != 0) {
            /* Reads are only interesting for canaries; the caller
             * cheap-checks the name before doing any real work. */
            Info->Operation = RS_OP_CREATE_READ;
            Info->Interesting = TRUE;
        }
        break;
    }

    case IRP_MJ_WRITE:
        Info->Operation = RS_OP_WRITE;
        Info->DesiredAccess = FILE_WRITE_DATA;
        Info->Interesting = TRUE;
        break;

    case IRP_MJ_SET_INFORMATION: {
        FILE_INFORMATION_CLASS infoClass =
            Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
        PVOID buffer = Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
        ULONG length = Data->Iopb->Parameters.SetFileInformation.Length;

        switch (infoClass) {
        case FileRenameInformation:
        case FileRenameInformationEx:
            Info->Operation = RS_OP_RENAME;
            Info->DesiredAccess = DELETE;
            Info->Interesting = TRUE;
            break;
        case FileDispositionInformation:
            if (buffer != NULL &&
                length >= sizeof(FILE_DISPOSITION_INFORMATION) &&
                ((PFILE_DISPOSITION_INFORMATION)buffer)->DeleteFile) {
                Info->Operation = RS_OP_DELETE;
                Info->DesiredAccess = DELETE;
                Info->Interesting = TRUE;
            }
            break;
        case FileDispositionInformationEx:
            if (buffer != NULL &&
                length >= sizeof(FILE_DISPOSITION_INFORMATION_EX) &&
                (((PFILE_DISPOSITION_INFORMATION_EX)buffer)->Flags &
                 FILE_DISPOSITION_DELETE) != 0) {
                Info->Operation = RS_OP_DELETE;
                Info->DesiredAccess = DELETE;
                Info->Interesting = TRUE;
            }
            break;
        case FileEndOfFileInformation:
            /* Truncation/extension is a write in effect. */
            Info->Operation = RS_OP_SET_INFORMATION;
            Info->DesiredAccess = FILE_WRITE_DATA;
            Info->Interesting = TRUE;
            break;
        default:
            break;
        }
        break;
    }

    case IRP_MJ_SET_SECURITY: {
        SECURITY_INFORMATION securityInfo =
            Data->Iopb->Parameters.SetSecurity.SecurityInformation;
        if ((securityInfo & (DACL_SECURITY_INFORMATION |
                             OWNER_SECURITY_INFORMATION)) != 0) {
            Info->Operation = RS_OP_SET_INFORMATION;
            Info->DesiredAccess = WRITE_DAC;
            Info->Interesting = TRUE;
        }
        break;
    }

    default:
        break;
    }
}

static FLT_PREOP_CALLBACK_STATUS
RsPreOperation(PFLT_CALLBACK_DATA Data,
               PCFLT_RELATED_OBJECTS FltObjects,
               PVOID *CompletionContext)
{
    RS_OPERATION_INFO info;
    PEPROCESS process;
    ULONG processId;
    LONGLONG createTime;
    ULONG cachedAction;
    UNICODE_STRING path;
    UNICODE_STRING targetPath;
    ULONG flags = 0;
    ULONG action = RS_ACTION_ALLOW;
    ULONG delayMs = 0;
    ULONGLONG fileSize = 0;
    NTSTATUS status;
    FLT_PREOP_CALLBACK_STATUS result = FLT_PREOP_SUCCESS_NO_CALLBACK;

    UNREFERENCED_PARAMETER(CompletionContext);
    RtlZeroMemory(&path, sizeof(path));
    RtlZeroMemory(&targetPath, sizeof(targetPath));

    if (Data == NULL || Data->Iopb == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /*
     * Hard bypasses first: paging I/O must never block (deadlock /
     * bugcheck risk), kernel requestors are trusted system activity,
     * and nothing may wait above APC_LEVEL.
     */
    if ((Data->Iopb->IrpFlags & (IRP_PAGING_IO |
                                 IRP_SYNCHRONOUS_PAGING_IO)) != 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->RequestorMode == KernelMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (KeGetCurrentIrql() > APC_LEVEL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    process = PsGetCurrentProcess();
    processId = HandleToULong(PsGetCurrentProcessId());
    if (processId == 4 || process == PsInitialSystemProcess) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    /* The Defense Service itself must be able to write its vault,
     * logs and quarantine without asking itself for permission. */
    if (g_ServiceProcess != NULL && process == g_ServiceProcess) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    RsDescribeOperation(Data, &info);
    if (!info.Interesting) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    createTime = PsGetProcessCreateTimeQuadPart(process);

    /*
     * Read opens: only canary reads are interesting, and only when the
     * cheap name check suggests one.  Everything else passes through
     * with no name query and no service round-trip.
     */
    if (info.Operation == RS_OP_CREATE_READ) {
        PFILE_OBJECT fileObject = Data->Iopb->TargetFileObject;
        if (fileObject == NULL ||
            !RsPathContainsInsensitive(&fileObject->FileName,
                                       L".ravencanary")) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
    }

    /*
     * Cached decisions.  A cached deny applies to every write-like
     * operation immediately.  A cached allow/monitor only skips the
     * service round-trip for plain writes (creates, renames and
     * deletes still go to the service, so mass-encryption behaviour
     * stays visible), and never for anything that looks like Defense,
     * vault, canary or backup material.
     */
    if (g_Mode != RS_MODE_MONITOR_ONLY &&
        RsLookupCache(processId, createTime, &cachedAction)) {
        if (cachedAction >= RS_ACTION_DENY) {
            if (info.Operation != RS_OP_CREATE_READ) {
                return RsApplyAction(Data, cachedAction, 0);
            }
        } else if (cachedAction == RS_ACTION_THROTTLE) {
            return RsApplyAction(Data, RS_ACTION_THROTTLE, 50);
        } else if (info.Operation == RS_OP_WRITE) {
            PFILE_OBJECT fileObject = Data->Iopb->TargetFileObject;
            if (fileObject != NULL &&
                !RsNameLooksCritical(&fileObject->FileName)) {
                return FLT_PREOP_SUCCESS_NO_CALLBACK;
            }
        }
    }

    /* Full path (and rename target) for classification + the event. */
    status = RsGetFilePath(Data, FltObjects, &path);
    if (!NT_SUCCESS(status) || path.Length == 0) {
        /*
         * Without a path we cannot classify.  Allowing is the safe
         * choice for system stability; the service still sees the
         * process through its other telemetry.  Never fail closed on
         * an unknown path.
         */
        RsFreeUnicodeString(&path);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    flags = RsClassifyPath(&path);

    if (info.Operation == RS_OP_RENAME) {
        status = RsGetRenameTarget(Data, FltObjects, &targetPath);
        if (NT_SUCCESS(status) && targetPath.Length != 0) {
            /*
             * Bare-name targets are relative to the source directory.
             * Classification by flags still works for extension/root
             * checks in most cases; expand when we can.
             */
            if (targetPath.Buffer[0] != L'\\') {
                SIZE_T i;
                SIZE_T pathChars = path.Length / sizeof(WCHAR);
                SIZE_T dirChars = 0;
                for (i = 0; i < pathChars; i++) {
                    if (path.Buffer[i] == L'\\') {
                        dirChars = i + 1;
                    }
                }
                if (dirChars > 0) {
                    UNICODE_STRING expanded;
                    SIZE_T totalBytes = dirChars * sizeof(WCHAR) +
                                        targetPath.Length;
                    PWCHAR buffer = NULL;
                    RtlZeroMemory(&expanded, sizeof(expanded));
                    if (totalBytes <=
                        (RS_MAX_PATH_CHARS * sizeof(WCHAR))) {
                        buffer = (PWCHAR)RsAllocate(totalBytes +
                                                    sizeof(WCHAR));
                    }
                    if (buffer != NULL) {
                        RtlCopyMemory(buffer, path.Buffer,
                                      dirChars * sizeof(WCHAR));
                        RtlCopyMemory((PUCHAR)buffer +
                                          dirChars * sizeof(WCHAR),
                                      targetPath.Buffer,
                                      targetPath.Length);
                        buffer[totalBytes / sizeof(WCHAR)] = L'\0';
                        expanded.Buffer = buffer;
                        expanded.Length = (USHORT)totalBytes;
                        expanded.MaximumLength =
                            (USHORT)(totalBytes + sizeof(WCHAR));
                        RsFreeUnicodeString(&targetPath);
                        targetPath = expanded;
                    }
                }
            }
            flags |= RsClassifyPath(&targetPath);
        }
    }

    if (info.IsDirectory) {
        flags |= RS_EVENT_FLAG_DIRECTORY;
    }

    /* Boot/servicing safety valve (see RsIsCriticalProcess). */
    if (RsIsCriticalProcess(process) && RsIsSystemPath(&path) &&
        (targetPath.Length == 0 || RsIsSystemPath(&targetPath))) {
        goto Cleanup;
    }

    /* Best-effort file size for the service's risk scoring. */
    if (info.Operation == RS_OP_WRITE ||
        info.Operation == RS_OP_SET_INFORMATION) {
        FILE_STANDARD_INFORMATION standardInfo;
        if (FltObjects->Instance != NULL &&
            NT_SUCCESS(FltQueryInformationFile(
                FltObjects->Instance, Data->Iopb->TargetFileObject,
                &standardInfo, sizeof(standardInfo),
                FileStandardInformation, NULL))) {
            if (standardInfo.EndOfFile.QuadPart > 0) {
                fileSize = (ULONGLONG)standardInfo.EndOfFile.QuadPart;
            }
        }
    }

    status = RsRequestDecision(info.Operation, flags, info.DesiredAccess,
                               info.FileAttributes, fileSize, &path,
                               &targetPath, &action, &delayMs);
    if (!NT_SUCCESS(status)) {
        action = RsLocalDecision(info.Operation, flags);
        delayMs = 0;
    }

    if (g_Mode == RS_MODE_MONITOR_ONLY) {
        /* Observe only: the service still received the event above. */
        action = RS_ACTION_ALLOW;
        delayMs = 0;
    }

    /*
     * Cache strong negative decisions locally so a blocked process
     * cannot flood the service with thousands of identical requests.
     * Positive decisions are only cached when the service explicitly
     * asks via policy update.
     */
    if (action >= RS_ACTION_DENY) {
        RsStoreCache(processId, createTime, action,
                     RS_AUTO_DENY_CACHE_TTL_SECONDS);
        RsLogInfo("denied op=%lu pid=%lu flags=0x%lx path=%wZ",
                  info.Operation, processId, flags, &path);
    } else if (action == RS_ACTION_THROTTLE) {
        RsStoreCache(processId, createTime, action,
                     RS_AUTO_THROTTLE_CACHE_TTL_SECONDS);
    }

    result = RsApplyAction(Data, action, delayMs);

Cleanup:
    RsFreeUnicodeString(&path);
    RsFreeUnicodeString(&targetPath);
    return result;
}

/* ------------------------------------------------------------------ */
/* Filter Communication Port callbacks                                 */
/* ------------------------------------------------------------------ */

/*
 * Only the real Defense Service may connect.  The port security
 * descriptor already restricts callers to SYSTEM/Administrators; on
 * top of that, when RequireServicePath is set (the default) the
 * connecting process image must live under the Defense root, so a
 * random elevated tool cannot impersonate the service and allowlist
 * an attack.  Set RequireServicePath=0 only for development builds
 * run from a build directory.
 */
static NTSTATUS
RsPortConnect(PFLT_PORT ClientPort, PVOID ServerPortCookie,
              PVOID ConnectionContext, ULONG SizeOfContext,
              PVOID *ConnectionPortCookie)
{
    PEPROCESS process = PsGetCurrentProcess();
    ULONG processId = HandleToULong(PsGetCurrentProcessId());

    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionPortCookie = NULL;

    if (g_RequireServicePath != 0 &&
        (g_ServiceRoot.Length != 0 || g_DefenseRoot.Length != 0) &&
        KeGetCurrentIrql() == PASSIVE_LEVEL) {
        PUNICODE_STRING imageName = NULL;
        NTSTATUS status = SeLocateProcessImageName(process, &imageName);
        if (NT_SUCCESS(status) && imageName != NULL) {
            BOOLEAN underRoot = RsPathIsUnderRoot(
                imageName,
                g_ServiceRoot.Length != 0 ? &g_ServiceRoot : &g_DefenseRoot);
            ExFreePool(imageName);
            if (!underRoot) {
                RsLogWarn("rejected service connection from pid=%lu "
                          "(image outside service root)", processId);
                return STATUS_ACCESS_DENIED;
            }
        }
    }

    ObReferenceObject(process);
    ExAcquireFastMutex(&g_StateLock);
    if (g_ClientPort != NULL) {
        ExReleaseFastMutex(&g_StateLock);
        ObDereferenceObject(process);
        return STATUS_ACCESS_DENIED; /* one service instance only */
    }
    /* Previous session's rundown has fully drained in disconnect
     * (or this is the first connection), so it can be re-armed
     * before the new port is published. */
    ExReInitializeRundownProtection(&g_ClientPortRundown);
    g_ClientPort = ClientPort;
    g_ServiceProcess = process;
    g_ServiceProcessId = processId;
    ExReleaseFastMutex(&g_StateLock);

    RsLogInfo("Defense Service connected (pid=%lu, mode=%lu)",
              processId, g_Mode);
    return STATUS_SUCCESS;
}

static VOID
RsPortDisconnect(PVOID ConnectionCookie)
{
    PFLT_PORT clientPort = NULL;
    PEPROCESS serviceProcess = NULL;

    UNREFERENCED_PARAMETER(ConnectionCookie);

    ExAcquireFastMutex(&g_StateLock);
    clientPort = g_ClientPort;
    serviceProcess = g_ServiceProcess;
    g_ClientPort = NULL;
    g_ServiceProcess = NULL;
    g_ServiceProcessId = 0;
    ExReleaseFastMutex(&g_StateLock);

    if (clientPort != NULL) {
        /* No FltSendMessage may still be using the port when it is
         * closed: wait for in-flight decision requests to finish. */
        ExWaitForRundownProtectionRelease(&g_ClientPortRundown);
        FltCloseClientPort(g_Filter, &clientPort);
    }
    if (serviceProcess != NULL) {
        ObDereferenceObject(serviceProcess);
    }
    /*
     * Cached allows were granted on the service's authority; they do
     * not survive its disappearance.  Local fail-closed rules take
     * over from here.
     */
    RsClearAllCache();
    RsLogWarn("Defense Service disconnected; local rules in effect");
}

static VOID
RsFillAck(PRS_DECISION_MESSAGE Ack, ULONGLONG RequestId)
{
    RtlZeroMemory(Ack, sizeof(RS_DECISION_MESSAGE));
    Ack->header.magic = RS_PROTOCOL_MAGIC;
    Ack->header.version = (RS_UINT16)RS_PROTOCOL_VERSION;
    Ack->header.message_type = (RS_UINT16)RS_MSG_DECISION;
    Ack->header.message_size = sizeof(RS_DECISION_MESSAGE);
    Ack->header.request_id = RequestId;
    Ack->action = RS_ACTION_ALLOW;
    Ack->risk_score = 0;
    Ack->delay_ms = 0;
    /* flags carries the current mode so heartbeat/status callers can
     * confirm the filter state without a separate message layout. */
    Ack->flags = g_Mode;
}

static NTSTATUS
RsPortMessage(PVOID PortCookie, PVOID InputBuffer,
              ULONG InputBufferLength, PVOID OutputBuffer,
              ULONG OutputBufferLength, PULONG ReturnOutputBufferLength)
{
    PRS_MESSAGE_HEADER header;
    PRS_POLICY_MESSAGE policy;
    UNICODE_STRING rawPath;
    UNICODE_STRING convertedPath;
    NTSTATUS status = STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(PortCookie);
    *ReturnOutputBufferLength = 0;

    if (InputBuffer == NULL ||
        InputBufferLength < sizeof(RS_MESSAGE_HEADER)) {
        return STATUS_INVALID_PARAMETER;
    }
    header = (PRS_MESSAGE_HEADER)InputBuffer;
    if (header->magic != RS_PROTOCOL_MAGIC ||
        header->version != RS_PROTOCOL_VERSION ||
        header->message_size != InputBufferLength) {
        return STATUS_INVALID_PARAMETER;
    }

    if (header->message_type == RS_MSG_HEARTBEAT ||
        header->message_type == RS_MSG_STATUS) {
        if (OutputBuffer != NULL &&
            OutputBufferLength >= sizeof(RS_DECISION_MESSAGE)) {
            RsFillAck((PRS_DECISION_MESSAGE)OutputBuffer,
                      header->request_id);
            *ReturnOutputBufferLength = sizeof(RS_DECISION_MESSAGE);
        }
        return STATUS_SUCCESS;
    }

    if (header->message_type != RS_MSG_POLICY_UPDATE ||
        InputBufferLength != sizeof(RS_POLICY_MESSAGE)) {
        return STATUS_INVALID_PARAMETER;
    }
    policy = (PRS_POLICY_MESSAGE)InputBuffer;

    /*
     * Policy path: copy it out of the message buffer (never write into
     * the caller's buffer) with guaranteed NUL termination.
     */
    RtlZeroMemory(&rawPath, sizeof(rawPath));
    RtlZeroMemory(&convertedPath, sizeof(convertedPath));
    {
        SIZE_T chars = 0;
        PWCHAR pathCopy;
        while (chars < RS_PATH_MAX_CHARS - 1 &&
               policy->path[chars] != L'\0') {
            chars++;
        }
        pathCopy = (PWCHAR)RsAllocate((chars + 1) * sizeof(WCHAR));
        if (pathCopy == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        RtlCopyMemory(pathCopy, policy->path, chars * sizeof(WCHAR));
        pathCopy[chars] = L'\0';
        rawPath.Buffer = pathCopy;
        rawPath.Length = (USHORT)(chars * sizeof(WCHAR));
        rawPath.MaximumLength = (USHORT)((chars + 1) * sizeof(WCHAR));
    }

    switch (policy->command) {
    case RS_POLICY_CACHE_PROCESS_DECISION:
        if (policy->action > RS_ACTION_DENY_TERMINATE_QUARANTINE ||
            policy->process_id == 0) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        /* Create time unknown here; TTL bounds the PID-reuse risk and
         * the service is expected to clear entries on process exit. */
        RsStoreCache(policy->process_id, 0, policy->action,
                     policy->ttl_seconds);
        break;

    case RS_POLICY_CLEAR_PROCESS_DECISION:
        RsClearCacheForProcess(policy->process_id);
        break;

    case RS_POLICY_ADD_PROTECTED_ROOT:
        if (rawPath.Length == 0) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        status = RsConvertToNtPath(&rawPath, &convertedPath);
        if (NT_SUCCESS(status)) {
            status = RsAddProtectedRoot(&convertedPath);
            RsFreeUnicodeString(&convertedPath);
        }
        break;

    case RS_POLICY_REMOVE_PROTECTED_ROOT:
        if (rawPath.Length == 0) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        /* Remove both the form sent and its converted form. */
        RsRemoveProtectedRoot(&rawPath);
        status = RsConvertToNtPath(&rawPath, &convertedPath);
        if (NT_SUCCESS(status)) {
            RsRemoveProtectedRoot(&convertedPath);
            RsFreeUnicodeString(&convertedPath);
            status = STATUS_SUCCESS;
        }
        break;

    case RS_POLICY_SET_MODE:
        if (policy->action > RS_MODE_FAIL_CLOSED_PROTECTED) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        g_Mode = policy->action;
        RsLogInfo("mode set to %lu by service", g_Mode);
        break;

    default:
        status = STATUS_INVALID_PARAMETER;
        break;
    }

    RsFreeUnicodeString(&rawPath);
    if (NT_SUCCESS(status) && OutputBuffer != NULL &&
        OutputBufferLength >= sizeof(RS_DECISION_MESSAGE)) {
        RsFillAck((PRS_DECISION_MESSAGE)OutputBuffer, header->request_id);
        *ReturnOutputBufferLength = sizeof(RS_DECISION_MESSAGE);
    }
    return status;
}

/* ------------------------------------------------------------------ */
/* Instance setup / teardown                                           */
/* ------------------------------------------------------------------ */

static NTSTATUS
RsInstanceSetup(PCFLT_RELATED_OBJECTS FltObjects,
                FLT_INSTANCE_SETUP_FLAGS Flags,
                DEVICE_TYPE VolumeDeviceType,
                FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    FLT_VOLUME_PROPERTIES volumeProperties;
    ULONG lengthReturned = 0;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeFilesystemType);

    /* Nothing to protect on optical/read-only media, and attaching
     * there only adds failure modes. */
    if (VolumeDeviceType == FILE_DEVICE_CD_ROM ||
        VolumeDeviceType == FILE_DEVICE_CD_ROM_FILE_SYSTEM) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    status = FltGetVolumeProperties(FltObjects->Volume,
                                    &volumeProperties,
                                    sizeof(volumeProperties),
                                    &lengthReturned);
    if (NT_SUCCESS(status) &&
        (volumeProperties.DeviceCharacteristics &
         FILE_READ_ONLY_DEVICE) != 0) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    /* Attach to fixed, removable and network volumes alike: user data
     * worth encrypting lives on all three. */
    return STATUS_SUCCESS;
}

static NTSTATUS
RsInstanceQueryTeardown(PCFLT_RELATED_OBJECTS FltObjects,
                        FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);

    /*
     * Anti-tamper: refuse manual detach while enforcing, unless an
     * administrator has set AllowUnload.  Mandatory teardown (volume
     * dismount, shutdown) does not consult this callback.
     */
    if (!RsUnloadPermitted()) {
        RsLogWarn("instance detach refused (anti-tamper)");
        return STATUS_FLT_DO_NOT_DETACH;
    }
    return STATUS_SUCCESS;
}

static VOID
RsInstanceTeardownStart(PCFLT_RELATED_OBJECTS FltObjects,
                        FLT_INSTANCE_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    /* No per-instance state to drain. */
}

static VOID
RsInstanceTeardownComplete(PCFLT_RELATED_OBJECTS FltObjects,
                           FLT_INSTANCE_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
}

/* ------------------------------------------------------------------ */
/* Registration, unload, DriverEntry                                   */
/* ------------------------------------------------------------------ */

static const FLT_OPERATION_REGISTRATION g_Operations[] = {
    { IRP_MJ_CREATE, 0, RsPreOperation, NULL },
    { IRP_MJ_WRITE, 0, RsPreOperation, NULL },
    { IRP_MJ_SET_INFORMATION, 0, RsPreOperation, NULL },
    { IRP_MJ_SET_SECURITY, 0, RsPreOperation, NULL },
    { IRP_MJ_OPERATION_END, 0, NULL, NULL }
};

static NTSTATUS
RsFilterUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    if ((Flags & FLTFL_FILTER_UNLOAD_MANDATORY) == 0 &&
        !RsUnloadPermitted()) {
        RsLogWarn("unload refused (anti-tamper); set AllowUnload=1 "
                  "under Parameters to permit maintenance unload");
        return STATUS_FLT_DO_NOT_DETACH;
    }

    RsLogInfo("unloading");
    if (g_ServerPort != NULL) {
        FltCloseCommunicationPort(g_ServerPort);
        g_ServerPort = NULL;
    }
    if (g_Filter != NULL) {
        FltUnregisterFilter(g_Filter);
        g_Filter = NULL;
    }
    RsClearAllCache();
    RsFreeAllRoots();
    RsFreeUnicodeString(&g_DefenseRoot);
    RsFreeUnicodeString(&g_ServiceRoot);
    RsFreeUnicodeString(&g_VaultRoot);
    RsFreeUnicodeString(&g_Altitude);
    RsFreeUnicodeString(&g_RegistryPath);
    return STATUS_SUCCESS;
}

NTSTATUS
DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    FLT_REGISTRATION registration;
    OBJECT_ATTRIBUTES portAttributes;
    UNICODE_STRING portName;
    PSECURITY_DESCRIPTOR securityDescriptor = NULL;
    NTSTATUS status;

    ExInitializeFastMutex(&g_StateLock);
    ExInitializeFastMutex(&g_PolicyLock);
    ExInitializeRundownProtection(&g_ClientPortRundown);
    InitializeListHead(&g_CacheList);
    InitializeListHead(&g_RootList);
    g_Mode = RS_MODE_ENFORCE;

    if (RegistryPath != NULL) {
        (VOID)RsDuplicateUnicodeString(RegistryPath, &g_RegistryPath);
    }
    RsReadRegistryParameters();

    RtlZeroMemory(&registration, sizeof(registration));
    registration.Size = sizeof(FLT_REGISTRATION);
    registration.Version = FLT_REGISTRATION_VERSION;
    /*
     * DO_NOT_SUPPORT_SERVICE_STOP: `sc stop` must not silently remove
     * protection.  Unload goes through the anti-tamper check in
     * RsFilterUnload (fltmc unload + AllowUnload).
     */
    registration.Flags = FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP;
    registration.ContextRegistration = NULL;
    registration.OperationRegistration = g_Operations;
    registration.FilterUnloadCallback = RsFilterUnload;
    registration.InstanceSetupCallback = RsInstanceSetup;
    registration.InstanceQueryTeardownCallback = RsInstanceQueryTeardown;
    registration.InstanceTeardownStartCallback = RsInstanceTeardownStart;
    registration.InstanceTeardownCompleteCallback =
        RsInstanceTeardownComplete;

    status = FltRegisterFilter(DriverObject, &registration, &g_Filter);
    if (!NT_SUCCESS(status)) {
        RsLogError("FltRegisterFilter failed: 0x%08lx", status);
        goto Fail;
    }

    /*
     * Communication port.  The default security descriptor grants
     * access to SYSTEM and Administrators only; RsPortConnect adds
     * the Defense-root image check on top.
     */
    status = FltBuildDefaultSecurityDescriptor(&securityDescriptor,
                                               FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        RsLogError("FltBuildDefaultSecurityDescriptor failed: 0x%08lx",
                   status);
        goto Fail;
    }
    RtlInitUnicodeString(&portName, RS_PORT_NAME);
    InitializeObjectAttributes(&portAttributes, &portName,
                               OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
                               NULL, securityDescriptor);
    status = FltCreateCommunicationPort(g_Filter, &g_ServerPort,
                                        &portAttributes, NULL,
                                        RsPortConnect, RsPortDisconnect,
                                        RsPortMessage, 1);
    FltFreeSecurityDescriptor(securityDescriptor);
    securityDescriptor = NULL;
    if (!NT_SUCCESS(status)) {
        RsLogError("FltCreateCommunicationPort failed: 0x%08lx", status);
        goto Fail;
    }

    status = FltStartFiltering(g_Filter);
    if (!NT_SUCCESS(status)) {
        RsLogError("FltStartFiltering failed: 0x%08lx", status);
        goto Fail;
    }

    RsLogInfo("loaded (mode=%lu, altitude=%ws, defenseRoot=%wZ, "
              "vaultRoot=%wZ)",
              g_Mode,
              (g_Altitude.Buffer != NULL) ? g_Altitude.Buffer
                                           : L"(unknown)",
              &g_DefenseRoot, &g_VaultRoot);
    return STATUS_SUCCESS;

Fail:
    if (securityDescriptor != NULL) {
        FltFreeSecurityDescriptor(securityDescriptor);
    }
    if (g_ServerPort != NULL) {
        FltCloseCommunicationPort(g_ServerPort);
        g_ServerPort = NULL;
    }
    if (g_Filter != NULL) {
        FltUnregisterFilter(g_Filter);
        g_Filter = NULL;
    }
    RsClearAllCache();
    RsFreeAllRoots();
    RsFreeUnicodeString(&g_DefenseRoot);
    RsFreeUnicodeString(&g_ServiceRoot);
    RsFreeUnicodeString(&g_VaultRoot);
    RsFreeUnicodeString(&g_Altitude);
    RsFreeUnicodeString(&g_RegistryPath);
    return status;
}
