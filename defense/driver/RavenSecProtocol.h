/*
 * RavenSecProtocol.h
 *
 * Fixed-size wire protocol between the RavenSEC Defense file-system
 * minifilter (kernel mode) and the RavenSEC Defense Service (user mode),
 * transported over a Filter Communication Port.
 *
 * This header is the kernel-side implementation of docs/PROTOCOL.md.
 * The user-mode implementation lives in src/ravensec_defense/protocol.py.
 * DO NOT change one side without the other.
 *
 * All integers are little-endian (native on x64/ARM64 Windows).
 * All paths are NUL-terminated UTF-16LE, at most RS_PATH_MAX_CHARS
 * characters including the terminator, and may be NT device paths
 * (for example \Device\HarddiskVolume3\Users\...\file.docx).
 *
 * Layout sizes (verified by static assertions below):
 *   RS_MESSAGE_HEADER  :   24 bytes
 *   RS_EVENT_MESSAGE   : 2112 bytes
 *   RS_DECISION_MESSAGE:   40 bytes
 *   RS_POLICY_MESSAGE  : 1064 bytes
 *
 * NOTE on the event layout: PROTOCOL.md lists a reserved uint32 between
 * file_attributes and file_size.  With that field the event would be
 * 2116 bytes, not the specified 2112.  To honour the specified total
 * size and the specified 512-wchar path fields, the reserved field is
 * omitted here; path therefore starts at offset 64 and target_path at
 * offset 1088.  If the user-mode side is ever changed to include the
 * reserved field, both sides and PROTOCOL.md must move to 2116 together.
 */
#ifndef RAVENSEC_PROTOCOL_H
#define RAVENSEC_PROTOCOL_H

/*
 * Type mapping so this header can also be included from user-mode C/C++
 * test harnesses.  The driver defines RAVENSEC_KERNEL before including.
 */
#if defined(RAVENSEC_KERNEL)
typedef ULONG     RS_UINT32;
typedef USHORT    RS_UINT16;
typedef ULONGLONG RS_UINT64;
typedef WCHAR     RS_WCHAR;
#define RS_STATIC_ASSERT(cond, msg) C_ASSERT(cond)
#else
#include <stdint.h>
typedef uint32_t RS_UINT32;
typedef uint16_t RS_UINT16;
typedef uint64_t RS_UINT64;
typedef uint16_t RS_WCHAR; /* UTF-16 code unit */
#define RS_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#define RS_PROTOCOL_MAGIC        0x52534446u /* "RSDF" */
#define RS_PROTOCOL_VERSION      1u
#define RS_PATH_MAX_CHARS        512u

/* Message types (header.message_type). */
#define RS_MSG_EVENT             1u
#define RS_MSG_DECISION          2u
#define RS_MSG_POLICY_UPDATE     3u
#define RS_MSG_HEARTBEAT         4u
#define RS_MSG_STATUS            5u

/* Operations (event.operation). */
#define RS_OP_CREATE_WRITE       1u
#define RS_OP_WRITE              2u
#define RS_OP_RENAME             3u
#define RS_OP_DELETE             4u
#define RS_OP_CREATE_READ        5u
#define RS_OP_SET_INFORMATION    6u

/* Event flags (event.flags). */
#define RS_EVENT_FLAG_PROTECTED_CANDIDATE 0x00000001u
#define RS_EVENT_FLAG_CANARY              0x00000002u
#define RS_EVENT_FLAG_SENSITIVE_PATH      0x00000004u
#define RS_EVENT_FLAG_BACKUP_PATH         0x00000008u
#define RS_EVENT_FLAG_VAULT_PATH          0x00000010u
#define RS_EVENT_FLAG_DEFENSE_PATH        0x00000020u
#define RS_EVENT_FLAG_DIRECTORY           0x00000040u
#define RS_EVENT_FLAG_PAGING_IO           0x00000080u

/* Decision actions (decision.action, policy.action for cache commands). */
#define RS_ACTION_ALLOW                   0u
#define RS_ACTION_MONITOR                 1u
#define RS_ACTION_THROTTLE                2u
#define RS_ACTION_DENY                    3u
#define RS_ACTION_DENY_AND_SUSPEND        4u
#define RS_ACTION_DENY_TERMINATE_QUARANTINE 5u

/* Policy commands (policy.command). */
#define RS_POLICY_CACHE_PROCESS_DECISION  1u
#define RS_POLICY_CLEAR_PROCESS_DECISION  2u
#define RS_POLICY_ADD_PROTECTED_ROOT      3u
#define RS_POLICY_REMOVE_PROTECTED_ROOT   4u
#define RS_POLICY_SET_MODE                5u

/* Defense modes (policy.action when command == RS_POLICY_SET_MODE). */
#define RS_MODE_MONITOR_ONLY              0u
#define RS_MODE_ENFORCE                   1u
#define RS_MODE_FAIL_CLOSED_PROTECTED     2u

#pragma pack(push, 1)

typedef struct _RS_MESSAGE_HEADER {
    RS_UINT32 magic;          /* RS_PROTOCOL_MAGIC */
    RS_UINT16 version;        /* RS_PROTOCOL_VERSION */
    RS_UINT16 message_type;   /* RS_MSG_* */
    RS_UINT32 message_size;   /* total message size in bytes */
    RS_UINT32 reserved;       /* must be zero */
    RS_UINT64 request_id;     /* correlates event -> decision */
} RS_MESSAGE_HEADER, *PRS_MESSAGE_HEADER;

typedef struct _RS_EVENT_MESSAGE {
    RS_MESSAGE_HEADER header;          /* offset 0,    24 bytes */
    RS_UINT64 timestamp_filetime;      /* offset 24: UTC FILETIME */
    RS_UINT32 process_id;              /* offset 32 */
    RS_UINT32 thread_id;               /* offset 36 */
    RS_UINT32 operation;               /* offset 40: RS_OP_* */
    RS_UINT32 flags;                   /* offset 44: RS_EVENT_FLAG_* */
    RS_UINT32 desired_access;          /* offset 48: ACCESS_MASK */
    RS_UINT32 file_attributes;         /* offset 52 */
    RS_UINT64 file_size;               /* offset 56 */
    RS_WCHAR  path[RS_PATH_MAX_CHARS];        /* offset 64   */
    RS_WCHAR  target_path[RS_PATH_MAX_CHARS]; /* offset 1088 */
} RS_EVENT_MESSAGE, *PRS_EVENT_MESSAGE;

typedef struct _RS_DECISION_MESSAGE {
    RS_MESSAGE_HEADER header;  /* offset 0, 24 bytes */
    RS_UINT32 action;          /* offset 24: RS_ACTION_* */
    RS_UINT32 risk_score;      /* offset 28: service-defined 0..100 */
    RS_UINT32 delay_ms;        /* offset 32: throttle delay request */
    RS_UINT32 flags;           /* offset 36 */
} RS_DECISION_MESSAGE, *PRS_DECISION_MESSAGE;

typedef struct _RS_POLICY_MESSAGE {
    RS_MESSAGE_HEADER header;  /* offset 0, 24 bytes */
    RS_UINT32 command;         /* offset 24: RS_POLICY_* */
    RS_UINT32 process_id;      /* offset 28 */
    RS_UINT32 action;          /* offset 32: RS_ACTION_* or RS_MODE_* */
    RS_UINT32 ttl_seconds;     /* offset 36 */
    RS_WCHAR  path[RS_PATH_MAX_CHARS]; /* offset 40 */
} RS_POLICY_MESSAGE, *PRS_POLICY_MESSAGE;

#pragma pack(pop)

/* ---- Layout verification: sizes ---- */
RS_STATIC_ASSERT(sizeof(RS_MESSAGE_HEADER) == 24, "header must be 24 bytes");
RS_STATIC_ASSERT(sizeof(RS_EVENT_MESSAGE) == 2112, "event must be 2112 bytes");
RS_STATIC_ASSERT(sizeof(RS_DECISION_MESSAGE) == 40, "decision must be 40 bytes");
RS_STATIC_ASSERT(sizeof(RS_POLICY_MESSAGE) == 1064, "policy must be 1064 bytes");

/* ---- Layout verification: key offsets ---- */
#if defined(RAVENSEC_KERNEL)
RS_STATIC_ASSERT(FIELD_OFFSET(RS_EVENT_MESSAGE, timestamp_filetime) == 24, "event ts offset");
RS_STATIC_ASSERT(FIELD_OFFSET(RS_EVENT_MESSAGE, process_id) == 32, "event pid offset");
RS_STATIC_ASSERT(FIELD_OFFSET(RS_EVENT_MESSAGE, operation) == 40, "event op offset");
RS_STATIC_ASSERT(FIELD_OFFSET(RS_EVENT_MESSAGE, file_size) == 56, "event size offset");
RS_STATIC_ASSERT(FIELD_OFFSET(RS_EVENT_MESSAGE, path) == 64, "event path offset");
RS_STATIC_ASSERT(FIELD_OFFSET(RS_EVENT_MESSAGE, target_path) == 1088, "event target offset");
RS_STATIC_ASSERT(FIELD_OFFSET(RS_DECISION_MESSAGE, action) == 24, "decision action offset");
RS_STATIC_ASSERT(FIELD_OFFSET(RS_POLICY_MESSAGE, command) == 24, "policy command offset");
RS_STATIC_ASSERT(FIELD_OFFSET(RS_POLICY_MESSAGE, path) == 40, "policy path offset");
#else
#include <stddef.h>
RS_STATIC_ASSERT(offsetof(RS_EVENT_MESSAGE, timestamp_filetime) == 24, "event ts offset");
RS_STATIC_ASSERT(offsetof(RS_EVENT_MESSAGE, process_id) == 32, "event pid offset");
RS_STATIC_ASSERT(offsetof(RS_EVENT_MESSAGE, operation) == 40, "event op offset");
RS_STATIC_ASSERT(offsetof(RS_EVENT_MESSAGE, file_size) == 56, "event size offset");
RS_STATIC_ASSERT(offsetof(RS_EVENT_MESSAGE, path) == 64, "event path offset");
RS_STATIC_ASSERT(offsetof(RS_EVENT_MESSAGE, target_path) == 1088, "event target offset");
RS_STATIC_ASSERT(offsetof(RS_DECISION_MESSAGE, action) == 24, "decision action offset");
RS_STATIC_ASSERT(offsetof(RS_POLICY_MESSAGE, command) == 24, "policy command offset");
RS_STATIC_ASSERT(offsetof(RS_POLICY_MESSAGE, path) == 40, "policy path offset");
#endif

#endif /* RAVENSEC_PROTOCOL_H */
