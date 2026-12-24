"""Configuration loading, defaults, and strict validation."""
from __future__ import annotations

import json
import os
import re
import secrets
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_PROTECTED_EXTENSIONS = [
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".rtf",
    ".odt", ".ods", ".odp", ".csv", ".jpg", ".jpeg", ".png", ".gif", ".bmp",
    ".tif", ".tiff", ".webp", ".heic", ".mp3", ".mp4", ".mov", ".avi", ".mkv",
    ".zip", ".rar", ".7z", ".db", ".sqlite", ".sqlite3", ".mdb", ".accdb",
    ".pst", ".ost", ".eml", ".msg", ".psd", ".ai", ".dwg", ".dxf", ".bak",
    ".backup", ".sql", ".json", ".xml", ".html", ".py", ".js", ".ts", ".java",
    ".c", ".cpp", ".cs", ".go", ".rs", ".php", ".rb", ".swift", ".kt",
]

DEFAULT_BACKUP_PATTERNS = [
    r"vssadmin(\.exe)?\s+delete\s+shadows", r"wmic\s+shadowcopy\s+delete",
    r"bcdedit(\.exe)?\s+.*recoveryenabled\s+no", r"wbadmin(\.exe)?\s+delete",
    r"diskshadow", r"system\s+volume\s+information", r"\\backup(s)?\\",
    r"shadow\s*cop(y|ies)", r"\.vhd[x]?\b", r"\.bak\b", r"restore\s*point",
]
DEFAULT_RANSOM_NOTE_PATTERNS = [
    r"readme.*\.(txt|html|hta)$", r"how[_ -]?to[_ -]?(decrypt|recover|restore)",
    r"decrypt[_ -]?(instructions|files|your)", r"recover[_ -]?your[_ -]?files",
    r"ransom", r"your[_ -]?files[_ -]?(are|have[_ -]?been)[_ -]?(encrypted|locked)",
    r"@.*\.(txt|html)$", r"restore[_ -]?files.*\.(txt|html)$",
]
DEFAULT_ARCHIVE_EXTENSIONS = [".zip", ".7z", ".rar", ".tar", ".gz", ".tgz"]
VERSION = "1.1.14"
DEFAULT_EXCLUDED_ROOTS = [
    r"%SystemRoot%", r"%ProgramFiles%", r"%ProgramFiles(x86)%",
    r"%ProgramData%\Microsoft", r"C:\Recovery", r"C:\$Recycle.Bin",
    r"C:\System Volume Information", r"C:\EFI",
] if os.name == "nt" else ["/usr", "/etc", "/var", "/proc", "/sys"]
USER_DATA_FOLDERS = ["Documents", "Desktop", "Pictures", "Downloads",
                     "Music", "Videos", "OneDrive", "Dropbox",
                     "Google Drive"]


def _default_state_dir() -> str:
    """Portable per-user state location (template, expanded at use time).

    The admin installer overrides this with a protected ProgramData
    directory for the Windows service; the no-admin portable/demo mode
    uses the current user's LocalAppData so it works for any student
    account without baked-in usernames.
    """
    if os.name == "nt":
        return r"%LOCALAPPDATA%\RavenSEC\Defense"
    return "~/.local/share/ravensec-defense"


def default_protected_roots() -> list[str]:
    names = ["Documents", "Desktop", "Pictures", "Downloads", "Music", "Videos",
             "OneDrive", "Dropbox", "Google Drive"]
    if os.name == "nt":
        roots = [rf"%USERPROFILE%\{name}" for name in names]
        roots += [r"%PUBLIC%\Documents", r"%PUBLIC%\Pictures"]
        return roots
    return [f"~/{name}" for name in names]


@dataclass
class DefenseConfig:
    mode: str = "enforce"  # monitor_only | enforce | fail_closed
    state_dir: str = field(default_factory=_default_state_dir)
    protected_roots: list[str] = field(default_factory=default_protected_roots)
    # Whole-device coverage: known user-data folders for every profile
    # plus protected-extension files anywhere on fixed volumes, minus
    # the system exclusions below. Dummy files are only canaries/tests.
    coverage_mode: str = "whole_device"  # whole_device | protected_roots_only
    protect_extensions_everywhere: bool = True
    excluded_roots: list[str] = field(
        default_factory=lambda: list(DEFAULT_EXCLUDED_ROOTS))
    protected_extensions: list[str] = field(
        default_factory=lambda: list(DEFAULT_PROTECTED_EXTENSIONS))
    backup_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_BACKUP_PATTERNS))
    ransom_note_patterns: list[str] = field(
        default_factory=lambda: list(DEFAULT_RANSOM_NOTE_PATTERNS))
    archive_extensions: list[str] = field(
        default_factory=lambda: list(DEFAULT_ARCHIVE_EXTENSIONS))
    trusted_publishers: list[str] = field(default_factory=list)
    allowlist: list[dict[str, str]] = field(default_factory=list)
    blocklist_hashes: list[str] = field(default_factory=list)
    window_seconds: float = 120.0
    risk_half_life_seconds: float = 90.0
    throttle_threshold: float = 35.0
    deny_threshold: float = 55.0
    suspend_threshold: float = 70.0
    terminate_threshold: float = 85.0
    mass_mutation_threshold: int = 15
    snapshot_max_file_bytes: int = 512 * 1024 * 1024
    vault_capacity_bytes: int = 10 * 1024 * 1024 * 1024
    event_log_max_bytes: int = 10 * 1024 * 1024
    event_log_backups: int = 5
    api_host: str = "127.0.0.1"
    api_port: int = 8765
    api_token: str = ""
    driver_port_name: str = r"\RavenSecDefensePort"
    polling_interval_seconds: float = 2.0
    polling_max_files: int = 50000
    canaries_per_root: int = 3
    copy_on_write: bool = True
    respond_to_processes: bool = True
    # Deny-only by default: conclusive ransomware behavior denies
    # every mutating operation and marks the process blocked, but
    # does not terminate/suspend/quarantine it (the process stays
    # alive, e.g. a simulator GUI showing Permission denied).
    # Set True to restore terminate-on-conclusive behavior.
    terminate_on_conclusive: bool = False
    # Deny-only blocked mark expiry: a conclusively blocked process
    # returns to normal scoring this many seconds after the conclusive
    # incident (denied attempts do not extend it, or a process that
    # later behaves benignly could never recover while trying).
    # Incident telemetry/risk history is cleared on expiry so benign
    # work passes; a renewed attack re-blocks via the early rule.
    blocked_process_cooldown_seconds: float = 45.0

    # Derived locations -------------------------------------------------
    @property
    def state_path(self) -> Path:
        return Path(os.path.expandvars(os.path.expanduser(self.state_dir)))

    @property
    def vault_dir(self) -> Path:
        return self.state_path / "vault"

    @property
    def quarantine_dir(self) -> Path:
        return self.state_path / "quarantine"

    @property
    def log_dir(self) -> Path:
        return self.state_path / "logs"

    @staticmethod
    def _expand_list(values: list[str]) -> list[str]:
        roots: list[str] = []
        seen: set[str] = set()
        for raw in values:
            expanded = os.path.expandvars(os.path.expanduser(str(raw)))
            if "%" in expanded:
                continue  # unresolved Windows env var on this machine
            key = expanded.replace("\\", "/").rstrip("/").lower()
            if key and key not in seen:
                seen.add(key)
                roots.append(expanded)
        return roots

    def expanded_protected_roots(self) -> list[str]:
        return self._expand_list(self.protected_roots)

    def expanded_excluded_roots(self) -> list[str]:
        return self._expand_list(self.excluded_roots)

    def coverage_summary(self) -> dict[str, Any]:
        return {
            "scope": self.coverage_mode,
            "whole_device": self.coverage_mode == "whole_device",
            "protected_roots": self.expanded_protected_roots(),
            "discovered_user_data_roots": discovered_user_data_roots(),
            "fixed_volumes": discovered_fixed_volumes(),
            "protect_extensions_everywhere":
                bool(self.protect_extensions_everywhere),
            "protected_extension_count": len(self.protected_extensions),
            "excluded_roots": self.expanded_excluded_roots(),
            "excluded_reason": "Windows/system and Defense state are "
                               "excluded from ordinary scoring to avoid "
                               "breaking the OS; Defense/vault/backup "
                               "tampering is still blocked",
            "dummy_files_role": "canaries and safe lab evaluation only; "
                                "protection targets real Windows files",
        }

    def ensure_api_token(self) -> str:
        if not self.api_token:
            token_file = self.state_path / "api-token.txt"
            try:
                if token_file.exists():
                    self.api_token = token_file.read_text(encoding="utf-8").strip()
                if not self.api_token:
                    self.api_token = secrets.token_urlsafe(32)
                    token_file.parent.mkdir(parents=True, exist_ok=True)
                    tmp = token_file.with_suffix(".tmp")
                    tmp.write_text(self.api_token + "\n", encoding="utf-8")
                    try:
                        os.chmod(tmp, 0o600)
                    except OSError:
                        pass
                    os.replace(tmp, token_file)
            except OSError:
                if not self.api_token:
                    self.api_token = secrets.token_urlsafe(32)
        return self.api_token

    def validate(self) -> "DefenseConfig":
        if not isinstance(self.state_dir, str) or not self.state_dir.strip():
            raise ValueError("state_dir must be a non-empty string")
        if (not isinstance(self.protected_roots, list) or not self.protected_roots
                or not all(isinstance(p, str) and p.strip()
                           for p in self.protected_roots)):
            raise ValueError("protected_roots must be a non-empty list of paths")
        if self.coverage_mode not in {"whole_device",
                                      "protected_roots_only"}:
            raise ValueError(f"invalid coverage_mode: {self.coverage_mode!r}")
        if (not isinstance(self.excluded_roots, list)
                or not all(isinstance(p, str) for p in self.excluded_roots)):
            raise ValueError("excluded_roots must be a list of paths")
        if self.mode not in {"monitor_only", "enforce", "fail_closed"}:
            raise ValueError(f"invalid mode: {self.mode!r}")
        if self.api_host not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("api_host must be a loopback address")
        if not (1 <= int(self.api_port) <= 65535):
            raise ValueError("api_port out of range")
        thresholds = [self.throttle_threshold, self.deny_threshold,
                      self.suspend_threshold, self.terminate_threshold]
        if thresholds != sorted(thresholds) or not all(0 <= t <= 100 for t in thresholds):
            raise ValueError("risk thresholds must be ascending within 0..100")
        for name in ("window_seconds", "risk_half_life_seconds",
                     "polling_interval_seconds",
                     "blocked_process_cooldown_seconds"):
            if float(getattr(self, name)) <= 0:
                raise ValueError(f"{name} must be positive")
        for name in ("mass_mutation_threshold", "snapshot_max_file_bytes",
                     "vault_capacity_bytes", "event_log_max_bytes",
                     "polling_max_files", "canaries_per_root"):
            if int(getattr(self, name)) <= 0:
                raise ValueError(f"{name} must be positive")
        for pattern in self.backup_patterns + self.ransom_note_patterns:
            re.compile(pattern, re.IGNORECASE)  # raises on invalid regex
        for entry in self.allowlist:
            if not isinstance(entry, dict):
                raise ValueError("allowlist entries must be objects")
            # Trust requires a full path AND a hash; a name alone is refused.
            if not entry.get("path") or not re.fullmatch(
                    r"[0-9a-fA-F]{64}", str(entry.get("sha256", ""))):
                raise ValueError(
                    "allowlist entries require a full path and a SHA-256 hash; "
                    "process names alone are never trusted")
        for digest in self.blocklist_hashes:
            if not re.fullmatch(r"[0-9a-fA-F]{64}", str(digest)):
                raise ValueError("blocklist_hashes must be SHA-256 digests")
        self.protected_extensions = [e.lower() if e.startswith(".") else "." + e.lower()
                                     for e in self.protected_extensions]
        return self

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DefenseConfig":
        if not isinstance(data, dict):
            raise ValueError("config root must be a JSON object")
        known = {f for f in cls.__dataclass_fields__}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown config keys: {sorted(unknown)}")
        return cls(**data).validate()

    @classmethod
    def load(cls, path: str | os.PathLike[str] | None) -> "DefenseConfig":
        if path is None:
            return cls().validate()
        text = Path(path).read_text(encoding="utf-8")
        if len(text) > 1024 * 1024:
            raise ValueError("config file too large")
        return cls.from_dict(json.loads(text))

    def save(self, path: str | os.PathLike[str]) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, target)


def discovered_fixed_volumes() -> list[str]:
    """Fixed drive roots on Windows (e.g. ['C:\\', 'D:\\']); [] elsewhere."""
    if os.name != "nt":
        return []
    volumes: list[str] = []
    try:
        import ctypes
        get_type = ctypes.windll.kernel32.GetDriveTypeW  # type: ignore[attr-defined]
    except Exception:
        get_type = None
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        root = f"{letter}:\\"
        try:
            if get_type is not None:
                if get_type(root) == 3:  # DRIVE_FIXED
                    volumes.append(root)
            elif Path(root).exists():
                volumes.append(root)
        except OSError:
            continue
    return volumes


def discovered_user_data_roots() -> list[str]:
    """Known data folders for every user profile on every fixed volume."""
    if os.name != "nt":
        return []
    roots: list[str] = []
    skip = {"default", "default user", "all users"}
    for volume in discovered_fixed_volumes():
        users = Path(volume) / "Users"
        try:
            profiles = [p for p in users.iterdir() if p.is_dir()]
        except OSError:
            continue
        for profile in profiles:
            if profile.name.lower() in skip:
                continue
            for folder in USER_DATA_FOLDERS:
                candidate = profile / folder
                if candidate.is_dir():
                    roots.append(str(candidate))
    return roots


def portable_config() -> DefenseConfig:
    """A first-run config with no machine-specific usernames baked in."""
    return DefenseConfig().validate()


def ensure_user_config(path: str | os.PathLike[str]) -> tuple[DefenseConfig, bool]:
    """Create a portable config at *path* if missing; else load+validate it.

    Returns ``(config, created)``. An existing invalid config is never
    silently overwritten -- the error is surfaced so the user can fix it.
    """
    target = Path(path)
    if target.exists():
        return DefenseConfig.load(target), False
    config = portable_config()
    config.save(target)
    return config, True
