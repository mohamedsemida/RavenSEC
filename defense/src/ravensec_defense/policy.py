"""Trust policy and path classification.

Trust is bound to full path + SHA-256 (+ publisher when recorded). A process
name alone NEVER grants trust, so renaming a simulator/test binary or a
ransomware binary cannot inherit an allowlist entry, and a changed hash
revokes trust automatically.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from .config import DefenseConfig, discovered_user_data_roots
from .models import ProcessIdentity, TrustLevel


def normalize_path(path: str) -> str:
    p = path.strip().replace("\\", "/")
    # Strip NT device prefixes the minifilter may report.
    for prefix in ("//?/", "/??/", "//./"):
        if p.lower().startswith(prefix):
            p = p[len(prefix):]
    p = re.sub(r"/+", "/", p)
    return p.rstrip("/").lower()


def path_is_within(path: str, root: str) -> bool:
    p, r = normalize_path(path), normalize_path(os.path.expandvars(root))
    return p == r or p.startswith(r + "/")


def extension_of(path: str) -> str:
    return PurePosixPath(path.replace("\\", "/")).suffix.lower()


# Only unambiguous backup-destruction commands are conclusive. Merely
# editing a .bak file or a file under a "backups" folder is scored as
# sensitive, but must not by itself suspend a benign backup program.
_STRONG_BACKUP_COMMANDS = [
    r"vssadmin(\.exe)?\s+delete\s+shadows",
    r"wmic(\.exe)?\s+shadowcopy\s+delete",
    r"bcdedit(\.exe)?\s+.*recoveryenabled\s+no",
    r"wbadmin(\.exe)?\s+delete\s+(catalog|backup|systemstatebackup)",
    r"diskshadow(\.exe)?\b.*\bdelete\s+shadows",
    r"delete\s+shadows\b.*(/all|/quiet)",
    r"resize\s+shadowstorage",
]
_STRONG_BACKUP_RES = [re.compile(p, re.I) for p in _STRONG_BACKUP_COMMANDS]
_CRITICAL_BACKUP_MARKERS = (
    "/system volume information/", "system volume information",
    "/windows/system32/config/", "/$recycle.bin/$i",
)


@dataclass(frozen=True)
class PathClassification:
    protected: bool = False
    sensitive: bool = False
    backup: bool = False
    backup_critical: bool = False
    excluded: bool = False
    ransom_note: bool = False
    archive: bool = False
    defense_owned: bool = False


_DISCOVERED_CACHE: list[str] | None = None


def _discovered_roots_cached() -> list[str]:
    global _DISCOVERED_CACHE
    if _DISCOVERED_CACHE is None:
        _DISCOVERED_CACHE = discovered_user_data_roots()
    return _DISCOVERED_CACHE


# Top-level system folders excluded from ordinary protected scoring on
# any volume (checked only near the volume root, so D:\\Projects\\Windows
# user data is not excluded).
_EXCLUDED_TOP_LEVEL = {
    "windows", "program files", "program files (x86)", "$recycle.bin",
    "system volume information", "recovery", "efi", "boot",
}

# OS/application cache and log subtrees whose constant write noise
# (WebCache, thumbcache, Search gatherer, EdgeUpdate, OneDrive sync
# logs) must never queue ahead of attack events on the single driver
# message worker. Narrow, specific subtrees only: user data elsewhere
# under AppData/ProgramData is still scored and tracked.
_EXCLUDED_MARKERS = (
    "/appdata/local/microsoft/windows/webcache/",
    "/appdata/local/microsoft/windows/explorer/",
    "/appdata/local/microsoft/windows/inetcache/",
    "/appdata/local/microsoft/windows/temporary internet files/",
    "/appdata/local/microsoft/onedrive/logs/",
    "/appdata/local/microsoft/edgeupdate/",
    "/programdata/microsoft/",
)


class TrustPolicy:
    def __init__(self, config: DefenseConfig):
        self.config = config
        self._backup_res = [re.compile(p, re.I) for p in config.backup_patterns]
        self._note_res = [re.compile(p, re.I) for p in config.ransom_note_patterns]
        self._protected_exts = set(config.protected_extensions)
        self._archive_exts = set(config.archive_extensions)
        # Precomputed normalized roots: classify_path runs per driver
        # event on the single message worker; re-expanding env vars
        # and re-normalizing every root per event was pure latency
        # inside the driver's 2 s decision window.
        self._state_norm = normalize_path(str(config.state_path))
        self._protected_norm = [normalize_path(r) for r in
                                config.expanded_protected_roots()]
        if config.coverage_mode == "whole_device":
            self._protected_norm += [normalize_path(r) for r in
                                     _discovered_roots_cached()]
        self._excluded_norm = [normalize_path(r) for r in
                               config.expanded_excluded_roots()]
        self._blocklist = {h.lower() for h in config.blocklist_hashes}
        self._trusted_publishers = {
            p.strip().lower() for p in config.trusted_publishers}

    # -- identity trust -------------------------------------------------
    def classify_process(self, identity: ProcessIdentity) -> TrustLevel:
        digest = (identity.sha256 or "").lower()
        if digest and digest in self._blocklist:
            return TrustLevel.BLOCKED
        if self._is_system_process(identity):
            return TrustLevel.SYSTEM
        for entry in self.config.allowlist:
            if not digest or digest != str(entry.get("sha256", "")).lower():
                continue  # hash changed or unknown -> trust lost
            if normalize_path(identity.image_path) != normalize_path(str(entry["path"])):
                continue
            recorded_publisher = str(entry.get("publisher", "")).strip().lower()
            if recorded_publisher and recorded_publisher != identity.publisher.strip().lower():
                continue
            return TrustLevel.TRUSTED
        if (identity.signed and identity.publisher
                and identity.publisher.strip().lower()
                in self._trusted_publishers
                and digest):
            return TrustLevel.TRUSTED
        return TrustLevel.UNKNOWN

    @staticmethod
    def _is_system_process(identity: ProcessIdentity) -> bool:
        if identity.pid in (0, 4):
            return True
        path = normalize_path(identity.image_path)
        return path.startswith("c:/windows/system32/") and identity.signed \
            and "microsoft" in identity.publisher.lower()

    # -- path classification --------------------------------------------
    @staticmethod
    def _within_norm(normalized: str, root_norm: str) -> bool:
        return normalized == root_norm or normalized.startswith(
            root_norm + "/")

    def classify_path(self, path: str, target_path: str = "") -> PathClassification:
        combined = f"{path} {target_path}"
        normalized = normalize_path(path)
        defense_owned = bool(self._state_norm) and self._within_norm(
            normalized, self._state_norm)
        in_root = any(self._within_norm(normalized, root)
                      for root in self._protected_norm)
        ext = extension_of(path)
        excluded = self._is_excluded(path)
        everywhere = (self.config.coverage_mode == "whole_device"
                      and self.config.protect_extensions_everywhere)
        protected = (in_root or (everywhere and ext in self._protected_exts)) \
            and not excluded
        backup = any(r.search(combined) for r in self._backup_res)
        note = any(r.search(path.replace("\\", "/")) for r in self._note_res)
        backup_critical = any(marker in normalized
                              for marker in _CRITICAL_BACKUP_MARKERS)
        if defense_owned or backup_critical:
            protected = True
            excluded = False
        return PathClassification(
            protected=protected, sensitive=protected or backup or defense_owned,
            backup=backup, backup_critical=backup_critical,
            excluded=excluded, ransom_note=note,
            archive=extension_of(target_path or path) in self._archive_exts,
            defense_owned=defense_owned)

    def _is_excluded(self, path: str) -> bool:
        normalized = "/" + normalize_path(path).strip("/") + "/"
        if any(marker in normalized for marker in _EXCLUDED_MARKERS):
            return True
        normalized_plain = normalize_path(path)
        if any(self._within_norm(normalized_plain, root)
               for root in self._excluded_norm):
            return True
        parts = [p for p in normalize_path(path).split("/") if p]
        # DOS form: [c:, windows, ...]; NT form:
        # [device, harddiskvolume3, windows, ...].
        window = parts[1:2] if parts and parts[0].endswith(":") else parts[2:3]
        return bool(window and window[0] in _EXCLUDED_TOP_LEVEL)

    def is_backup_tamper_text(self, text: str) -> bool:
        """True only for strong shadow-copy/backup destruction commands."""
        return any(r.search(text or "") for r in _STRONG_BACKUP_RES)
