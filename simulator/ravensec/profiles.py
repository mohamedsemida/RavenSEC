from __future__ import annotations

import json
import random
import string
from pathlib import Path
from typing import Any


class FamilyProfileManager:
    """Loads and resolves family profiles and V1/V2/V3 scenario variations."""

    def __init__(self, profiles_path: Path | None = None) -> None:
        self.profiles_path = profiles_path or (Path(__file__).parent / "profiles.json")
        self._profiles: dict[str, dict[str, Any]] = json.loads(
            self.profiles_path.read_text(encoding="utf-8")
        )

    def list_profiles(self) -> dict[str, dict[str, Any]]:
        return self._profiles

    def get_profile(self, family: str) -> dict[str, Any]:
        key = family.lower().strip()
        if key not in self._profiles:
            raise KeyError(f"Unknown profile '{family}'. Available: {', '.join(self._profiles)}")
        return dict(self._profiles[key])

    def resolve_variation(
        self,
        family: str,
        variation: str = "v1",
        seed: int = 42,
        override_mod_mode: str | None = None,
    ) -> dict[str, Any]:
        """
        Apply Stage 8 v2 variation rules:
          - v1: Default profile parameters (used for Defender rule tuning)
          - v2: Unseen speed, target ordering, and batch size
          - v3: Unseen modification mode (full <-> partial), extension, and note name
        """
        v = variation.lower().strip()
        if v not in ("v1", "v2", "v3"):
            raise ValueError("Variation must be v1, v2, or v3.")

        profile = self.get_profile(family)
        params: dict[str, Any] = {
            "variation": v,
            "seed": seed,
            "extension": profile.get("extension", ""),
            "note_name": profile.get("note_name", ""),
            "note_placement": profile.get("note_placement", "root_only"),
            "modification_mode": profile.get("modification_mode", "full"),
            "partial_chunk_bytes": int(profile.get("partial_chunk_bytes", 1024)),
            "speed_delay_sec": float(profile.get("speed_delay_sec", 0.0)),
            "batch_size": int(profile.get("batch_size", 6)),
            "ordering": profile.get("ordering", "name"),
        }

        if v == "v2":
            # Different speed, ordering, and batch size
            params["speed_delay_sec"] = max(0.01, params["speed_delay_sec"] * 2.5 + 0.01)
            params["ordering"] = "reverse" if params["ordering"] == "name" else "random_seeded"
            params["batch_size"] = max(2, params["batch_size"] // 2)

        elif v == "v3":
            # Different modification mode, extension, and note naming
            if params["modification_mode"] == "full":
                params["modification_mode"] = "partial"
                params["partial_chunk_bytes"] = 768
            elif params["modification_mode"] == "partial":
                params["modification_mode"] = "full"
            if params["extension"] == "RANDOM" or params["extension"]:
                rng = random.Random(seed + sum(ord(c) for c in family))
                suffix = "".join(rng.choices(string.ascii_lowercase + string.digits, k=6))
                params["extension"] = f".rvn_v3_{suffix}"
            if params["note_name"]:
                params["note_name"] = f"V3_{params['note_name']}"

        # Resolve RANDOM extension deterministically per run caller if still RANDOM
        if params["extension"] == "RANDOM":
            rng = random.Random(seed)
            params["extension"] = ".rvn_" + "".join(rng.choices(string.ascii_lowercase, k=6))

        if override_mod_mode in ("none", "rename_only", "full", "partial", "benign_edit"):
            params["modification_mode"] = override_mod_mode

        return params
