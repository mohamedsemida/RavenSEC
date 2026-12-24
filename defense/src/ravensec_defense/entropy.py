"""Shannon entropy helpers used as one (never sole) ransomware indicator."""
from __future__ import annotations

import math
import os
from collections import Counter
from pathlib import Path

MAX_SAMPLE = 1024 * 1024


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def file_entropy(path: str | os.PathLike[str], sample_size: int = 256 * 1024) -> float | None:
    """Entropy of head+middle+tail samples; None when the file cannot be read."""
    try:
        p = Path(path)
        size = p.stat().st_size
        if size == 0:
            return 0.0
        sample_size = max(1024, min(sample_size, MAX_SAMPLE))
        with p.open("rb") as handle:
            if size <= sample_size:
                return shannon_entropy(handle.read())
            third = sample_size // 3
            chunks = [handle.read(third)]
            handle.seek(max(0, size // 2 - third // 2))
            chunks.append(handle.read(third))
            handle.seek(max(0, size - third))
            chunks.append(handle.read(third))
        return shannon_entropy(b"".join(chunks))
    except OSError:
        return None


def entropy_jump(before: float | None, after: float | None) -> float:
    if before is None or after is None:
        return 0.0
    return after - before
