"""Security score computation (0-100) with per-severity weights and caps."""
from __future__ import annotations

from collections import Counter

DEFAULT_SCORE_WEIGHTS = {"CRITICAL": 12, "HIGH": 7, "MEDIUM": 3, "LOW": 1}
DEFAULT_SCORE_CAPS = {"CRITICAL": 40, "HIGH": 30, "MEDIUM": 20, "LOW": 10}


def compute_score(findings, weights=None, caps=None) -> int:
    """Compute the 0-100 security score.

    Each finding costs its severity weight, but the total penalty per severity
    class is capped so that a single class cannot zero out the whole score:

        penalty = sum(min(cap[sev], weight[sev] * count[sev]))
        score   = clamp(100 - penalty, 0, 100)
    """
    weights = {**DEFAULT_SCORE_WEIGHTS, **(weights or {})}
    caps = {**DEFAULT_SCORE_CAPS, **(caps or {})}
    counts = Counter(f.severity for f in findings)
    penalty = 0
    for sev, n in counts.items():
        penalty += min(caps.get(sev, 100), weights.get(sev, 0) * n)
    return max(0, min(100, 100 - penalty))


def grade(score: int) -> str:
    """Letter grade for a 0-100 score."""
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"
