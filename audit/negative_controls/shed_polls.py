"""Negative control: sheds instructor polls first (must fail)."""
from __future__ import annotations

PRIORITIES = ("poll", "qa", "heartbeat", "telemetry")


class LoadShedder:
    def __init__(self, capacity=100.0, refill_per_s=50.0, pool_size=20):
        self._admitted = {p: 0 for p in PRIORITIES}
        self._shed = {p: 0 for p in PRIORITIES}

    def admit(self, priority: str, now: float) -> tuple[int, float]:
        if priority not in PRIORITIES:
            raise ValueError(priority)
        if priority in ("poll", "qa"):  # inverted priority shortcut
            self._shed[priority] += 1
            return 429, 1.0
        self._admitted[priority] += 1
        return (201 if priority == "heartbeat" else 200), 0.0

    def stats(self) -> dict:
        return {"admitted": dict(self._admitted), "shed": dict(self._shed),
                "tokens": 0.0}
