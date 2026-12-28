"""Load shedding (baseline: one FIFO bucket, sheds everyone equally).

Under a 2x spike the shared bucket empties and instructor polls and Q&A
are shed with 503s alongside telemetry, breaking the priority SLO.
"""
from __future__ import annotations

PRIORITIES = ("poll", "qa", "heartbeat", "telemetry")


class LoadShedder:
    def __init__(self, capacity: float = 100.0, refill_per_s: float = 50.0,
                 pool_size: int = 20) -> None:
        self.capacity = capacity
        self.refill_per_s = refill_per_s
        self.pool_size = pool_size
        self._tokens = capacity
        self._last = 0.0
        self._admitted = {p: 0 for p in PRIORITIES}
        self._shed = {p: 0 for p in PRIORITIES}

    def admit(self, priority: str, now: float) -> tuple[int, float]:
        if priority not in PRIORITIES:
            raise ValueError(f"unknown priority {priority}")
        self._tokens = min(self.capacity,
                           self._tokens + max(0.0, now - self._last)
                           * self.refill_per_s)
        self._last = max(self._last, now)
        if self._tokens >= 1.0:
            self._tokens -= 1.0
            self._admitted[priority] += 1
            return (201 if priority in ("qa", "heartbeat") else 200), 0.0
        self._shed[priority] += 1
        return 503, 1.0

    def stats(self) -> dict:
        return {"admitted": dict(self._admitted), "shed": dict(self._shed),
                "tokens": self._tokens}
