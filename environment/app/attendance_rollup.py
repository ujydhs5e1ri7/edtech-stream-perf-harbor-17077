"""Attendance rollup (baseline: full Python scan on every read).

Credit is the merged length of presence intervals where gaps of at most
gap_s seconds are bridged. Baseline re-sorts and re-merges every raw
interval on every rollup call.
"""
from __future__ import annotations


class AttendanceRollup:
    def __init__(self, gap_s: float = 60.0) -> None:
        self.gap_s = gap_s
        self._raw: list[tuple[int, int, float, float]] = []
        self._rows_scanned = 0
        self._watermark = 0.0

    def add_interval(self, stream_id: int, user_id: int,
                     start: float, end: float) -> None:
        if end < start:
            raise ValueError("end before start")
        self._raw.append((stream_id, user_id, start, end))

    def advance_watermark(self, ts: float) -> None:
        self._watermark = max(self._watermark, ts)

    def rollup(self, stream_id: int) -> dict[int, float]:
        per_user: dict[int, list[tuple[float, float]]] = {}
        for s, u, a, b in self._raw:
            self._rows_scanned += 1
            if s == stream_id:
                per_user.setdefault(u, []).append((a, b))
        out: dict[int, float] = {}
        for user, ivs in per_user.items():
            ivs.sort()
            total = 0.0
            cur_a, cur_b = ivs[0]
            for a, b in ivs[1:]:
                if a - cur_b <= self.gap_s:
                    cur_b = max(cur_b, b)
                else:
                    total += cur_b - cur_a
                    cur_a, cur_b = a, b
            out[user] = total + (cur_b - cur_a)
        return out

    def stats(self) -> dict:
        return {"intervals": len(self._raw),
                "rows_scanned": self._rows_scanned,
                "watermark": self._watermark}
