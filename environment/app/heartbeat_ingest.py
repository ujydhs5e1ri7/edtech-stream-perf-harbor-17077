"""Heartbeat ingest for live lectures (baseline: single hot row).

Every heartbeat updates one shared viewer row and viewer_count rescans the
full event log, so 40k events serialize on one lock and one SQL statement
per event. The reference solution replaces this with sharded buckets and
batched upserts. Public API is identical across baseline/reference/alt.
"""
from __future__ import annotations

import threading


class HeartbeatIngest:
    def __init__(self, shards: int = 16, batch_size: int = 256) -> None:
        self.shards = shards
        self.batch_size = batch_size
        self._lock = threading.Lock()
        self._events: list[tuple[int, int, float]] = []
        self._statements = 0
        self._deadlocks = 0

    def ingest(self, stream_id: int, user_id: int, ts: float) -> None:
        with self._lock:
            self._events.append((stream_id, user_id, ts))
            self._statements += 1  # one UPDATE on the hot viewer row

    def ingest_batch(self, events: list[tuple[int, int, float]]) -> None:
        for stream_id, user_id, ts in events:
            self.ingest(stream_id, user_id, ts)

    def viewer_count(self, stream_id: int, window_s: float = 60.0,
                     now: float | None = None) -> int:
        if now is None:
            now = max((ts for _, _, ts in self._events), default=0.0)
        self._statements += 1
        users = {u for s, u, ts in self._events
                 if s == stream_id and now - window_s < ts <= now}
        return len(users)

    def stats(self) -> dict:
        return {"events": len(self._events), "statements": self._statements,
                "deadlocks": self._deadlocks, "shards": 1}
