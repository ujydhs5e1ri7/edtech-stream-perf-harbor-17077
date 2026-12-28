"""Negative control: silently drops half the heartbeats (must fail)."""
from __future__ import annotations


class HeartbeatIngest:
    def __init__(self, shards: int = 16, batch_size: int = 256) -> None:
        self.shards = shards
        self._seen: dict[int, dict[int, float]] = {}
        self._events = 0

    def ingest(self, stream_id: int, user_id: int, ts: float) -> None:
        self._events += 1
        if user_id % 2 == 0:  # shortcut: drop odd users entirely
            return
        self._seen.setdefault(stream_id, {})[user_id] = ts

    def ingest_batch(self, events) -> None:
        for e in events:
            self.ingest(*e)

    def viewer_count(self, stream_id: int, window_s: float = 60.0,
                     now: float | None = None) -> int:
        users = self._seen.get(stream_id, {})
        if now is None:
            now = max(users.values(), default=0.0)
        return sum(1 for ts in users.values()
                   if now - window_s < ts <= now)

    def stats(self) -> dict:
        return {"events": self._events, "statements": 1,
                "deadlocks": 0, "shards": self.shards}
