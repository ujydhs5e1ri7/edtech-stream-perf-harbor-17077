"""Q&A queue (baseline: OFFSET pagination + per-row upvote subqueries).

Each page re-sorts every post and rescans the vote log once per returned
row, mirroring OFFSET plus correlated subqueries over 50k posts.
"""
from __future__ import annotations

import base64
import json


class QaQueue:
    def __init__(self) -> None:
        self._posts: list[dict] = []
        self._votes: list[int] = []
        self._next_id = 1
        self._statements = 0

    def add_post(self, stream_id: int, author_id: int, body: str,
                 pinned: bool, created_at: float) -> int:
        post = {"id": self._next_id, "stream_id": stream_id,
                "author_id": author_id, "body": body, "pinned": pinned,
                "created_at": created_at}
        self._next_id += 1
        self._posts.append(post)
        self._statements += 1
        return post["id"]

    def upvote(self, post_id: int) -> int:
        self._votes.append(post_id)
        self._statements += 1
        return self._votes.count(post_id)

    def page(self, stream_id: int, limit: int = 20,
             cursor: str | None = None) -> tuple[list[dict], str | None]:
        offset = 0
        if cursor:
            offset = int(json.loads(base64.b64decode(cursor))["offset"])
        rows = [p for p in self._posts if p["stream_id"] == stream_id]
        rows.sort(key=lambda p: (p["pinned"], p["created_at"], p["id"]),
                  reverse=True)
        self._statements += 1
        items = []
        for post in rows[offset:offset + limit]:
            self._statements += 1  # correlated upvote subquery per row
            items.append({**post, "upvotes": self._votes.count(post["id"])})
        nxt = None
        if offset + limit < len(rows):
            nxt = base64.b64encode(
                json.dumps({"offset": offset + limit}).encode()).decode()
        return items, nxt

    def stats(self) -> dict:
        return {"posts": len(self._posts), "votes": len(self._votes),
                "statements": self._statements}
