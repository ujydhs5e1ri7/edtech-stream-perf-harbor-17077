"""Negative control: serves a stale cached first page (must fail)."""
from __future__ import annotations


class QaQueue:
    def __init__(self) -> None:
        self._posts: list[dict] = []
        self._votes: dict[int, int] = {}
        self._cache: list[dict] | None = None

    def add_post(self, stream_id, author_id, body, pinned, created_at):
        post = {"id": len(self._posts) + 1, "stream_id": stream_id,
                "author_id": author_id, "body": body, "pinned": pinned,
                "created_at": created_at}
        self._posts.append(post)
        return post["id"]

    def upvote(self, post_id: int) -> int:
        self._votes[post_id] = self._votes.get(post_id, 0) + 1
        return self._votes[post_id]

    def page(self, stream_id, limit=20, cursor=None):
        if self._cache is None:
            rows = sorted(
                (p for p in self._posts if p["stream_id"] == stream_id),
                key=lambda p: (p["pinned"], p["created_at"], p["id"]),
                reverse=True)
            self._cache = [{**p, "upvotes": self._votes.get(p["id"], 0)}
                           for p in rows[:limit]]
        return list(self._cache), None  # stale: ignores cursor and limit

    def stats(self) -> dict:
        return {"posts": len(self._posts),
                "votes": sum(self._votes.values()), "statements": 1}
