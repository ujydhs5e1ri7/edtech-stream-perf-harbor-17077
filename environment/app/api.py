"""Live-lecture control plane API.

Pure handler functions carry the behavior so tests run with the standard
library only; build_app() wires them into FastAPI when it is installed
(the Docker image pins fastapi==0.115.6).
"""
from __future__ import annotations

from .attendance_rollup import AttendanceRollup
from .heartbeat_ingest import HeartbeatIngest
from .load_shedder import LoadShedder
from .qa_queue import QaQueue


class ControlPlane:
    def __init__(self) -> None:
        self.heartbeats = HeartbeatIngest()
        self.qa = QaQueue()
        self.attendance = AttendanceRollup()
        self.shedder = LoadShedder()

    def post_heartbeat(self, stream_id: int, user_id: int,
                       ts: float) -> tuple[int, dict]:
        status, retry = self.shedder.admit("heartbeat", ts)
        if status == 429:
            return status, {"retry_after": retry}
        self.heartbeats.ingest(stream_id, user_id, ts)
        return 201, {"viewer_count": self.heartbeats.viewer_count(
            stream_id, now=ts)}

    def post_question(self, stream_id: int, author_id: int, body: str,
                      pinned: bool, ts: float) -> tuple[int, dict]:
        status, retry = self.shedder.admit("qa", ts)
        if status == 429:
            return status, {"retry_after": retry}
        post_id = self.qa.add_post(stream_id, author_id, body, pinned, ts)
        return 201, {"id": post_id}

    def get_qa_page(self, stream_id: int, limit: int = 20,
                    cursor: str | None = None) -> tuple[int, dict]:
        items, nxt = self.qa.page(stream_id, limit=limit, cursor=cursor)
        return 200, {"items": items, "next_cursor": nxt}

    def post_poll(self, ts: float) -> tuple[int, dict]:
        status, retry = self.shedder.admit("poll", ts)
        if status == 429:
            return status, {"retry_after": retry}
        return 200, {"ok": True}

    def get_attendance(self, stream_id: int) -> tuple[int, dict]:
        return 200, {"credit_s": self.attendance.rollup(stream_id)}


def build_app():  # pragma: no cover - exercised inside Docker image
    from fastapi import FastAPI

    plane = ControlPlane()
    app = FastAPI(title="edtech-stream-perf")

    @app.post("/streams/{stream_id}/heartbeat")
    def heartbeat(stream_id: int, user_id: int, ts: float):
        return plane.post_heartbeat(stream_id, user_id, ts)[1]

    @app.post("/streams/{stream_id}/questions")
    def question(stream_id: int, author_id: int, body: str,
                 pinned: bool, ts: float):
        return plane.post_question(stream_id, author_id, body, pinned, ts)[1]

    @app.get("/streams/{stream_id}/questions")
    def questions(stream_id: int, limit: int = 20,
                  cursor: str | None = None):
        return plane.get_qa_page(stream_id, limit, cursor)[1]

    @app.get("/streams/{stream_id}/attendance")
    def attendance(stream_id: int):
        return plane.get_attendance(stream_id)[1]

    return app
