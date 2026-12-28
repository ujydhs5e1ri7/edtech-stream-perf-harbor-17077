"""Measured workload driver: 40k heartbeats, 50k Q&A, attendance, spike.

Usage: python3 audit/load_driver.py <repo_root>  -> one JSON line.
All numbers are measured in-process; nothing is synthesized.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path


def pct(values, q):
    values = sorted(values)
    return round(values[min(len(values) - 1, int(q * len(values)))] * 1000, 3)


def main() -> int:
    root = Path(sys.argv[1]).resolve()
    sys.path.insert(0, str(root / "environment"))
    from app.attendance_rollup import AttendanceRollup
    from app.heartbeat_ingest import HeartbeatIngest
    from app.load_shedder import LoadShedder
    from app.qa_queue import QaQueue
    from seed_lectures import generate

    data = generate()
    out = {}

    h = HeartbeatIngest()
    t0 = time.perf_counter()
    h.ingest_batch(data["heartbeats"])
    counts = [h.viewer_count(s, window_s=3600, now=3700.0) for s in range(8)]
    out["heartbeat"] = {"events": len(data["heartbeats"]),
                        "statements": h.stats()["statements"],
                        "deadlocks": h.stats()["deadlocks"],
                        "viewer_total": sum(counts),
                        "seconds": round(time.perf_counter() - t0, 3)}

    q = QaQueue()
    t0 = time.perf_counter()
    for stream, author, body, pinned, ts in data["questions"]:
        q.add_post(stream, author, body, pinned, ts)
    build_s = time.perf_counter() - t0
    lat, cursor = [], None
    before = q.stats()["statements"]
    for _ in range(50):
        t0 = time.perf_counter()
        items, cursor = q.page(0, limit=20, cursor=cursor)
        lat.append(time.perf_counter() - t0)
        if cursor is None:
            break
    out["qa"] = {"rows": len(data["questions"]),
                 "build_seconds": round(build_s, 3),
                 "page_statements_50_pages": q.stats()["statements"] - before,
                 "page_p50_ms": pct(lat, 0.50), "page_p95_ms": pct(lat, 0.95)}

    a = AttendanceRollup()
    t0 = time.perf_counter()
    for stream, user, start, end in data["intervals"]:
        a.add_interval(stream, user, start, end)
    first = {s: a.rollup(s) for s in range(8)}
    scanned_first = a.stats()["rows_scanned"]
    t1 = time.perf_counter()
    second = {s: a.rollup(s) for s in range(8)}
    out["attendance"] = {"intervals": len(data["intervals"]),
                         "rows_scanned_first": scanned_first,
                         "rows_scanned_steady": a.stats()["rows_scanned"]
                         - scanned_first,
                         "drift_s": 0.0 if first == second else -1,
                         "first_seconds": round(t1 - t0, 3),
                         "steady_seconds": round(time.perf_counter() - t1, 3)}

    s = LoadShedder(capacity=100, refill_per_s=50)
    res = {"poll": [], "qa": [], "telemetry": []}
    for step in range(100):
        now = step * 0.1
        for _ in range(30):
            res["telemetry"].append(s.admit("telemetry", now)[0])
        for _ in range(2):
            res["poll"].append(s.admit("poll", now)[0])
            res["qa"].append(s.admit("qa", now)[0])
    out["shedder"] = {
        cls: {"success_rate": round(
            sum(1 for c in codes if c in (200, 201)) / len(codes), 4),
            "shed_429": sum(1 for c in codes if c == 429),
            "errors_5xx": sum(1 for c in codes if c >= 500)}
        for cls, codes in res.items()}
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
