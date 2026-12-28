"""Behavior + SLO tests. Run with unittest (stdlib) or pytest.

Baseline (unoptimized) must fail the SLO tests; reference and alt must
pass everything. Correctness expectations are implementation agnostic.
"""
import random
import threading
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "environment"))

from app.attendance_rollup import AttendanceRollup  # noqa: E402
from app.heartbeat_ingest import HeartbeatIngest  # noqa: E402
from app.load_shedder import LoadShedder  # noqa: E402
from app.qa_queue import QaQueue  # noqa: E402
from app.api import ControlPlane  # noqa: E402


def brute_credit(ivs, gap=60.0):
    ivs = sorted(ivs)
    total, (ca, cb) = 0.0, ivs[0]
    for a, b in ivs[1:]:
        if a - cb <= gap:
            cb = max(cb, b)
        else:
            total += cb - ca
            ca, cb = a, b
    return total + cb - ca


class HeartbeatTests(unittest.TestCase):
    def test_distinct_viewers_window(self):
        h = HeartbeatIngest()
        for u in range(100):
            h.ingest(1, u, 1000.0)
            h.ingest(1, u, 1030.0)  # duplicate user, still one viewer
        h.ingest(1, 999, 900.0)  # outside 60s window at now=1030
        h.ingest(2, 5, 1030.0)  # other stream
        self.assertEqual(h.viewer_count(1, window_s=60, now=1030.0), 100)
        self.assertEqual(h.viewer_count(2, window_s=60, now=1030.0), 1)

    def test_batch_statements_slo(self):
        h = HeartbeatIngest()
        events = [(1, u % 5000, 2000.0 + i * 0.001) for i, u in
                  enumerate(range(40_000))]
        start = time.perf_counter()
        h.ingest_batch(events)
        count = h.viewer_count(1, window_s=3600, now=2040.0)
        elapsed = time.perf_counter() - start
        self.assertEqual(count, 5000)
        # 40k events must not cost 40k statements: batched upserts only.
        self.assertLessEqual(h.stats()["statements"], 40_000 // 100)
        self.assertEqual(h.stats()["deadlocks"], 0)
        self.assertLess(elapsed, 5.0)

    def test_future_heartbeat_not_counted(self):
        h = HeartbeatIngest()
        h.ingest(1, 7, 2000.0)
        self.assertEqual(h.viewer_count(1, window_s=60, now=1000.0), 0)

    def test_latest_timestamp_wins(self):
        h = HeartbeatIngest()
        h.ingest(1, 7, 500.0)
        h.ingest(1, 7, 400.0)  # stale replay must not rewind presence
        self.assertEqual(h.viewer_count(1, window_s=60, now=530.0), 1)


class QaTests(unittest.TestCase):
    def _seed(self, n=2000):
        q = QaQueue()
        rng = random.Random(417077)
        for i in range(n):
            q.add_post(1, rng.randrange(500), f"q{i}", i % 97 == 0,
                       1000.0 + i)
        return q

    def test_keyset_pagination_complete_no_dupes(self):
        q = self._seed()
        seen, cursor = [], None
        while True:
            items, cursor = q.page(1, limit=50, cursor=cursor)
            seen += [it["id"] for it in items]
            if cursor is None:
                break
        self.assertEqual(len(seen), 2000)
        self.assertEqual(len(set(seen)), 2000)

    def test_pinned_first_then_newest(self):
        q = QaQueue()
        q.add_post(1, 1, "old", False, 100.0)
        q.add_post(1, 2, "new", False, 200.0)
        pinned = q.add_post(1, 3, "pinned old", True, 50.0)
        items, _ = q.page(1, limit=3)
        self.assertEqual([it["id"] for it in items], [pinned, 2, 1])

    def test_page_statement_slo_at_depth(self):
        q = self._seed(5000)
        cursor = None
        for _ in range(40):  # walk deep into the queue
            _, cursor = q.page(1, limit=50, cursor=cursor)
        before = q.stats()["statements"]
        items, _ = q.page(1, limit=50, cursor=cursor)
        spent = q.stats()["statements"] - before
        self.assertEqual(len(items), 50)
        self.assertLessEqual(spent, 3)  # keyset: no OFFSET, no subqueries

    def test_upvotes_atomic_counter(self):
        q = QaQueue()
        pid = q.add_post(1, 1, "q", False, 100.0)
        for expected in range(1, 51):
            self.assertEqual(q.upvote(pid), expected)
        items, _ = q.page(1, limit=1)
        self.assertEqual(items[0]["upvotes"], 50)


class AttendanceTests(unittest.TestCase):
    def test_gap_boundary_bridging(self):
        a = AttendanceRollup(gap_s=60)
        a.add_interval(1, 7, 0, 100)
        a.add_interval(1, 7, 160, 200)  # gap exactly 60: bridged
        a.add_interval(1, 7, 261, 300)  # gap 61: not bridged
        self.assertEqual(a.rollup(1)[7], 200 + 39)

    def test_zero_drift_vs_oracle_random(self):
        rng = random.Random(417077)
        a = AttendanceRollup()
        per_user = {}
        for user in range(50):
            t = 0.0
            for _ in range(40):
                dur = rng.random() * 120
                a.add_interval(1, user, t, t + dur)
                per_user.setdefault(user, []).append((t, t + dur))
                t += dur + rng.random() * 200
        got = a.rollup(1)
        for user, ivs in per_user.items():
            self.assertAlmostEqual(got[user], brute_credit(ivs), places=9)

    def test_out_of_order_bridge_merge(self):
        a = AttendanceRollup(gap_s=60)
        a.add_interval(1, 7, 0, 100)
        a.add_interval(1, 7, 310, 410)
        a.add_interval(1, 7, 160, 250)  # bridges both, gaps 60 and 60
        self.assertEqual(a.rollup(1)[7], 410)

    def test_invalid_interval_rejected(self):
        a = AttendanceRollup()
        with self.assertRaises(ValueError):
            a.add_interval(1, 7, 200, 100)

    def test_rollup_rows_scanned_slo(self):
        a = AttendanceRollup()
        for user in range(200):
            for k in range(50):
                a.add_interval(1, user, k * 300.0, k * 300.0 + 120)
        first = a.rollup(1)
        scanned_after_first = a.stats()["rows_scanned"]
        a.advance_watermark(15000.0)
        second = a.rollup(1)
        self.assertEqual(first, second)
        # Steady-state rollup must not rescan the raw 10k rows.
        self.assertLessEqual(
            a.stats()["rows_scanned"] - scanned_after_first, 200)
        self.assertLessEqual(scanned_after_first, 10_200)


class ShedderTests(unittest.TestCase):
    def test_priority_slo_under_spike(self):
        s = LoadShedder(capacity=100, refill_per_s=50)
        results = {"poll": [], "qa": [], "telemetry": []}
        # 2x spike for 10 simulated seconds: telemetry floods first.
        for step in range(100):
            now = step * 0.1
            for _ in range(30):
                results["telemetry"].append(s.admit("telemetry", now)[0])
            for _ in range(2):
                results["poll"].append(s.admit("poll", now)[0])
                results["qa"].append(s.admit("qa", now)[0])
        for cls in ("poll", "qa"):
            ok = sum(1 for c in results[cls] if c in (200, 201))
            self.assertGreaterEqual(ok / len(results[cls]), 0.995, cls)
        self.assertNotIn(503, results["poll"] + results["qa"]
                         + results["telemetry"])
        shed = [c for c in results["telemetry"] if c == 429]
        self.assertTrue(shed)  # excess telemetry is shed, with 429

    def test_retry_after_present_when_shed(self):
        s = LoadShedder(capacity=10, refill_per_s=5)
        codes = [s.admit("telemetry", 0.0) for _ in range(50)]
        shed = [(c, r) for c, r in codes if c == 429]
        self.assertTrue(shed)
        self.assertTrue(all(r > 0 for _, r in shed))


class ConcurrencyTests(unittest.TestCase):
    def test_concurrent_heartbeat_ingest_exact(self):
        h = HeartbeatIngest()

        def worker(base):
            for u in range(base, base + 250):
                h.ingest(1, u, 1000.0)

        threads = [threading.Thread(target=worker, args=(i * 250,))
                   for i in range(8)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(h.viewer_count(1, window_s=60, now=1000.0), 2000)
        self.assertEqual(h.stats()["deadlocks"], 0)

    def test_concurrent_upvotes_exact(self):
        q = QaQueue()
        pid = q.add_post(1, 1, "q", False, 100.0)

        def worker():
            for _ in range(50):
                q.upvote(pid)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        items, _ = q.page(1, limit=1)
        self.assertEqual(items[0]["upvotes"], 200)


class ApiTests(unittest.TestCase):
    def test_control_plane_flow(self):
        plane = ControlPlane()
        status, body = plane.post_heartbeat(1, 42, 1000.0)
        self.assertEqual(status, 201)
        self.assertEqual(body["viewer_count"], 1)
        status, body = plane.post_question(1, 42, "why?", True, 1001.0)
        self.assertEqual(status, 201)
        status, body = plane.get_qa_page(1)
        self.assertEqual(body["items"][0]["body"], "why?")
        plane.attendance.add_interval(1, 42, 0, 600)
        status, body = plane.get_attendance(1)
        self.assertEqual(body["credit_s"][42], 600)


if __name__ == "__main__":
    unittest.main()
