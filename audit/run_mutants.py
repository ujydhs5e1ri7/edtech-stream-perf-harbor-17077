"""AST/textual mutation runner: >=20 mutants against the reference tree.

Usage: python3 audit/run_mutants.py <reference_applied_repo_copy>
Writes audit/mutation_report.json in the current repo. A mutant is
detected when its targeted test class fails.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# (file, old, new, test class)
MUTANTS = [
    ("heartbeat_ingest.py", "batch_size: int = 256", "batch_size: int = 1",
     "HeartbeatTests"),
    ("heartbeat_ingest.py", "now - window_s < ts <= now",
     "now - window_s < ts", "HeartbeatTests"),
    ("heartbeat_ingest.py", "if ts > buckets[shard].get(user_id, float(\"-inf\")):",
     "if True:", "HeartbeatTests"),
    ("heartbeat_ingest.py", "self._statements += 1  # one batched upsert",
     "self._statements += len(batch)  # one batched upsert",
     "HeartbeatTests"),
    ("heartbeat_ingest.py", '"deadlocks": self._deadlocks',
     '"deadlocks": 1', "HeartbeatTests"),
    ("qa_queue.py", "ORDER BY pinned DESC", "ORDER BY pinned ASC", "QaTests"),
    ("qa_queue.py", "created_at DESC, id DESC LIMIT",
     "created_at ASC, id DESC LIMIT", "QaTests"),
    ("qa_queue.py", "upvotes = upvotes + 1", "upvotes = upvotes + 0",
     "QaTests"),
    ("qa_queue.py", "args.append(limit + 1)", "args.append(limit)",
     "QaTests"),
    ("qa_queue.py", "(pinned, created_at, id) < (?, ?, ?)",
     "(pinned, created_at, id) > (?, ?, ?)", "QaTests"),
    ("qa_queue.py", "rows[:limit]", "rows[:limit - 1]", "QaTests"),
    ("attendance_rollup.py", "gap_s: float = 60.0", "gap_s: float = 0.0",
     "AttendanceTests"),
    ("attendance_rollup.py", "start - segs[i - 1][1] <= self.gap_s",
     "start - segs[i - 1][1] < self.gap_s", "AttendanceTests"),
    ("attendance_rollup.py", "segs[i][0] - end <= self.gap_s",
     "segs[i][0] - end < self.gap_s - 1", "AttendanceTests"),
    ("attendance_rollup.py", "out[user] = sum(b - a for a, b in segs)",
     "out[user] = sum(b - a for a, b in segs) * 0.9",
     "AttendanceTests"),
    ("attendance_rollup.py", "self._rows_scanned += 1  # each raw row",
     "self._rows_scanned += 100  # each raw row", "AttendanceTests"),
    ("load_shedder.py", "RESERVE_FRACTION = 0.35", "RESERVE_FRACTION = 0.0",
     "ShedderTests"),
    ("load_shedder.py", "return 429, round(retry, 3)",
     "return 503, round(retry, 3)", "ShedderTests"),
    ("load_shedder.py", "retry = max(0.05, deficit / self.refill_per_s)",
     "retry = 0.0", "ShedderTests"),
    ("load_shedder.py", "if priority in (\"poll\", \"qa\"):",
     "if priority in (\"telemetry\",):", "ShedderTests"),
    ("load_shedder.py", "self._tokens -= 1.0", "self._tokens -= 0.0",
     "ShedderTests"),
    ("qa_queue.py", '"upvotes": r["upvotes"]',
     '"upvotes": 0', "QaTests"),
    ("heartbeat_ingest.py", "return sum(1 for b in buckets",
     "return 1 + sum(1 for b in buckets", "HeartbeatTests"),
    ("attendance_rollup.py", "if end < start:", "if end < start - 1000:",
     "AttendanceTests"),
]


def main() -> int:
    src = Path(sys.argv[1]).resolve()
    repo = Path(__file__).resolve().parents[1]
    results = []
    start = time.perf_counter()
    for idx, (fname, old, new, cls) in enumerate(MUTANTS, 1):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "repo"
            shutil.copytree(src, work, ignore=shutil.ignore_patterns(
                ".git", "__pycache__"))
            target = work / "environment" / "app" / fname
            text = target.read_text()
            applied = old in text
            if applied:
                target.write_text(text.replace(old, new, 1))
            proc = subprocess.run(
                [sys.executable, "-m", "unittest",
                 f"tests.test_outputs.{cls}"],
                cwd=work, capture_output=True, text=True, timeout=120)
            detected = applied and proc.returncode != 0
            results.append({"id": idx, "file": fname, "change": f"{old} -> {new}",
                            "test_class": cls, "applied": applied,
                            "detected": detected})
            print(f"mutant {idx:02d} {fname} detected={detected}")
    detected = sum(1 for r in results if r["detected"])
    report = {"mutants": len(results), "detected": detected,
              "detection_rate": round(detected / len(results), 4),
              "seconds": round(time.perf_counter() - start, 2),
              "results": results}
    (repo / "audit" / "mutation_report.json").write_text(
        json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in
                      ("mutants", "detected", "detection_rate", "seconds")}))
    return 0 if report["detection_rate"] >= 0.90 else 1


if __name__ == "__main__":
    raise SystemExit(main())
