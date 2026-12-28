"""Deterministic synthetic workload generator (seed=417077).

8 rooms, 40k heartbeats, 50k Q&A rows. Pure standard library so the
reproducibility hash is identical on every machine.
"""
from __future__ import annotations

import hashlib
import json
import random

SEED = 417077
ROOMS = 8
HEARTBEATS = 40_000
QA_ROWS = 50_000


def generate() -> dict:
    rng = random.Random(SEED)
    heartbeats = []
    for i in range(HEARTBEATS):
        heartbeats.append((rng.randrange(ROOMS), rng.randrange(6000),
                           round(i * 0.09 + rng.random(), 3)))
    questions = []
    for i in range(QA_ROWS):
        questions.append((rng.randrange(ROOMS), rng.randrange(6000),
                          f"question {i}", rng.random() < 0.02,
                          round(i * 0.07 + rng.random(), 3)))
    intervals = []
    for user in range(2000):
        t = rng.random() * 60
        for _ in range(20):
            dur = 30 + rng.random() * 90
            intervals.append((rng.randrange(ROOMS), user,
                              round(t, 3), round(t + dur, 3)))
            t += dur + rng.random() * 180
    return {"heartbeats": heartbeats, "questions": questions,
            "intervals": intervals}


def repro_hash(data: dict | None = None) -> str:
    data = data or generate()
    blob = json.dumps(data, sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest()


if __name__ == "__main__":
    print(repro_hash())
