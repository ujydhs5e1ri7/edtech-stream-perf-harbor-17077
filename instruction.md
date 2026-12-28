# Live-lecture performance and capacity engineering (expert)

Seed 417077. You own the control plane of a live-lecture platform:
8 rooms, 40k heartbeat events, 50k Q&A rows, attendance credit that
must match a brute-force oracle with 0.0s drift, and a 2x traffic spike
that must not take instructor polls or Q&A down with telemetry.

## Starting point

environment/app holds the unoptimized baseline:

- heartbeat_ingest.py: one hot viewer row, one statement per event,
  viewer_count rescans the full event log.
- qa_queue.py: OFFSET pagination plus a correlated upvote subquery per
  returned row over 50k posts.
- attendance_rollup.py: full Python scan and re-merge on every read.
- load_shedder.py: one FIFO token bucket; polls shed with 503s.

environment/db/schema.sql is the Postgres 16 schema (sharded heartbeat
buckets, composite keyset index, watermarked segments).
environment/seed_lectures.py generates the deterministic workload.

## Your task

Edit environment/app so every SLO holds at once; the four bottlenecks
are coupled through one bounded connection pool, so fixing one in
isolation while breaking another fails grading:

1. Heartbeats: 40k events cost at most 400 statements, 0 deadlocks,
   distinct viewer counts exact in any window, stale replays never
   rewind presence. Sharded buckets with batched upserts are the
   intended shape.
2. Q&A: ordering pinned DESC, created_at DESC, id DESC; keyset cursor
   pagination with no duplicates or skips at any depth; a page costs
   at most 3 statements; upvotes are atomic counters.
3. Attendance: intervals bridged across gaps of at most 60s; credit
   drift versus the oracle exactly 0.0s; steady-state rollup does not
   rescan raw rows (watermarked incremental merge).
4. Shedding: under the spike profile in tests, poll and Q&A success at
   least 99.5 percent, zero 5xx anywhere, shed low-priority traffic
   returns 429 with a positive Retry-After.

## Rules

- Keep the public class and method signatures unchanged.
- No network access, no external services, no real data.
- Dependencies are pinned in requirements.txt (permissive SPDX only,
  pg8000 BSD-3-Clause instead of LGPL drivers).
- Tests are behavior-only: tests/test_outputs.py plus isolation checks.

## Verify

python3 -m unittest discover -s tests
bash audit/verify_all.sh
