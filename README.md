# edtech_stream_perf_harbor_17077

Harbor Ultra Long Horizon task: tune a live-lecture FastAPI + Postgres 16
control plane (sharded heartbeat counters, keyset Q&A index, incremental
attendance rollup, priority 429 shedding) to strict SLOs with 0.0s
attendance-credit drift. Difficulty expert, seed 417077.

Layout: task.yaml and task.toml, instruction.md, Dockerfile,
docker-compose.yml (offline internal network, python:3.12-slim +
postgres:16-alpine), environment/app baseline modules,
environment/db/schema.sql, environment/seed_lectures.py,
solution/solve.sh with reference.patch and alt_impl.patch (two distinct
valid implementations), tests (26 tests: 18 behavior/SLO in
test_outputs.py, 4 isolation checks each in test_anti_cheat.py and
test_isolation.py), milestones/DAG.json with checkpoints m1..m4,
audit tooling and measured logs, LICENSE (MIT) and
LICENSE_AND_PROVENANCE.md.

Local verification without Docker: python3 -m unittest discover -s tests
after bash solution/solve.sh, and bash audit/verify_all.sh for the full
nop/oracle/alt/negative-control/mutation/milestone/license audit.
Measured numbers live in audit/load_report.json and audit result logs;
nothing in this README cites a metric that is not in audit/.
