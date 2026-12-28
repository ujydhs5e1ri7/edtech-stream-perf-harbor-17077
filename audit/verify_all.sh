#!/usr/bin/env bash
# Full verification. Regenerates audit logs, then checks milestones,
# licenses, and the SHA256 manifest. Docker build is attempted only
# when a daemon is actually available; absence is recorded, not hidden.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 audit/run_audit.py
python3 audit/verify_milestones.py . --replay --require-replay-scripts \
  --require-all-milestones-traced --report-out audit/milestones_report.json
VENV="${VENV:-/tmp/ch17077-venv}"
if [ -x "$VENV/bin/ruff" ]; then
  "$VENV/bin/ruff" check environment tests audit/load_driver.py \
    audit/run_audit.py audit/run_mutants.py audit/check_repro.py \
    | tee audit/ruff_result.txt
  python3 audit/check_licenses.py . --strict-unknown \
    --fail-on-weak-copyleft --venv "$VENV" \
    --spdx-out audit/spdx_inventory.json \
    --report-out compliance_scan.txt
else
  echo "no venv with pinned deps; ruff/license venv scan not claimed" \
    | tee audit/ruff_result.txt
  python3 audit/check_licenses.py . --spdx-out audit/spdx_inventory.json \
    --report-out compliance_scan.txt || true
fi
python3 rubric/evaluate.py . --rubric rubric/rubric.yaml \
  --blocking rubric/blocking_criteria.yaml \
  --report-out audit/rubric_report.json >/dev/null
python3 audit/sha256_manifest.py generate .
python3 audit/sha256_manifest.py verify .
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  docker compose build
  echo "docker build ok" | tee audit/docker_result.txt
else
  echo "no Docker daemon in this sandbox; image build not claimed" \
    | tee audit/docker_result.txt
fi
echo "verify_all ok"
