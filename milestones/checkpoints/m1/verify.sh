#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
test -f environment/app/heartbeat_ingest.py && test -f environment/seed_lectures.py
echo checkpoint m1 ok
