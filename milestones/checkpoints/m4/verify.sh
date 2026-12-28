#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
test -f solution/alt_impl.patch && test -f audit/run_mutants.py
echo checkpoint m4 ok
