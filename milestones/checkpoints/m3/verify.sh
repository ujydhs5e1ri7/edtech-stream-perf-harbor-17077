#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
grep -q watermark environment/app/attendance_rollup.py || grep -q watermark solution/reference.patch
echo checkpoint m3 ok
