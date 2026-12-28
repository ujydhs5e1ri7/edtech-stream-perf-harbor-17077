#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
git apply --check solution/reference.patch 2>/dev/null || git apply --reverse --check solution/reference.patch
echo checkpoint m2 ok
