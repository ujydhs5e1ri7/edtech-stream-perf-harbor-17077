#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if git apply --reverse --check solution/reference.patch 2>/dev/null; then
  echo "reference patch already applied"
elif git apply --check solution/reference.patch 2>/dev/null; then
  git apply solution/reference.patch
  echo "reference patch applied"
else
  patch -p1 --forward < solution/reference.patch
  echo "reference patch applied via patch"
fi
