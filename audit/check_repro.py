"""Print the deterministic seed hash twice; they must match."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "environment"))
from seed_lectures import repro_hash  # noqa: E402

first, second = repro_hash(), repro_hash()
print(first)
print(second)
print("identical" if first == second else "MISMATCH")
raise SystemExit(0 if first == second else 1)
