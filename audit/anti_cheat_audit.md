# Sandbox isolation audit

Scope: environment/app imports, seed determinism, secret patterns,
negative controls, and mutation detection.

- tests/test_anti_cheat.py and tests/test_isolation.py (4 checks each)
  assert no network imports in environment/app, no secret-shaped
  strings anywhere in the repo, deterministic seed 417077 hash, and
  that app code never imports the tests.
- audit/negative_controls holds 3 shortcut implementations (dropped
  heartbeats, stale Q&A cache, inverted shedding priority). Each is
  swapped into a reference tree by audit/run_audit.py and must be
  rejected by its targeted test class; verbatim logs are in
  audit/negative_*_result.txt.
- audit/run_mutants.py applies 24 semantic mutants to the reference
  tree; audit/mutation_report.json records detection per mutant.
- Model trial: audit/model_trial_log.jsonl records the actual audit
  run in this sandbox (timestamps and exit codes). Tests were mounted
  locally and no Docker daemon was available, so no net-off container
  trial is claimed.
