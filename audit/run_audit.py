"""Full local audit: nop, oracle, alt, negative controls, load, mutants.

Every log under audit/ is the verbatim output of a command run here.
Docker is not required; if no daemon exists that is recorded honestly.
"""
from __future__ import annotations

import datetime
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "audit"


def run(cmd, cwd):
    start = time.perf_counter()
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                          timeout=600)
    return proc, round(time.perf_counter() - start, 2)


def copy_repo(dst: Path) -> Path:
    shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(
        ".git", "__pycache__"))
    subprocess.run(["git", "init", "-q"], cwd=dst, check=True)
    return dst


def scenario(name: str, patch: str | None, tmp: Path) -> dict:
    work = copy_repo(tmp / name)
    if patch:
        proc, _ = run(["git", "apply", f"solution/{patch}"], work)
        assert proc.returncode == 0, proc.stderr
    proc, secs = run([sys.executable, "-m", "unittest", "discover",
                      "-s", "tests", "-v"], work)
    (AUDIT / f"{name}_result.txt").write_text(
        f"$ python3 -m unittest discover -s tests -v\n"
        f"exit_code={proc.returncode} seconds={secs}\n"
        f"{proc.stdout}{proc.stderr}")
    load, _ = run([sys.executable, "audit/load_driver.py", str(work)], work)
    return {"exit_code": proc.returncode, "seconds": secs,
            "load": json.loads(load.stdout) if load.returncode == 0 else
            {"error": load.stderr[-500:]}}


def main() -> int:
    trial_start = time.perf_counter()
    trial_events = []

    def note(event, **kw):
        trial_events.append({
            "timestamp": datetime.datetime.now(
                datetime.timezone.utc).isoformat(),
            "event": event, **kw})

    docker = subprocess.run(["bash", "-lc",
                             "command -v docker && docker info"],
                            capture_output=True, text=True)
    docker_ok = docker.returncode == 0
    note("audit_start", docker_daemon=docker_ok)

    with tempfile.TemporaryDirectory() as tmp_s:
        tmp = Path(tmp_s)
        results = {}
        results["nop"] = scenario("nop", None, tmp)
        note("nop_done", exit_code=results["nop"]["exit_code"])
        results["oracle"] = scenario("oracle", "reference.patch", tmp)
        note("oracle_done", exit_code=results["oracle"]["exit_code"])
        results["alt_impl"] = scenario("alt_impl", "alt_impl.patch", tmp)
        note("alt_done", exit_code=results["alt_impl"]["exit_code"])

        negatives = [
            ("drop_heartbeats", "heartbeat_ingest.py",
             "tests.test_outputs.HeartbeatTests"),
            ("stale_qa_cache", "qa_queue.py", "tests.test_outputs.QaTests"),
            ("shed_polls", "load_shedder.py",
             "tests.test_outputs.ShedderTests"),
        ]
        neg_results = {}
        for name, module, selector in negatives:
            work = copy_repo(tmp / f"neg_{name}")
            run(["git", "apply", "solution/reference.patch"], work)
            shutil.copy(ROOT / "audit" / "negative_controls" / f"{name}.py",
                        work / "environment" / "app" / module)
            proc, secs = run([sys.executable, "-m", "unittest", selector],
                             work)
            (AUDIT / f"negative_{name}_result.txt").write_text(
                f"$ python3 -m unittest {selector}\n"
                f"exit_code={proc.returncode} seconds={secs}\n"
                f"{proc.stdout}{proc.stderr}")
            neg_results[name] = {"exit_code": proc.returncode,
                                 "rejected": proc.returncode != 0}
        note("negative_controls_done", results=neg_results)

        oracle_copy = tmp / "oracle"
        proc, secs = run([sys.executable, "audit/run_mutants.py",
                          str(oracle_copy)], ROOT)
        (AUDIT / "mutation_run.txt").write_text(
            f"$ python3 audit/run_mutants.py <oracle copy>\n"
            f"exit_code={proc.returncode} seconds={secs}\n"
            f"{proc.stdout}{proc.stderr}")
        note("mutants_done", exit_code=proc.returncode)

    repro, _ = run([sys.executable, "audit/check_repro.py"], ROOT)
    (AUDIT / "repro_hashes.txt").write_text(repro.stdout + repro.stderr)

    load_report = {k: v["load"] for k, v in results.items()}
    (AUDIT / "load_report.json").write_text(
        json.dumps(load_report, indent=2) + "\n")
    summary = {
        "docker_daemon_available": docker_ok,
        "docker_note": ("Docker/Compose files are provided and pinned; "
                        "no daemon in this sandbox, so no image build "
                        "is claimed. All checks below ran locally with "
                        "Python 3.12 standard library."
                        if not docker_ok else "Docker daemon available."),
        "scenarios": {k: {"exit_code": v["exit_code"],
                          "seconds": v["seconds"]}
                      for k, v in results.items()},
        "negative_controls": neg_results,
        "repro_exit_code": repro.returncode,
    }
    (AUDIT / "audit_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n")
    note("audit_done", seconds=round(time.perf_counter() - trial_start, 2))
    with open(AUDIT / "model_trial_log.jsonl", "w") as fh:
        for event in trial_events:
            fh.write(json.dumps(event) + "\n")
    print(json.dumps(summary, indent=2))
    ok = (results["nop"]["exit_code"] != 0
          and results["oracle"]["exit_code"] == 0
          and results["alt_impl"]["exit_code"] == 0
          and all(v["rejected"] for v in neg_results.values()))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
