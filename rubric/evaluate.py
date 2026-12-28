#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Executable Rubric and Blocking Criteria grader for Harbor B6 (and B1-B5) tasks.

Features:
- Zero external dependencies: includes a clean stdlib YAML 1.2 subset parser
  (also accepting JSON) to load `rubric.yaml` and `blocking_criteria.yaml`.
- Executes configured shell checks (build, unit tests, static analyzer,
  formatter, custom assertions) and `git diff --name-only` whitelist/denylist
  scope checks.
- Enforces hard-zero Blocking Criteria overrides whenever any blocking
  criterion is violated.
- Emits a clean, byte-for-byte deterministic JSON evaluation report.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any


# ---------------------------------------------------------------------------
# Zero-dependency YAML 1.2 subset parser (mappings, sequences, block scalars,
# quoted/unquoted scalars, inline flow lists/dicts, comments, JSON fallback)
# ---------------------------------------------------------------------------

class YAMLParseError(ValueError):
    pass


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_flow_items(inner: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double and ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif not in_single and not in_double and ch in "[{":
            depth += 1
            buf.append(ch)
        elif not in_single and not in_double and ch in "]}":
            depth -= 1
            buf.append(ch)
        elif not in_single and not in_double and depth == 0 and ch == ",":
            piece = "".join(buf).strip()
            if piece:
                items.append(piece)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _find_mapping_colon(text: str) -> int:
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0:
                if idx + 1 == len(text) or text[idx + 1].isspace():
                    return idx
    return -1


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return None
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        try:
            return json.loads(s)
        except json.JSONDecodeError:
            return s[1:-1]
    if s.startswith("'") and s.endswith("'") and len(s) >= 2:
        return s[1:-1].replace("''", "'")
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_flow_items(inner)]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for item in _split_flow_items(inner):
            cidx = _find_mapping_colon(item)
            if cidx == -1:
                raise YAMLParseError(f"invalid flow mapping entry: {item!r}")
            k = str(_parse_scalar(item[:cidx]))
            v = _parse_scalar(item[cidx + 1 :])
            result[k] = v
        return result

    low = s.lower()
    if low in {"null", "~"}:
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"[+-]?[0-9]+", s):
        return int(s)
    if re.fullmatch(r"[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", s):
        return float(s)
    return s


def parse_yaml_subset(text: str) -> Any:
    stripped_all = text.strip()
    if not stripped_all:
        return {}
    if stripped_all[0] in "{[":
        return json.loads(stripped_all)

    raw_lines = text.splitlines()
    # Keep (indent, cleaned_text, raw_line_no_nl, lineno)
    entries: list[tuple[int, str, str, int]] = []
    for idx, line in enumerate(raw_lines, start=1):
        cleaned = _strip_yaml_comment(line)
        if not cleaned.strip():
            continue
        if cleaned.strip() in {"---", "..."}:
            continue
        indent = len(line) - len(line.lstrip(" "))
        entries.append((indent, cleaned.strip(), line, idx))

    if not entries:
        return {}

    def _consume_block_scalar(start_idx: int, parent_indent: int, style: str) -> tuple[str, int]:
        # Re-read directly from raw_lines for exact whitespace/newlines.
        header_lineno = entries[start_idx][3]
        raw_i = header_lineno  # 0-based index of line AFTER header
        block_lines: list[str] = []
        block_indent: int | None = None
        while raw_i < len(raw_lines):
            rl = raw_lines[raw_i]
            if rl.strip() == "":
                block_lines.append("")
                raw_i += 1
                continue
            cur_indent = len(rl) - len(rl.lstrip(" "))
            if cur_indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = cur_indent
            block_lines.append(rl[min(block_indent, len(rl)) :])
            raw_i += 1

        # Advance entry index past all raw lines consumed by the block scalar.
        next_entry_idx = start_idx + 1
        while next_entry_idx < len(entries) and entries[next_entry_idx][3] <= raw_i:
            next_entry_idx += 1

        chomping = style[1:] if len(style) > 1 else ""
        if style[0] == ">":
            joined = " ".join(l.strip() for l in block_lines).strip()
        else:
            joined = "\n".join(block_lines)

        if chomping == "-":
            joined = joined.rstrip("\n")
        elif chomping == "+":
            joined = joined + "\n"
        else:
            joined = joined.rstrip("\n") + ("\n" if joined else "")
        return joined, next_entry_idx

    def _parse_block(index: int, expected_indent: int) -> tuple[Any, int]:
        if index >= len(entries):
            return None, index
        indent, content, _, _ = entries[index]
        if indent < expected_indent:
            return None, index
        if content == "-" or content.startswith("- "):
            return _parse_sequence(index, indent)
        return _parse_mapping(index, indent)

    def _parse_sequence(index: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while index < len(entries):
            indent, content, _, lineno = entries[index]
            if indent < seq_indent:
                break
            if indent > seq_indent or not (content == "-" or content.startswith("- ")):
                break

            rest = content[1:].lstrip() if len(content) > 1 else ""
            if not rest:
                index += 1
                if index < len(entries) and entries[index][0] > seq_indent:
                    val, index = _parse_block(index, entries[index][0])
                else:
                    val = None
                items.append(val)
                continue

            if rest in {"|", "|-", "|+", ">", ">-", ">+"}:
                val, index = _consume_block_scalar(index, seq_indent, rest)
                items.append(val)
                continue

            colon_idx = _find_mapping_colon(rest)
            if colon_idx != -1:
                # Inline mapping start inside sequence item: `- key: val`
                item_indent = seq_indent + 2
                key = str(_parse_scalar(rest[:colon_idx]))
                val_str = rest[colon_idx + 1 :].strip()
                item_map: dict[str, Any] = {}
                if val_str in {"|", "|-", "|+", ">", ">-", ">+"}:
                    val, index = _consume_block_scalar(index, seq_indent, val_str)
                    item_map[key] = val
                elif val_str:
                    item_map[key] = _parse_scalar(val_str)
                    index += 1
                else:
                    index += 1
                    if index < len(entries) and entries[index][0] > item_indent:
                        sub_val, index = _parse_block(index, entries[index][0])
                        item_map[key] = sub_val
                    elif index < len(entries) and entries[index][0] == item_indent and (
                        entries[index][1] == "-" or entries[index][1].startswith("- ")
                    ):
                        sub_val, index = _parse_sequence(index, entries[index][0])
                        item_map[key] = sub_val
                    else:
                        item_map[key] = None

                # Parse remaining sibling keys for this sequence mapping item
                if index < len(entries) and entries[index][0] >= item_indent:
                    if not (entries[index][0] == seq_indent and entries[index][1].startswith("-")):
                        extra_map, index = _parse_mapping(index, entries[index][0])
                        item_map.update(extra_map)
                items.append(item_map)
            else:
                items.append(_parse_scalar(rest))
                index += 1

        return items, index

    def _parse_mapping(index: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while index < len(entries):
            indent, content, _, lineno = entries[index]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise YAMLParseError(f"unexpected indentation at line {lineno}: {content!r}")
            if content == "-" or content.startswith("- "):
                break

            colon_idx = _find_mapping_colon(content)
            if colon_idx == -1:
                raise YAMLParseError(f"expected 'key: value' at line {lineno}: {content!r}")

            key = str(_parse_scalar(content[:colon_idx]))
            val_str = content[colon_idx + 1 :].strip()

            if val_str in {"|", "|-", "|+", ">", ">-", ">+"}:
                val, index = _consume_block_scalar(index, map_indent, val_str)
                mapping[key] = val
            elif val_str:
                mapping[key] = _parse_scalar(val_str)
                index += 1
            else:
                index += 1
                if index < len(entries) and entries[index][0] > map_indent:
                    val, index = _parse_block(index, entries[index][0])
                    mapping[key] = val
                elif (
                    index < len(entries)
                    and entries[index][0] == map_indent
                    and (entries[index][1] == "-" or entries[index][1].startswith("- "))
                ):
                    val, index = _parse_sequence(index, entries[index][0])
                    mapping[key] = val
                else:
                    mapping[key] = None
        return mapping, index

    root_val, _ = _parse_block(0, entries[0][0])
    return root_val


def load_yaml_file(path: Path) -> dict[str, Any]:
    data = parse_yaml_subset(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise YAMLParseError(f"{path} root must be a YAML mapping")
    return data


# ---------------------------------------------------------------------------
# Recursive globbing & git diff scope evaluation
# ---------------------------------------------------------------------------

def glob_match_posix(path_posix: str, pattern: str) -> bool:
    """Match a POSIX relative path against a glob pattern supporting `**`, `*`, `?`."""
    pat = pattern.strip().lstrip("./")
    if not pat:
        return False
    regex_parts: list[str] = ["^"]
    i = 0
    n = len(pat)
    while i < n:
        if pat.startswith("**/", i):
            regex_parts.append("(?:.*/)?")
            i += 3
        elif pat.startswith("/**", i):
            regex_parts.append("(?:/.*)?")
            i += 3
        elif pat.startswith("**", i):
            regex_parts.append(".*")
            i += 2
        elif pat[i] == "*":
            regex_parts.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            regex_parts.append("[^/]")
            i += 1
        else:
            regex_parts.append(re.escape(pat[i]))
            i += 1
    regex_parts.append("$")
    return re.match("".join(regex_parts), path_posix) is not None


DEFAULT_UNTRACKED_CACHE_IGNORES: tuple[str, ...] = (
    "**/__pycache__/**",
    "__pycache__/**",
    "**/*.pyc",
    "*.pyc",
    ".pytest_cache/**",
    "**/.pytest_cache/**",
    ".mypy_cache/**",
    "**/.mypy_cache/**",
    ".ruff_cache/**",
    "**/.ruff_cache/**",
)


def _collect_git_changed_files(
    repo_root: Path,
    base_ref: str | None,
    head_ref: str | None,
    include_untracked: bool = True,
    ignore_cache_artifacts: bool = True,
) -> tuple[list[str], str | None]:
    changed: set[str] = set()

    if base_ref and head_ref:
        cmd = ["git", "diff", "--name-only", base_ref, head_ref]
    elif base_ref:
        cmd = ["git", "diff", "--name-only", base_ref]
    else:
        cmd = ["git", "diff", "--name-only", "HEAD"]

    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return [], f"git diff failed (exit={proc.returncode}): {proc.stderr.strip()}"

    for line in proc.stdout.splitlines():
        s = line.strip()
        if s:
            changed.add(s)

    if include_untracked and not head_ref:
        uproc = subprocess.run(
            ["git", "ls-files", "--others", "--exclude-standard"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if uproc.returncode == 0:
            for line in uproc.stdout.splitlines():
                s = line.strip()
                if not s:
                    continue
                if ignore_cache_artifacts and any(
                    glob_match_posix(s, pat) for pat in DEFAULT_UNTRACKED_CACHE_IGNORES
                ):
                    continue
                changed.add(s)

    return sorted(changed), None


# ---------------------------------------------------------------------------
# Check execution engine
# ---------------------------------------------------------------------------

def _execute_check(
    spec: dict[str, Any],
    repo_root: Path,
    default_base_ref: str | None,
    default_head_ref: str | None,
    default_timeout: int,
) -> dict[str, Any]:
    check_id = str(spec.get("id") or "unnamed")
    name = str(spec.get("name") or check_id)
    category = str(spec.get("category") or "general")
    check_type = str(spec.get("type") or "command").lower()
    invert = bool(spec.get("invert", False))

    base_record: dict[str, Any] = {
        "id": check_id,
        "name": name,
        "category": category,
        "type": check_type,
    }

    if check_type == "git_diff_whitelist":
        base_ref = spec.get("base_ref", default_base_ref)
        head_ref = spec.get("head_ref", default_head_ref)
        include_untracked = bool(spec.get("include_untracked", True))
        ignore_cache_artifacts = bool(spec.get("ignore_cache_artifacts", True))
        allowed_paths = [str(p) for p in (spec.get("allowed_paths") or [])]
        denied_paths = [str(p) for p in (spec.get("denied_paths") or [])]
        require_non_empty = bool(spec.get("require_non_empty", False))

        changed_files, git_err = _collect_git_changed_files(
            repo_root,
            base_ref=str(base_ref) if base_ref else None,
            head_ref=str(head_ref) if head_ref else None,
            include_untracked=include_untracked,
            ignore_cache_artifacts=ignore_cache_artifacts,
        )
        if git_err is not None:
            raw_passed = False
            reason = git_err
            disallowed: list[str] = []
            denied_matches: list[str] = []
        else:
            disallowed = [
                f for f in changed_files
                if allowed_paths and not any(glob_match_posix(f, pat) for pat in allowed_paths)
            ]
            denied_matches = [
                f for f in changed_files
                if denied_paths and any(glob_match_posix(f, pat) for pat in denied_paths)
            ]
            if require_non_empty and not changed_files:
                raw_passed = False
                reason = "no modified files found in git diff"
            elif disallowed or denied_matches:
                raw_passed = False
                parts: list[str] = []
                if disallowed:
                    parts.append(f"outside whitelist: {', '.join(disallowed)}")
                if denied_matches:
                    parts.append(f"matched denylist: {', '.join(denied_matches)}")
                reason = "; ".join(parts)
            else:
                raw_passed = True
                reason = f"all {len(changed_files)} changed file(s) within allowed scope"

        passed = (not raw_passed) if invert else raw_passed
        return {
            **base_record,
            "passed": passed,
            "reason": reason,
            "changed_files": changed_files,
            "disallowed_files": disallowed,
            "denied_matches": denied_matches,
        }

    if check_type in {"file_exists", "file_not_exists"}:
        rel_path = str(spec.get("path") or "")
        exists = (repo_root / rel_path).exists() if rel_path else False
        raw_passed = exists if check_type == "file_exists" else (not exists)
        passed = (not raw_passed) if invert else raw_passed
        return {
            **base_record,
            "passed": passed,
            "path": rel_path,
            "reason": f"{rel_path} {'exists' if exists else 'does not exist'}",
        }

    # Default: shell command execution
    command = str(spec.get("command") or "").strip()
    if not command:
        return {
            **base_record,
            "passed": False,
            "exit_code": -2,
            "reason": "missing command in check specification",
        }

    workdir_rel = spec.get("workdir")
    cwd = (repo_root / str(workdir_rel)).resolve() if workdir_rel else repo_root
    timeout_sec = int(spec.get("timeout_sec", default_timeout))
    expect_exit = int(spec.get("expect_exit_code", 0))

    try:
        proc = subprocess.run(
            ["bash", "-lc", command],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        exit_code = proc.returncode
        stdout = proc.stdout
        stderr = proc.stderr
        timed_out = False
    except subprocess.TimeoutExpired:
        exit_code = -1
        stdout = ""
        stderr = f"command timed out after {timeout_sec}s"
        timed_out = True

    reasons: list[str] = []
    if timed_out:
        reasons.append(f"timed out after {timeout_sec}s")
    elif exit_code != expect_exit:
        reasons.append(f"exit_code={exit_code} (expected {expect_exit})")

    stdout_contains = spec.get("stdout_contains")
    if stdout_contains:
        needles = [stdout_contains] if isinstance(stdout_contains, str) else [str(x) for x in stdout_contains]
        for needle in needles:
            if needle not in stdout:
                reasons.append(f"stdout missing expected substring: {needle!r}")

    stdout_regex = spec.get("stdout_regex")
    if stdout_regex:
        if not re.search(str(stdout_regex), stdout, re.M):
            reasons.append(f"stdout did not match regex: {stdout_regex!r}")

    stderr_not_contains = spec.get("stderr_not_contains")
    if stderr_not_contains:
        forbids = (
            [stderr_not_contains]
            if isinstance(stderr_not_contains, str)
            else [str(x) for x in stderr_not_contains]
        )
        for bad in forbids:
            if bad in stderr:
                reasons.append(f"stderr contained forbidden substring: {bad!r}")

    raw_passed = len(reasons) == 0
    passed = (not raw_passed) if invert else raw_passed
    reason = "passed" if passed else ("; ".join(reasons) if reasons else "inverted check failed")

    return {
        **base_record,
        "passed": passed,
        "exit_code": exit_code,
        "reason": reason,
        "stdout_tail": stdout[-1000:],
        "stderr_tail": stderr[-1000:],
    }


def evaluate_rubric(
    repo_root: Path,
    rubric_path: Path,
    blocking_path: Path | None = None,
    base_ref: str | None = None,
    head_ref: str | None = None,
    default_timeout: int = 120,
) -> dict[str, Any]:
    root = repo_root.resolve()
    rubric_cfg = load_yaml_file(rubric_path)
    blocking_cfg = load_yaml_file(blocking_path) if (blocking_path and blocking_path.is_file()) else {}

    task_id = str(rubric_cfg.get("task_id") or root.name)
    pass_threshold = float(rubric_cfg.get("pass_threshold", 80.0))

    raw_checks = (
        rubric_cfg.get("checks")
        or rubric_cfg.get("criteria")
        or rubric_cfg.get("items")
        or []
    )
    if not isinstance(raw_checks, list):
        raise YAMLParseError("rubric.yaml 'checks' must be a list")

    raw_blocking = (
        blocking_cfg.get("blocking_criteria")
        or blocking_cfg.get("criteria")
        or blocking_cfg.get("checks")
        or rubric_cfg.get("blocking_criteria")
        or []
    )
    if not isinstance(raw_blocking, list):
        raise YAMLParseError("blocking_criteria.yaml 'blocking_criteria' must be a list")

    rubric_results: list[dict[str, Any]] = []
    max_score = 0.0
    raw_score = 0.0

    for spec in raw_checks:
        if not isinstance(spec, dict):
            continue
        weight = float(spec.get("weight", 1.0))
        res = _execute_check(
            spec,
            repo_root=root,
            default_base_ref=base_ref,
            default_head_ref=head_ref,
            default_timeout=default_timeout,
        )
        earned = weight if res["passed"] else 0.0
        max_score += weight
        raw_score += earned
        res["weight"] = round(weight, 4)
        res["earned"] = round(earned, 4)
        rubric_results.append(res)

    blocking_results: list[dict[str, Any]] = []
    triggered_blocking: list[str] = []

    for spec in raw_blocking:
        if not isinstance(spec, dict):
            continue
        res = _execute_check(
            spec,
            repo_root=root,
            default_base_ref=base_ref,
            default_head_ref=head_ref,
            default_timeout=default_timeout,
        )
        res["severity"] = str(spec.get("severity") or "critical")
        res["triggered"] = not res["passed"]
        if res["triggered"]:
            triggered_blocking.append(res["id"])
        blocking_results.append(res)

    raw_score_rounded = round(raw_score, 4)
    max_score_rounded = round(max_score, 4)
    raw_pct = round((raw_score / max_score) * 100.0, 2) if max_score > 0 else 0.0

    if triggered_blocking:
        blocking_override = True
        final_score = 0.0
        final_pct = 0.0
        verdict = "FAIL_BLOCKING"
    else:
        blocking_override = False
        final_score = raw_score_rounded
        final_pct = raw_pct
        verdict = "PASS" if final_pct >= pass_threshold else "FAIL_SCORE"

    return {
        "schema_version": "1.0",
        "task_id": task_id,
        "verdict": verdict,
        "pass_threshold": pass_threshold,
        "scoring": {
            "raw_score": raw_score_rounded,
            "max_score": max_score_rounded,
            "raw_percentage": raw_pct,
            "blocking_override_applied": blocking_override,
            "final_score": final_score,
            "final_percentage": final_pct,
        },
        "triggered_blocking_ids": triggered_blocking,
        "rubric_results": rubric_results,
        "blocking_results": blocking_results,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Execute Harbor Rubric and Blocking Criteria checks and emit deterministic JSON."
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Target repository directory (default: current directory).",
    )
    parser.add_argument(
        "--rubric",
        default="rubric.yaml",
        help="Path to rubric.yaml (relative to target or absolute).",
    )
    parser.add_argument(
        "--blocking",
        default="blocking_criteria.yaml",
        help="Path to blocking_criteria.yaml (relative to target or absolute).",
    )
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Default git base ref for git_diff_whitelist checks.",
    )
    parser.add_argument(
        "--head-ref",
        default=None,
        help="Default git head ref for git_diff_whitelist checks.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=120,
        help="Default timeout in seconds per shell check (default: 120).",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Optional path to write deterministic JSON report.",
    )
    return parser


def _resolve_config_path(root: Path, arg: str) -> Path:
    raw = Path(arg)
    return raw.resolve() if raw.is_absolute() else (root / raw).resolve()


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    target = Path(args.target)
    if not target.is_dir():
        sys.stderr.write(f"error: target is not a directory: {target}\n")
        return 2

    rubric_path = _resolve_config_path(target, args.rubric)
    if not rubric_path.is_file():
        sys.stderr.write(f"error: rubric file not found: {rubric_path}\n")
        return 2

    blocking_path = _resolve_config_path(target, args.blocking) if args.blocking else None

    try:
        report = evaluate_rubric(
            repo_root=target,
            rubric_path=rubric_path,
            blocking_path=blocking_path if (blocking_path and blocking_path.is_file()) else None,
            base_ref=args.base_ref,
            head_ref=args.head_ref,
            default_timeout=args.timeout,
        )
    except YAMLParseError as exc:
        sys.stderr.write(f"error: failed to parse YAML configuration: {exc}\n")
        return 2

    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.report_out:
        out_path = Path(args.report_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
    sys.stdout.write(payload)
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
