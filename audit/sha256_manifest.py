#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Deterministic SHA-256 manifest generator and verifier for Harbor repositories.

Generates and verifies `audit/SHA256SUMS` using standard GNU `sha256sum`
formatting (`<64-hex-digest>  <posix-relative-path>`), sorted deterministically
by UTF-8 byte order while excluding VCS/build/environment directories.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
from typing import Iterable

DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
    }
)

SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")
CHUNK_SIZE = 65536


def _to_posix_rel(path: Path, root: Path) -> str:
    return PurePosixPath(path.relative_to(root).as_posix()).as_posix()


def _matches_any(rel_posix: str, patterns: Iterable[str]) -> bool:
    parts = rel_posix.split("/")
    for pattern in patterns:
        norm = pattern.strip().lstrip("./").rstrip("/")
        if not norm:
            continue
        if "/" not in norm and norm in parts:
            return True
        if fnmatch.fnmatch(rel_posix, norm):
            return True
        if fnmatch.fnmatch(rel_posix, f"{norm}/*"):
            return True
    return False


def hash_file_sha256(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def collect_repo_files(
    root: Path,
    manifest_rel: str | None = None,
    excluded_dirs: Iterable[str] = DEFAULT_EXCLUDED_DIRS,
    extra_excludes: Iterable[str] = (),
) -> list[str]:
    """Return deterministically sorted POSIX relative paths of regular files."""
    root_resolved = root.resolve()
    excluded_dir_set = set(excluded_dirs)
    extra_exclude_list = list(extra_excludes)
    collected: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        current_dir = Path(dirpath)
        # Prune excluded directories deterministically in-place.
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in excluded_dir_set:
                continue
            rel_dir = _to_posix_rel(current_dir / dname, root_resolved)
            if _matches_any(rel_dir, extra_exclude_list):
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current_dir / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel_posix = _to_posix_rel(fpath, root_resolved)
            if manifest_rel is not None and rel_posix == manifest_rel:
                continue
            if _matches_any(rel_posix, extra_exclude_list):
                continue
            collected.append(rel_posix)

    collected.sort(key=lambda p: p.encode("utf-8"))
    return collected


def _resolve_manifest_path(root: Path, manifest_arg: str) -> tuple[Path, str | None]:
    root_resolved = root.resolve()
    raw = Path(manifest_arg)
    manifest_path = raw.resolve() if raw.is_absolute() else (root_resolved / raw).resolve()
    try:
        manifest_rel = _to_posix_rel(manifest_path, root_resolved)
    except ValueError:
        manifest_rel = None
    return manifest_path, manifest_rel


def generate_manifest(
    root: Path,
    manifest_arg: str = "audit/SHA256SUMS",
    extra_excludes: Iterable[str] = (),
) -> dict[str, object]:
    root_resolved = root.resolve()
    manifest_path, manifest_rel = _resolve_manifest_path(root_resolved, manifest_arg)
    files = collect_repo_files(
        root_resolved,
        manifest_rel=manifest_rel,
        excluded_dirs=DEFAULT_EXCLUDED_DIRS,
        extra_excludes=extra_excludes,
    )

    lines: list[str] = []
    entries: dict[str, str] = {}
    for rel_posix in files:
        digest = hash_file_sha256(root_resolved / rel_posix)
        entries[rel_posix] = digest
        lines.append(f"{digest}  {rel_posix}\n")

    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    content = "".join(lines)
    manifest_path.write_bytes(content.encode("utf-8"))

    return {
        "action": "generate",
        "root": str(root_resolved),
        "manifest": str(manifest_path),
        "file_count": len(files),
        "manifest_sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        "status": "OK",
    }


def _parse_manifest_file(manifest_path: Path) -> tuple[dict[str, str], list[str]]:
    expected: dict[str, str] = {}
    parse_errors: list[str] = []
    raw_text = manifest_path.read_text(encoding="utf-8")
    for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
        if not raw_line.strip():
            continue
        match = SHA256_LINE_RE.match(raw_line)
        if not match:
            parse_errors.append(f"line {lineno}: invalid SHA256SUMS format")
            continue
        digest, rel_path = match.group(1), match.group(2)
        pure = PurePosixPath(rel_path)
        if pure.is_absolute() or ".." in pure.parts:
            parse_errors.append(f"line {lineno}: unsafe relative path '{rel_path}'")
            continue
        if rel_path in expected:
            parse_errors.append(f"line {lineno}: duplicate path '{rel_path}'")
            continue
        expected[rel_path] = digest
    return expected, parse_errors


def verify_manifest(
    root: Path,
    manifest_arg: str = "audit/SHA256SUMS",
    extra_excludes: Iterable[str] = (),
    allow_extra: bool = False,
) -> dict[str, object]:
    root_resolved = root.resolve()
    manifest_path, manifest_rel = _resolve_manifest_path(root_resolved, manifest_arg)

    if not manifest_path.is_file():
        return {
            "action": "verify",
            "root": str(root_resolved),
            "manifest": str(manifest_path),
            "status": "FAIL",
            "errors": [f"manifest file not found: {manifest_path}"],
            "checked_count": 0,
            "modified": [],
            "missing": [],
            "unexpected": [],
        }

    expected, parse_errors = _parse_manifest_file(manifest_path)
    actual_files = set(
        collect_repo_files(
            root_resolved,
            manifest_rel=manifest_rel,
            excluded_dirs=DEFAULT_EXCLUDED_DIRS,
            extra_excludes=extra_excludes,
        )
    )

    modified: list[dict[str, str]] = []
    missing: list[str] = []

    for rel_posix in sorted(expected.keys(), key=lambda p: p.encode("utf-8")):
        expected_digest = expected[rel_posix]
        target = root_resolved / rel_posix
        if not target.is_file() or target.is_symlink():
            missing.append(rel_posix)
            continue
        actual_digest = hash_file_sha256(target)
        if actual_digest != expected_digest:
            modified.append(
                {
                    "path": rel_posix,
                    "expected": expected_digest,
                    "actual": actual_digest,
                }
            )

    unexpected = sorted(actual_files - set(expected.keys()), key=lambda p: p.encode("utf-8"))
    passed = (
        not parse_errors
        and not modified
        and not missing
        and (allow_extra or not unexpected)
    )

    return {
        "action": "verify",
        "root": str(root_resolved),
        "manifest": str(manifest_path),
        "status": "PASS" if passed else "FAIL",
        "checked_count": len(expected),
        "errors": parse_errors,
        "modified": modified,
        "missing": missing,
        "unexpected": unexpected,
        "allow_extra": allow_extra,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate or verify deterministic audit/SHA256SUMS manifests."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in (
        ("generate", "Generate deterministic SHA256SUMS manifest."),
        ("verify", "Verify repository files against SHA256SUMS manifest."),
    ):
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument(
            "target",
            nargs="?",
            default=".",
            help="Target repository directory (default: current directory).",
        )
        sp.add_argument(
            "--manifest",
            default="audit/SHA256SUMS",
            help="Manifest path relative to target or absolute (default: audit/SHA256SUMS).",
        )
        sp.add_argument(
            "--exclude",
            action="append",
            default=[],
            help="Additional relative path or glob pattern to exclude (repeatable).",
        )
        sp.add_argument(
            "--json-out",
            default=None,
            help="Optional path to write JSON report.",
        )
        if name == "verify":
            sp.add_argument(
                "--allow-extra",
                action="store_true",
                help="Do not fail verification if unlisted files exist.",
            )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    target = Path(args.target)

    if not target.is_dir():
        print(json.dumps({"status": "FAIL", "errors": [f"target is not a directory: {target}"]}, indent=2, sort_keys=True))
        return 1

    if args.command == "generate":
        result = generate_manifest(target, manifest_arg=args.manifest, extra_excludes=args.exclude)
        rc = 0
    else:
        result = verify_manifest(
            target,
            manifest_arg=args.manifest,
            extra_excludes=args.exclude,
            allow_extra=args.allow_extra,
        )
        rc = 0 if result["status"] == "PASS" else 1

    payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
    sys.stdout.write(payload)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
