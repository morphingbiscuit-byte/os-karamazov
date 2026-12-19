#!/usr/bin/env python3
"""Repository hygiene gate: no local env files, no private keys, no em-dashes.

Site-specific values (your own LAN addresses, host names) can be blocked too without
publishing them: put one regular expression per line in `.hygiene-patterns.local` at the
repository root. That file is gitignored. Lines starting with `#` are ignored.
"""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
LOCAL_PATTERNS_FILE = ".hygiene-patterns.local"
PRIVATE_KEY_PAT = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
EM_DASH = "\u2014"
SKIP_DIRS = {".git", "__pycache__", "build", "dist", ".venv", "venv"}


def load_local_patterns(repo_root: Path = REPO_ROOT) -> list[re.Pattern[str]]:
    """Return the maintainer's private patterns, or an empty list when the file is absent."""
    path = repo_root / LOCAL_PATTERNS_FILE
    if not path.is_file():
        return []
    patterns: list[re.Pattern[str]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            patterns.append(re.compile(line))
    return patterns


def tracked_files(repo_root: Path = REPO_ROOT) -> list[Path]:
    """Files git tracks (plus untracked, non-ignored ones); falls back to a tree walk."""
    try:
        out = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        return [repo_root / p for p in out.splitlines() if p]
    except (OSError, subprocess.CalledProcessError):
        return [
            p
            for p in repo_root.rglob("*")
            if p.is_file()
            and not any(part in SKIP_DIRS for part in p.relative_to(repo_root).parts)
            # Outside git nothing is tracked, so local-only files are simply not scanned.
            and not (p.name.endswith(".local.env") or p.name == LOCAL_PATTERNS_FILE)
        ]


def check(repo_root: Path = REPO_ROOT) -> list[str]:
    patterns = load_local_patterns(repo_root)
    errors: list[str] = []
    for path in tracked_files(repo_root):
        rel = path.relative_to(repo_root).as_posix()
        if rel.endswith(".local.env") or rel == LOCAL_PATTERNS_FILE:
            errors.append(f"Local-only file tracked: {rel}")
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if EM_DASH in text:
            errors.append(f"Em-dash in {rel}")
        if PRIVATE_KEY_PAT.search(text):
            errors.append(f"Private key header in {rel}")
        for pat in patterns:
            if pat.search(text):
                errors.append(f"Local pattern #{patterns.index(pat) + 1} matched in {rel}")
    return errors


def main() -> int:
    errors = check()
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"Hygiene OK ({len(tracked_files())} files, {len(load_local_patterns())} local patterns)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
