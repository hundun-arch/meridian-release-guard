"""Automated public repository hygiene & secret-leakage scanner.

Verifies before commit or CI merge that this public repository contains:
- Zero hardcoded API keys, private keys, or credentials.
- Zero internal corporate links, issue tracker links, or internal repo paths.
- Zero corporate email addresses.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "data",
    ".adk",
}

SKIP_FILES = {
    "check_public_hygiene.py",
    "test_public_hygiene.py",
}

# Patterns banned from all committed files in a public repository.
BANNED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GCP_API_KEY", re.compile(r"AIza[0-9A-Za-z\-_]{25,}")),
    ("OPENAI_STYLE_KEY", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("GITHUB_PAT", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----")),
    ("CORP_SHORTLINK", re.compile(r"\b(?:go|cl|b|sponge|xid)/[A-Za-z0-9_-]{2,}")),
    ("CORP_DOMAIN", re.compile(r"\.(?:corp\.google\.com|altostrat\.com)\b", re.IGNORECASE)),
    ("CORP_EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@google\.com\b", re.IGNORECASE)),
    ("INTERNAL_DEPOT_PATH", re.compile(r"//depot/google3/|/google/src/|/google/bin/")),
)


def scan_repository(root: Path = REPO_ROOT) -> list[str]:
    """Scan all text files under ``root`` and return a list of violations."""
    violations: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.name in SKIP_FILES:
            continue
        if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".db", ".sqlite", ".pyc", ".ico"}:
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        rel = path.relative_to(root)
        for line_no, line in enumerate(content.splitlines(), start=1):
            for rule_name, pattern in BANNED_PATTERNS:
                if pattern.search(line):
                    violations.append(f"{rel}:{line_no} [{rule_name}] matched banned pattern")
    return violations


def main() -> int:
    violations = scan_repository()
    if violations:
        for item in violations:
            sys.stderr.write(f"HYGIENE VIOLATION: {item}\n")
        return 1
    sys.stdout.write("PUBLIC HYGIENE CHECK PASSED: 0 violations found.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
