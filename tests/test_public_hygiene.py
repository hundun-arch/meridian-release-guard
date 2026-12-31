"""Automated Public Hygiene tests ensuring zero internal leakage or secrets."""

from __future__ import annotations

from pathlib import Path

from scripts.check_public_hygiene import scan_repository


def test_repository_has_zero_public_hygiene_violations() -> None:
    violations = scan_repository()
    assert violations == [], f"Public hygiene violations detected: {violations}"


def test_hygiene_scanner_detects_synthetic_leaks(tmp_path: Path) -> None:
    bad_file = tmp_path / "leak_sample.txt"
    bad_file.write_text(
        "Check go/internal-secret-doc and email demo@google.com\n",
        encoding="utf-8",
    )
    violations = scan_repository(tmp_path)
    assert len(violations) >= 2
