#!/usr/bin/env python3
"""Verify the repository-root SHA-256 manifest."""

from __future__ import annotations

import hashlib
from pathlib import Path


ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / "checksums.sha256"


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def main() -> int:
    failures: list[str] = []
    checked = 0
    for line in MANIFEST.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected, relative = line.split("  ", 1)
        path = ROOT / Path(relative)
        checked += 1
        if not path.is_file():
            failures.append(f"MISSING  {relative}")
        elif digest(path).lower() != expected.lower():
            failures.append(f"FAILED   {relative}")

    if failures:
        print("\n".join(failures))
        print(f"Verification failed: {len(failures)} of {checked} entries failed.")
        return 1

    print(f"Verification passed: {checked} files matched checksums.sha256.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

