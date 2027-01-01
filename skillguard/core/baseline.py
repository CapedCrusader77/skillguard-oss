"""Baselines: accept today's findings so that only new ones fail a build."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

from skillguard.models.finding import Finding

BASELINE_VERSION = 1


class BaselineError(ValueError):
    """The baseline file is missing or not usable."""


def load_baseline(path: Path) -> frozenset[str]:
    """Fingerprints accepted by a baseline file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise BaselineError(f"Baseline file could not be read: {error}") from error
    except ValueError as error:
        raise BaselineError(f"Baseline file is not valid JSON: {path}") from error
    accepted = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(accepted, dict) or data.get("version") != BASELINE_VERSION:
        raise BaselineError(f"Not a SkillGuard baseline file: {path}")
    return frozenset(accepted)


def write_baseline(path: Path, findings: Iterable[Finding]) -> int:
    """Write a reviewable baseline and return the number of accepted findings."""
    accepted = {
        finding.fingerprint: {"rule": finding.id, "severity": finding.severity, "file": finding.file, "message": finding.message}
        for finding in sorted(findings, key=lambda f: (f.file, f.id, f.line))
        if finding.fingerprint
    }
    path.write_text(json.dumps({"version": BASELINE_VERSION, "findings": accepted}, indent=2) + "\n", encoding="utf-8")
    return len(accepted)
