"""Turn a SkillGuard JSON report into step outputs and a pass/fail decision.

Usage:
    evaluate_gates.py outputs report.json   # write GITHUB_OUTPUT values
    evaluate_gates.py gate report.json      # exit 1 when a gate fails

A missing or unreadable report always fails the gate. A scanner that did not
finish has not shown that anything is safe.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def load_summary(path: Path) -> dict | None:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    portfolio = report.get("portfolio_summary") or {}
    # The weakest project counts. An average would let many harmless ones hide it.
    trust = portfolio.get("lowest_trust_score")
    if trust is None:
        trust = portfolio.get("overall_trust_score", (report.get("trust_score") or {}).get("overall_score"))
    if not isinstance(trust, int):
        return None
    findings = report.get("findings") or []
    return {
        "trust_score": trust,
        "risk_score": portfolio.get("overall_risk_score", report.get("score", 0)),
        "verdict": portfolio.get("verdict", (report.get("executive_summary") or {}).get("verdict", "UNKNOWN")),
        "critical_count": sum(1 for f in findings if str(f.get("severity", "")).upper() == "CRITICAL"),
    }


def gate_failures(summary: dict | None, threshold: int, fail_on_critical: bool) -> list[str]:
    if summary is None:
        return ["SkillGuard produced no usable report, so the scan cannot be treated as passed."]
    failures = []
    if summary["trust_score"] < threshold:
        failures.append(f"The trust score ({summary['trust_score']}) is below the threshold ({threshold}).")
    if fail_on_critical and summary["critical_count"]:
        failures.append(f"Critical findings: {summary['critical_count']}.")
    return failures


def write_outputs(summary: dict | None, report_path: Path) -> None:
    values = {
        "trust_score": summary["trust_score"] if summary else "",
        "risk_score": summary["risk_score"] if summary else "",
        "verdict": summary["verdict"] if summary else "UNKNOWN",
        "report_path": str(report_path) if summary else "",
    }
    target = os.environ.get("GITHUB_OUTPUT")
    lines = "".join(f"{key}={value}\n" for key, value in values.items())
    if target:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(lines)
    print(lines, end="")


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[1] not in {"outputs", "gate"}:
        print(__doc__)
        return 2
    report_path = Path(argv[2])
    summary = load_summary(report_path)
    if argv[1] == "outputs":
        write_outputs(summary, report_path)
        return 0

    raw_threshold = os.environ.get("TRUST_THRESHOLD", "60")
    try:
        threshold = int(raw_threshold)
    except ValueError:
        print(f"::error::trust_threshold must be a whole number, got '{raw_threshold}'.")
        return 1
    failures = gate_failures(summary, threshold, os.environ.get("FAIL_ON_CRITICAL", "true").lower() == "true")
    for failure in failures:
        print(f"::error::Build failed: {failure}")
    if not failures:
        print("All gates passed.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
